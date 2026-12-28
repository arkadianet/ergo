#!/usr/bin/env python3
"""Run docs/examples/deposit_client.py against a private chain with real reorganizations.

Four nodes on loopback, with no other peers: A is the node that the client asks, C is A's only
peer, and B and D are on their own and mine the branches that replace A's blocks. ergo-walletd signs the
payments. Every step checks the balances listed in test_deposit_client.py. `--record` writes the
answers that A gave, which that test replays in CI.

    cargo build --release --bin ergo-node --bin ergo-walletd
    python3 scripts/deposit-client-devnet.py --binaries target/release --work /some/empty/directory

The first run mines 761 blocks, about 15 minutes, because a block reward can be spent only after 720.
A later run with the same --work directory starts from a copy of that chain.
"""

import argparse
import contextlib
import http.server
import json
from pathlib import Path
import random
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "docs/examples"), str(ROOT / "scripts")]
import deposit_client  # noqa: E402
from test_deposit_client import ALICE, BOB, CONFIRMATIONS, ERG, PAYEE, RECORDING, check  # noqa: E402

ANY_KEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
API_KEY_HASH = "324dcf027dd4a30a932c441f365a25e86b173defa4b8e58948253471b81b72cf"  # "hello"
MATURITY = 720


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def request(port, key, path, data=None):
    body = None if data is None else data if isinstance(data, bytes) else json.dumps(data).encode()
    kind = "application/octet-stream" if isinstance(data, bytes) else "application/json"
    query = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body,
                                   headers={"api_key": key, "Content-Type": kind})
    try:
        with urllib.request.urlopen(query, timeout=30) as response:
            text = response.read()
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"{path}: {error.code} {error.read().decode()}") from error
    return json.loads(text) if text else None


def wait_for(callback, what, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if result := callback():
                return result
        except (OSError, RuntimeError):
            pass
        time.sleep(0.05)
    raise RuntimeError(f"timeout: {what}")


class PrivateNode:
    def __init__(self, options, name, peer=None, reward=PAYEE, wallet_key=""):
        self.binary, self.directory = options.binaries / "ergo-node", options.work / name
        self.directory.mkdir(exist_ok=True)
        self.port, self.p2p, self.process = free_port(), free_port(), None
        (self.directory / "ergo-node.toml").write_text(f"""network = "devnet"
data_dir = "{self.directory}/data"
[peers]
known = ["127.0.0.1:{peer.p2p if peer else 1}"]
bind_addr = "127.0.0.1:{self.p2p}"
allow_local = true
target_outbound = 1
[api]
allow_direct_block_submit = true
bind = "127.0.0.1:{self.port}"
peer_details.auto_download = false
peer_details.reverse_dns = false
[api.security]
api_key_hash = "{API_KEY_HASH}"
{wallet_key}
[indexer]
enabled = true
[mining]
enabled = true
offline_generation = true
miner_reward_address = "{reward}"
[sync]
sync_interval_secs = 1
sync_interval_stable_secs = 1
""")

    def start(self):
        log = (self.directory / "log").open("ab")
        self.process = subprocess.Popen([self.binary, "--config", self.directory / "ergo-node.toml"],
                                        stdout=log, stderr=subprocess.STDOUT)
        wait_for(lambda: self.api("/info"), f"start of {self.directory.name}")
        return self

    def stop(self, how=signal.SIGTERM):
        if self.process:
            self.process.send_signal(how)
            self.process.wait(60)
            self.process = None

    def api(self, path, data=None):
        return request(self.port, "hello", path, data)

    def tip(self):
        block = self.api("/api/v1/node/tip")["best_full_block"]
        return block["height"], block["header_id"]

    def mine(self, count=1, transactions=()):
        """Mine blocks; the first holds `transactions`, the others only what is in the mempool."""
        for _ in range(count):
            height = self.tip()[0] + 1
            work = wait_for(lambda: (work := self.api("/mining/candidate"))["h"] == height and work, f"work {height}")
            if transactions:
                work = self.api("/mining/candidateWithTxs", list(transactions))
            # The difficulty is 1, so any nonce solves the block.
            self.api("/mining/solution", {"pk": work["pk"], "w": ANY_KEY, "n": "0000000000000000", "d": 0})
            wait_for(lambda: self.tip()[0] == height, f"block {height}")
            held = {tx["id"] for tx in self.api("/blocks/" + self.tip()[1])["blockTransactions"]["transactions"]}
            missing = {tx["id"] for tx in transactions} - held
            if missing:
                raise RuntimeError(f"block {height} does not hold {missing}")
            transactions = ()

    def in_mempool(self, tx_id):
        try:
            return self.api("/transactions/unconfirmed/byTransactionId/" + tx_id)
        except RuntimeError:
            return None

    def give(self, other, until=None):
        """Hand this node's blocks to the other one, oldest first, up to height `until`."""
        height, header_id = self.tip()
        blocks = []
        while height:
            block = self.api("/blocks/" + header_id)
            if until is None or height <= until:
                try:
                    other.api("/blocks/" + header_id)
                    break
                except RuntimeError:
                    blocks.append(block)
            height, header_id = height - 1, block["header"]["parentId"]
        for block in reversed(blocks):
            other.api("/blocks", block)
        if blocks:
            wanted = blocks[0]["header"]["height"], blocks[0]["header"]["id"]
            wait_for(lambda: other.tip() == wanted, f"switch to {wanted}")


class WalletGate(http.server.BaseHTTPRequestHandler):
    """Between the wallet and its node: ergo-walletd knows no private chains, so call this one testnet."""

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))) or None
        query = urllib.request.Request(f"http://127.0.0.1:{self.server.node.port}{self.path}", data=body, headers={
            name: value for name, value in self.headers.items() if name.lower() in ("api_key", "content-type")})
        try:
            with urllib.request.urlopen(query, timeout=30) as response:
                status, text = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read()
        except OSError:
            status, text = 503, b"{}"
        text = text.replace(b'"network":"devnet"', b'"network":"testnet"')
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    do_POST = do_GET

    def log_message(self, *_):
        pass


class Wallet:
    def __init__(self, options, node):
        self.binary, self.directory = options.binaries / "ergo-walletd", options.work / "wallet"
        self.process = None
        self.gate = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WalletGate)
        self.gate.node = node
        threading.Thread(target=self.gate.serve_forever, daemon=True).start()
        self.config = self.directory / "walletd.toml"

    def create(self):
        self.directory.mkdir()
        subprocess.run([self.binary, "init", "--config", self.config, "--data-dir", self.directory / "data",
                        "--network", "testnet", "--tcp", "127.0.0.1:3033"], check=True, capture_output=True)

    def node_key(self):
        text = subprocess.run(["b2sum", "-l", "256"], input=(self.directory / "node-api-key").read_bytes().strip(),
                              capture_output=True, check=True).stdout.split()[0].decode()
        return f'[[api.security.keys]]\nid = "ergo-walletd"\nhash = "{text}"\nscopes = ["wallet"]\n'

    def start(self):
        self.port = free_port()
        lines = self.config.read_text().splitlines()
        values = {"node_url": f"http://127.0.0.1:{self.gate.server_port}", "tcp_fallback": f"127.0.0.1:{self.port}"}
        self.config.write_text("\n".join(
            f'{name} = "{values[name]}"' if (name := line.split(" =")[0]) in values else line for line in lines) + "\n")
        self.key = (self.directory / "wallet-api-key").read_text().strip()
        self.process = subprocess.Popen([self.binary, "--config", self.config],
                                        stdout=(self.directory / "log").open("ab"), stderr=subprocess.STDOUT)
        return self

    def stop(self):
        if self.process:
            self.process.terminate()
            self.process.wait(60)
            self.process = None

    def api(self, path, data=None):
        return request(self.port, self.key, "/api/v1/wallet" + path, data)

    def unlock(self, path="/unlock"):
        wait_for(lambda: self.api(path, {"pass": "private chain"}) or True, "wallet")

    def ready(self):
        """Wait until the wallet has read the node's tip."""
        height = self.gate.node.tip()[0]
        wait_for(lambda: self.api("/status")["scanHeight"] == height, f"wallet at {height}")

    def sign(self, outputs, inputs, fee=0.001):
        """Build and sign, but do not send: id, signed bytes and input ids, as the guide describes."""
        self.ready()
        built = self.api("/transactions/build", {
            "outputs": [{"type": "payment", "address": address, "value": str(int(amount * ERG))}
                        for address, amount in outputs],
            "fee": str(int(fee * ERG)), "inputs": inputs})
        signed = self.api("/transactions/sign", {"unsignedTransaction": built["unsignedTransaction"]})
        return (signed["txId"], bytes.fromhex(signed["signedTransaction"]["bytes"]),
                [box["boxId"] for box in built["inputsSelected"]])


def prepare(options):
    """The chain that every run starts from: 761 blocks, nearly all of them pay the wallet."""
    node = PrivateNode(options, "a").start()
    wallet = Wallet(options, node)
    try:
        node.mine()
        wallet.create()
        node.stop()
        node = PrivateNode(options, "a", wallet_key=wallet.node_key()).start()
        wallet.gate.node = node
        wallet.start().unlock("/init")
        wallet.unlock()
        address = wait_for(lambda: wallet.api("/status")["changeAddress"], "wallet address")
        node.stop()
        node = PrivateNode(options, "a", reward=address, wallet_key=wallet.node_key()).start()
        wallet.stop()
        for _ in range(MATURITY // 40 + 1):
            node.mine(40)
            print(f"mined {node.tip()[0]} blocks", flush=True)
        (options.work / "reward").write_text(address)
    finally:
        wallet.stop()
        node.stop()


class RecordingNode(deposit_client.Node):
    """Keeps every answer that the client got. `lose` drops the answer of the next submission."""

    def __init__(self, url):
        super().__init__(url)
        self.blocks, self.steps, self.lose = {}, [], False

    def moment(self, name):
        self.steps.append({"moment": name})

    def call(self, path, body=None):
        answer = super().call(path, body)
        status, _, content = answer
        kind = path.rsplit("/", 1)[1]
        if path.startswith("/api/v1/chain/"):
            self.blocks[path] = content
        else:
            self.steps[-1][kind if body is None else f"{kind} {body.hex()}"] = [status, content]
            if self.lose and kind == "submit":
                self.lose = False
                raise deposit_client.Retry("the answer was lost")
        return answer


def finish(client):
    """Rounds until one is complete, as the client's own loop does."""
    for _ in range(100):
        try:
            if client.round():
                return
        except deposit_client.Retry as reason:
            print("    try again:", reason)
            time.sleep(1)
    raise RuntimeError("no round was completed")


class Scenario:
    def __init__(self, options):
        reward = (options.work / "chain/reward").read_text()
        for name in ("a", "b", "c", "d", "wallet"):
            shutil.rmtree(options.work / name, ignore_errors=True)
        shutil.copytree(options.work / "chain/wallet", options.work / "wallet")
        for name in ("a", "b", "c", "d"):
            shutil.copytree(options.work / "chain/a", options.work / name)
        self.options, self.wallet, self.used, self.forms = options, Wallet(options, None), set(), {}
        # The wallet's config names absolute paths of the first run; they are still right.
        self.a = PrivateNode(options, "a", reward=reward, wallet_key=self.wallet.node_key())
        self.b = PrivateNode(options, "b", reward=reward)
        self.c = PrivateNode(options, "c", peer=self.a)
        self.d = PrivateNode(options, "d", reward=reward)
        self.wallet.gate.node = self.a

    def __enter__(self):
        for node in (self.a, self.b, self.c, self.d):
            node.start()
        # A node reports ready only while its tip is recent and it has a peer.
        self.a.mine()
        self.a.stop()
        self.a.start()
        self.a.give(self.b)
        self.a.give(self.d)
        wait_for(lambda: self.a.api("/api/v1/node/readiness"), "readiness of A")
        self.wallet.start().unlock()
        self.node = RecordingNode(f"http://127.0.0.1:{self.a.port}")
        self.database = self.options.work / "deposits.db"
        self.database.unlink(missing_ok=True)
        self.open_client()
        return self

    def __exit__(self, *_):
        self.wallet.stop()
        for node in (self.a, self.b, self.c, self.d):
            node.stop()

    def open_client(self):
        self.client = deposit_client.Client(self.node, self.database, CONFIRMATIONS, warn=lambda text: print("   ", text))

    def moment(self, name):
        """One moment of the recording: the client finishes a round, and its books are as expected."""
        wait_for(lambda: self.a.api("/api/v1/node/readiness"), "readiness of A")
        self.node.moment(name)
        finish(self.client)
        check(name, self.client)
        print(f"ok  {self.a.tip()[0]} {name}", flush=True)

    def sign(self, *outputs, inputs=None):
        """A signed transaction of the wallet, from boxes that no other one spends."""
        automatic = {"type": "auto", "minConfirmations": 1, "excludeBoxIds": sorted(self.used)}
        chosen = {"type": "boxIds", "boxIds": inputs}
        made = self.wallet.sign(outputs, chosen if inputs else automatic, 0.001 if not inputs else 0.002)
        self.used |= set(made[2])
        return made

    def include(self, node, signed):
        """Mine a block with this transaction on `node`."""
        tx_id, body, _ = signed
        if tx_id not in self.forms:
            with contextlib.suppress(RuntimeError):  # 400 when it is already there
                node.api("/api/v1/transactions/submit", body)
            self.forms[tx_id] = wait_for(lambda: node.in_mempool(tx_id), f"{tx_id} in the mempool")
        node.mine(1, [self.forms[tx_id]])

    def do(self, method, *values):
        """Call the client, and keep the call for the recording."""
        self.node.steps.append({"do": method, "values": [v.hex() if isinstance(v, bytes) else v for v in values]})
        getattr(self.client, method)(*values)

    def run(self):
        a, b, include, moment, do, sign = self.a, self.b, self.include, self.moment, self.do, self.sign
        height = a.tip()[0]
        do("add_address", ALICE, "alice")
        do("add_address", BOB, "bob")
        do("start", height - 2)
        moment("nothing yet")

        # One transaction with three deposits, two of them for one address.
        include(a, sign((ALICE, 10), (BOB, 20), (ALICE, 1)))
        a.mine(CONFIRMATIONS - 2)
        moment("one confirmation short")
        a.mine()
        moment("enough confirmations")
        moment("the same tip again")

        # A deposit in a block that is replaced before it is credited. It comes back later.
        a.give(b)
        second = sign((BOB, 5))
        include(a, second)
        moment("new deposit")
        b.mine(3)
        b.give(a)
        moment("its block is replaced")
        include(a, second)
        a.mine(CONFIRMATIONS - 1)
        moment("it came back")

        # A reorg deeper than the confirmations: the credit is taken back, and given again.
        a.give(b)
        third = sign((ALICE, 7))
        include(a, third)
        a.mine(CONFIRMATIONS - 1)
        moment("a credit that will not last")
        b.mine(2)
        include(b, third)
        b.mine(CONFIRMATIONS - 2)
        b.give(a)
        moment("the credit is taken back")
        a.mine(2)
        moment("credits wait for a person")
        do("reviewed", self.client.unreviewed()[-1][0])
        moment("credited again")

        # The customer has used the money when the deposit disappears for good.
        a.give(b)
        fourth = sign((BOB, 30))
        rival = sign((PAYEE, 1), inputs=fourth[2])
        include(a, fourth)
        a.mine(CONFIRMATIONS - 1)
        moment("a large deposit")
        for _ in "asked", "asked again":
            do("request_payment", "P1", "bob", PAYEE, "ERG", 40 * ERG)
        payment = sign((PAYEE, 40))
        do("store_transaction", "P1", *payment)
        self.node.lose = True
        moment("payment sent, but the answer is lost")
        include(a, payment)
        moment("payment in a block")
        include(b, rival)
        b.mine(CONFIRMATIONS + 1)
        b.give(a)
        moment("the used deposit disappears")
        do("reviewed", self.client.unreviewed()[-1][0])
        moment("the payment is sent again")
        include(a, payment)
        a.mine(CONFIRMATIONS - 1)
        moment("payment final")

        # Two transactions for one payment: both spend its guard, so only one can be in the chain.
        a.give(b)
        a.give(self.d)
        do("request_payment", "P2", "alice", PAYEE, "ERG", 3 * ERG)
        cheap = sign((PAYEE, 3))
        dear = sign((PAYEE, 3), inputs=cheap[2])
        do("store_transaction", "P2", *cheap)
        moment("first transaction sent")
        do("store_transaction", "P2", *dear)
        moment("second transaction sent")
        include(b, cheap)
        b.mine()
        b.give(a)
        moment("the first one is in a block")
        include(self.d, dear)
        self.d.mine(CONFIRMATIONS)
        self.d.give(a)
        moment("the second one is final")

        # A cancelled payment: a transaction to yourself spends its guard, and the customer gets the money back.
        do("request_payment", "P3", "alice", PAYEE, "ERG", 5 * ERG)
        unwanted = sign((PAYEE, 5))
        cancel = sign((self.wallet.api("/status")["changeAddress"], 5), inputs=unwanted[2])
        do("store_transaction", "P3", *unwanted)
        moment("a payment that will be cancelled")
        do("store_transaction", "P3", *cancel, True)
        moment("cancelled, but not final")
        include(a, cancel)
        a.mine(CONFIRMATIONS - 1)
        moment("the money is given back")
        paid = [int(output["value"]) // ERG for block in self.chain(a, height) for tx in block["transactions"]
                for output in tx["outputs"] if output["address"] == PAYEE]
        assert sorted(paid) == [1, 3, 40], paid

        # The node dies and comes back; then the client is away and its newest block is replaced meanwhile.
        a.give(b)
        a.stop(signal.SIGKILL)
        a.start()
        self.wallet.stop()
        self.wallet.start().unlock()
        moment("the node was restarted")
        fifth = sign((ALICE, 2))
        a.mine()
        moment("newest block before the pause")
        include(b, fifth)
        b.mine(25)
        b.give(a)
        self.open_client()
        moment("after a long pause")
        self.kill_the_client()

    def kill_the_client(self):
        """Two copies on one database read the whole chain and are killed again and again. The node is killed too."""
        database, url = self.options.work / "killed.db", f"http://127.0.0.1:{self.a.port}"
        database.unlink(missing_ok=True)
        client = deposit_client.Client(deposit_client.Node(url), database, CONFIRMATIONS)
        client.add_address(ALICE, "alice")
        client.add_address(BOB, "bob")
        client.start(1)
        stops = []
        for attempt in range(30):
            processes = [subprocess.Popen([sys.executable, deposit_client.__file__, database, "--node", url,
                                           "--confirmations", str(CONFIRMATIONS), "run"], stderr=subprocess.DEVNULL)
                         for _ in range(2)]
            for process in processes:
                time.sleep(random.uniform(0.1, 0.5))
                process.kill()
                process.wait()
            stops.append(client.newest()[0])
            if attempt == 10:
                self.a.stop(signal.SIGKILL)
                self.a.start()
        finish(client)
        balances = {customer: amount // ERG for (customer, _), amount in client.balances().items()}
        assert balances == {"alice": 20, "bob": 25}, balances
        print("ok  killed 30 times, at these heights:", *stops)

    @staticmethod
    def chain(node, lowest):
        height, header_id = node.tip()
        while height > lowest:
            block = node.api("/api/v1/chain/blocks/" + header_id)
            yield block
            height, header_id = height - 1, block["parent_id"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--record", action="store_true", help=f"write {RECORDING.relative_to(ROOT)}")
    options = parser.parse_args()
    options.binaries, options.work = options.binaries.resolve(), options.work.resolve()
    options.work.mkdir(parents=True, exist_ok=True)
    if not (options.work / "chain/reward").exists():
        prepare(options)
        (options.work / "chain").mkdir()
        for name in ("a", "wallet", "reward"):
            shutil.move(options.work / name, options.work / "chain" / name)
    with Scenario(options) as scenario:
        scenario.run()
        if options.record:
            RECORDING.parent.mkdir(exist_ok=True)
            RECORDING.write_text(json.dumps({"blocks": scenario.node.blocks, "steps": scenario.node.steps},
                                            separators=(",", ":")) + "\n", encoding="utf-8")
    print("every step gave the expected balances")


if __name__ == "__main__":
    main()
