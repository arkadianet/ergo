"""Test docs/examples/deposit_client.py, the client of the integrator guide.

A recording of a private chain (made by deposit-client-devnet.py) and a random model of a node
answer the client. It is killed at every request and every database statement, and has to end with
the same books each time.
"""

from collections import Counter
import contextlib
import http.server
import json
import os
from pathlib import Path
import random
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docs/examples"))
import deposit_client  # noqa: E402
from deposit_client import Client, Node, Retry, Stop  # noqa: E402

RECORDING = ROOT / "test-vectors/integrators/private-chain.json"
GUIDE = ROOT / "docs/integrators.md"
ERG, CONFIRMATIONS = 10**9, 5
SEEDS = int(os.environ.get("SEEDS", 60))  # random chains per run
# Addresses of the keys 2, 3 and 4 with the prefix that private chains share with testnet.
ALICE = "3Wx7RBzPFfioa8pALGrSkr5XNp9z1NS7Cc2BGrwxFuDxZqPb34e3"
BOB = "3WxVxK1CMJo8KbBYrwiip1gM2M8GGURrCshtvUmxmrcwDLVmyViV"
PAYEE = "3WxLsocmZEoRqBBMVt2n2RwDMtNRyQX9hpnsvy1sc22eifQSrqKs"

# At each moment of the recording: balances of alice and bob in ERG, reversals that wait for a
# person, and which transaction of the payments P1 and P2 is final.
EXPECTED = {
    "nothing yet": (0, 0, 0, None, None),
    "one confirmation short": (0, 0, 0, None, None),
    "enough confirmations": (11, 20, 0, None, None),
    "the same tip again": (11, 20, 0, None, None),
    "new deposit": (11, 20, 0, None, None),
    "its block is replaced": (11, 20, 0, None, None),
    "it came back": (11, 25, 0, None, None),
    "a credit that will not last": (18, 25, 0, None, None),
    "the credit is taken back": (11, 25, 1, None, None),
    "credits wait for a person": (11, 25, 1, None, None),
    "credited again": (18, 25, 0, None, None),
    "a large deposit": (18, 55, 0, None, None),
    "payment sent, but the answer is lost": (18, 15, 0, None, None),
    "payment in a block": (18, 15, 0, None, None),
    "the used deposit disappears": (18, -15, 1, None, None),
    "the payment is sent again": (18, -15, 0, None, None),
    "payment final": (18, -15, 0, 1, None),
    "first transaction sent": (15, -15, 0, 1, None),
    "second transaction sent": (15, -15, 0, 1, None),
    "the first one is in a block": (15, -15, 0, 1, None),
    "the second one is final": (15, -15, 0, 1, 2),
    "a payment that will be cancelled": (10, -15, 0, 1, 2),
    "cancelled, but not final": (10, -15, 0, 1, 2),
    "the money is given back": (15, -15, 0, 1, 2),
    "the node was restarted": (15, -15, 0, 1, 2),
    "newest block before the pause": (15, -15, 0, 1, 2),
    "after a long pause": (17, -15, 0, 1, 2),
}


def check(moment, client):
    """The books of the client at a moment of the recording. The private-chain script uses it too."""
    balances, transactions = client.balances(), {}
    for tx_id, payment in client.db.execute("SELECT tx_id, payment FROM transactions ORDER BY attempt"):
        transactions.setdefault(payment, []).append(tx_id)
    final = [client.final(payment) and transactions[payment].index(client.final(payment)) + 1
             for payment in ("P1", "P2")]
    books = (balances["alice", "ERG"] / ERG, balances["bob", "ERG"] / ERG, len(client.unreviewed()), *final)
    if books != EXPECTED[moment]:
        raise AssertionError(f"{moment}: {books}, not {EXPECTED[moment]}")


class Crash(BaseException):
    """The process dies here."""


class Database:
    """A connection that can die before or after any statement. Like a real one, it loses open transactions."""

    def __init__(self, connection, event):
        self.connection, self.event = connection, event

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def execute(self, statement, *values):
        self.event()
        result = self.connection.execute(statement, *values)
        if statement == "COMMIT":
            self.event()
        return result


class Case(unittest.TestCase):
    def setUp(self):
        memory = "/dev/shm"  # these tests commit thousands of times
        temp = tempfile.TemporaryDirectory(dir=memory if Path(memory).is_dir() else None)
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.path = self.directory / "deposits.db"
        for change in unittest.mock.patch("time.sleep"), unittest.mock.patch.object(deposit_client, "GROUP", 3):
            change.start()
            self.addCleanup(change.stop)
        self.die_at, self.events, self.warnings, self.client = None, 0, [], None

    def event(self):
        self.events += 1
        if self.events == self.die_at:
            raise Crash

    def open(self, node, **options):
        """A new process of the client on the same database file."""
        if self.client:
            self.client.db.connection.close()
        self.client = Client(node, self.path, CONFIRMATIONS, warn=self.warnings.append, **options)
        self.client.db.execute("PRAGMA synchronous = OFF")  # nothing here survives a power cut anyway
        self.client.db = Database(self.client.db, self.event)
        return self.client

    def tearDown(self):
        if self.client:
            self.client.db.connection.close()


class Recorded(Case):
    """The answers of a real node on a private chain, with its real reorganizations."""

    class Node(Node):
        def __init__(self, blocks, event):
            self.blocks, self.event, self.step, self.sent = blocks, event, None, []

        def call(self, path, body=None):
            self.event()
            kind = path.rsplit("/", 1)[1]
            if path in self.blocks:
                return 200, 1, self.blocks[path]
            if kind == "submit":
                self.sent.append(body.hex())
            answer = self.step[kind if body is None else f"{kind} {body.hex()}"]
            self.event()
            return answer[0], 1, answer[1]

    @classmethod
    def setUpClass(cls):
        cls.recording = json.loads(RECORDING.read_text(encoding="utf-8"))

    def setUp(self):
        super().setUp()
        self.node = self.Node(self.recording["blocks"], self.event)

    def play(self, step):
        self.node.step = step
        if "do" in step:
            values = [bytes.fromhex(value) if step["do"] == "store_transaction" and position == 2 else value
                      for position, value in enumerate(step["values"])]
            getattr(self.client, step["do"])(*values)
        else:
            while not self.client.round():
                pass
            check(step["moment"], self.client)

    def contents(self):
        return list(self.client.db.connection.iterdump())

    def test_every_moment_gives_the_expected_books(self):
        self.open(self.node)
        for step in self.recording["steps"]:
            self.play(step)
        self.assertEqual({step["moment"] for step in self.recording["steps"] if "moment" in step}, set(EXPECTED))

    def test_a_crash_at_any_point_changes_nothing(self):
        saved, crashes = self.directory / "before.db", 0
        for step in self.recording["steps"]:
            self.open(self.node)
            shutil.copyfile(self.path, saved)
            self.events = 0
            self.play(step)
            count, wanted = self.events, self.contents()
            for self.die_at in range(1, count + 1):
                self.client.db.connection.close()
                shutil.copyfile(saved, self.path)
                self.open(self.node)
                self.events = 0
                with self.assertRaises(Crash):
                    self.play(step)
                self.open(self.node)
                self.play(step)  # die_at has passed
                self.assertEqual(self.contents(), wanted, f"{step} died at {self.die_at}")
                crashes += 1
            self.die_at = None
        self.assertGreater(crashes, 500)

    def test_payments_are_sent_only_when_they_may_be(self):
        self.open(self.node)
        sent = {}
        for step in self.recording["steps"]:
            self.node.sent = []
            self.play(step)
            sent[step.get("moment")] = len(self.node.sent)
        self.assertEqual(sent["payment sent, but the answer is lost"], 1)
        self.assertEqual(sent["payment in a block"], 0)
        self.assertEqual(sent["the used deposit disappears"], 0, "it waits for a person")
        self.assertEqual(sent["the payment is sent again"], 1)
        self.assertEqual(sent["payment final"], 0)


class World(Node):
    """A node whose chain changes at any request: new blocks, replaced ones, a lower tip, lost answers."""

    def __init__(self, seed):
        self.random, self.blocks, self.calm = random.Random(seed), {"0" * 64: (0, None, [])}, False
        self.asked_tip, self.requests, self.synced = None, [], True
        self.payments, self.applied, self.on_request = {}, "0" * 64, lambda path: None
        self.left, self.switching = [], []  # tips that were replaced; blocks still to apply in a switch
        for _ in range(20):
            self.extend()

    # ---- the chain ----

    def chain(self, header_id=None):
        """Block ids from this one down to the first."""
        header_id = header_id or self.applied
        while header_id:
            yield header_id
            header_id = self.blocks[header_id][1]

    def held(self, header_id=None):
        """Transactions in this block and its ancestors: id -> height."""
        return {tx: self.blocks[block][0] for block in self.chain(header_id) for tx in self.blocks[block][2]}

    def new_id(self):
        return f"{self.random.getrandbits(256):064x}"

    def add(self, parent, transactions=()):
        header_id = self.new_id()
        self.blocks[header_id] = self.blocks[parent][0] + 1, parent, list(transactions)
        return header_id

    def extend(self):
        held = set(self.held())
        spent, chosen = {box for tx in held for box in self.payments[tx][0]}, []
        for tx, (inputs, _, _) in self.payments.items():
            known = all(":" not in box or box.split(":")[0] in held for box in inputs)
            if tx not in held and known and not spent & set(inputs) and self.random.random() < 0.5:
                chosen.append(tx)
                held.add(tx)
                spent |= set(inputs)
        self.applied = self.add(self.applied, chosen)

    def back(self, count):
        for _ in range(min(count, self.blocks[self.applied][0] - 11)):
            self.applied = self.blocks[self.applied][1]

    def change(self):
        if self.switching:
            self.applied = self.switching.pop()
            return
        what, before = self.random.random(), self.applied
        if what < 0.35:
            self.extend()
        elif what < 0.6:  # another branch, higher, as high or lower
            depth = self.random.choice((1, 1, 2, 3, 6, 9))
            self.back(depth)
            for _ in range(max(1, depth + self.random.choice((-2, 0, 1, 1, 2)))):
                self.extend()
        elif what < 0.7 and self.left:  # a branch comes back
            self.applied = self.random.choice(self.left[-4:])
        elif what < 0.75:  # restarted before the newest blocks were on disk
            self.back(self.random.choice((1, 2)))
        elif what < 0.9:
            self.pay()
        if self.applied != before and 0.35 <= what < 0.7:
            self.left.append(before)
            if self.random.random() < 0.5:  # the node shows every step of the switch
                old, self.switching = set(self.chain(before)), []
                for block in self.chain():
                    self.switching.append(block)
                    if block in old:
                        break
                self.applied = self.switching.pop()

    def pay(self):
        """A customer pays, sometimes the same money twice; or a miner charges rent; or you move a deposit."""
        rent, others = {}, [(self.random.choice((ALICE, BOB, PAYEE)), self.random.randrange(1, 100))
                            for _ in range(self.random.randrange(1, 4))]
        kind, old = self.random.random(), list(self.payments)
        if kind < 0.3 and old:
            tx = self.random.choice(old)
            _, outputs, _ = self.payments[tx]
            index, again = self.random.randrange(len(outputs)), self.random.randrange(len(others))
            inputs = [f"{tx}:{index}"]
            if kind < 0.2:
                others[again], rent = (outputs[index][0], max(1, outputs[index][1] - 1)), {0: again}
            elif outputs[index][0] == PAYEE or index not in self.new_money(tx):
                return
        else:
            boxes = [box for tx in old for box in self.payments[tx][0] if ":" not in box] or ["0"]
            inputs = [self.random.choice(boxes) if self.random.random() < 0.3 else self.new_id()]
        self.payments[self.new_id()] = inputs, others, rent

    def new_money(self, tx):
        """What a customer has to get for this transaction: output index -> address and value."""
        inputs, outputs, rent = self.payments[tx]
        if ":" in inputs[0] and not rent:
            return {}
        return {index: output for index, output in enumerate(outputs)
                if output[0] != PAYEE and index not in rent.values()}

    # ---- the answers ----

    def call(self, path, body=None):
        self.on_request(path)
        if body is not None:
            return 200, 1, {}
        if not self.calm:
            if self.random.random() < 0.15:
                self.change()
            if self.random.random() < 0.02:
                raise Retry("no answer")
            if self.random.random() < 0.05:
                return self.random.choice((429, 503, 504)), 1, {}
        kind, header_id = path.split("/")[-1], path.split("/")[5:6]
        self.requests.append(kind)
        if kind == "readiness":
            return (200 if self.synced else 503), 1, {}
        if kind == "tip":
            self.asked_tip = self.applied
            return 200, 1, {"best_full_block": {"height": self.blocks[self.applied][0], "header_id": self.applied}}
        height, parent, transactions = self.blocks[header_id[0]]
        if kind == "transactions":
            return 200, 1, {"items": [self.transaction(tx) for tx in transactions]}
        return 200, 1, {"header_id": header_id[0], "height": height, "parent_id": parent}

    def transaction(self, tx_id):
        inputs, outputs, rent = self.payments[tx_id]
        return {"tx_id": tx_id, "inputs": [spend(box, rent.get(position)) for position, box in enumerate(inputs)],
                "outputs": [{"box_id": f"{tx_id}:{index}", "address": address, "value": str(value), "assets": []}
                            for index, (address, value) in enumerate(outputs)]}


def spend(box_id, rent=None):
    """An input as the node shows it. `rent`: it was charged for storage and is this output now."""
    proof = {"proof_bytes": "ab", "extension": {}} if rent is None else {
        "proof_bytes": "", "extension": {"127": bytes([3, 2 * rent]).hex()}}
    return {"box_id": box_id, "spending_proof": proof}


class Modelled(Case):
    """Random chains, with deaths of the client and changes of the chain at every point."""

    def watch(self, world, other):
        """At every request: what changed in the database must be allowed by the tip that the client has read.

        Sometimes the second copy does a whole round in between.
        """
        reader = sqlite3.connect(self.path)
        self.addCleanup(reader.close)
        checked, version, rows, busy = 0, None, [], False

        def look():
            nonlocal checked, version, rows
            before, version = version, reader.execute("PRAGMA data_version").fetchone()
            if version == before:
                return
            old, rows = rows, reader.execute("SELECT height, header_id FROM blocks ORDER BY height").fetchall()
            for (_, below), (_, above) in zip(rows, rows[1:]):
                self.assertEqual(world.blocks[above][1], below, "the rows are one chain")
            if removed := {header_id for _, header_id in old} - {header_id for _, header_id in rows}:
                self.assertFalse(removed & set(world.chain(world.asked_tip)), "these blocks were not replaced")
                self.assertNotIn(world.asked_tip, [header_id for _, header_id in old], "a lower tip replaces nothing")
            for (reference, total, count) in reader.execute(
                    "SELECT reference, sum(amount), sum(amount > 0) - sum(amount < 0) FROM ledger GROUP BY reference"):
                tx_id, index = reference.split(":")
                self.assertIn((total, count), ((0, 0), (world.new_money(tx_id)[int(index)][1], 1)))
            entries = reader.execute("SELECT entry, reference FROM ledger WHERE amount > 0 AND entry > ?", (checked,))
            new = entries.fetchall()
            if new:
                self.assertEqual(world.requests[-1], "tip", "the tip is read right before the credit")
                held, height = world.held(world.asked_tip), world.blocks[world.asked_tip][0]
                for checked, reference in new:
                    self.assertGreaterEqual(height - held[reference.split(":")[0]] + 1, CONFIRMATIONS)

        def interrupt(_):
            nonlocal busy
            look()
            if not busy and not world.calm and world.random.random() < 0.05:
                busy, mine = True, (world.asked_tip, world.requests)
                world.requests = []
                try:
                    for _ in range(world.random.choice((1, 1, 2, 3))):
                        with contextlib.suppress(Retry):
                            other.start(10)
                            other.round()
                        look()
                        world.change()
                finally:
                    busy, (world.asked_tip, world.requests) = False, mine
        world.on_request = interrupt

    def rounds(self):
        for _ in range(200):
            try:
                for reversal in self.client.unreviewed():
                    self.client.reviewed(reversal[0])
                self.client.start(10)
                if self.client.round():
                    return
            except Retry:
                pass
            except Crash:
                self.open(self.client.node)
        raise AssertionError("the client never finished a round")

    def second_copy(self, world):
        other = Client(world, self.path, CONFIRMATIONS, warn=self.warnings.append)
        other.db.execute("PRAGMA synchronous = OFF")
        self.addCleanup(other.db.close)
        return other

    def test_random_chains(self):
        totals = Counter()
        for seed in range(SEEDS):
            with self.subTest(seed=seed):
                self.path = self.directory / f"{seed}.db"
                world = World(seed)
                self.open(world)
                self.client.add_address(ALICE, "alice")
                self.client.add_address(BOB, "bob")
                self.watch(world, self.second_copy(world))
                for _ in range(12):
                    self.events, self.die_at = 0, world.random.choice((None, world.random.randrange(1, 60)))
                    self.rounds()
                    if world.random.random() < 0.2:  # a pause of the client
                        for _ in range(60):
                            world.change()
                self.die_at, world.calm = None, True
                for _ in range(CONFIRMATIONS):
                    world.extend()
                self.rounds()
                self.rounds()  # the first one can end with a reversal to review
                height, wanted = world.blocks[world.applied][0], Counter()
                for tx_id, included in world.held().items():
                    if height - included + 1 >= CONFIRMATIONS:
                        for address, value in world.new_money(tx_id).values():
                            wanted[{ALICE: "alice", BOB: "bob"}[address], "ERG"] += value
                self.assertEqual(+self.client.balances(), +wanted)
                totals.update(dict(self.client.db.connection.execute(
                    "SELECT kind, count(*) FROM ledger GROUP BY kind").fetchall()))
        self.assertGreater(min(totals["deposit"], totals["reversal"]), 25, totals)

    def test_a_lower_tip_on_the_same_chain_replaces_nothing(self):
        world = World(1)
        world.calm = True
        world.payments["ab" * 32] = ["1"], [(ALICE, 50)], {}
        client = self.open(world)
        client.add_address(ALICE, "alice")
        client.start(15)
        while "ab" * 32 not in world.held():
            world.extend()
        for _ in range(CONFIRMATIONS - 1):
            world.extend()
        self.rounds()
        newest = client.newest()
        world.back(3)
        self.rounds()
        self.assertEqual((client.newest(), client.balances()["alice", "ERG"], self.warnings), (newest, 50, []))

    def test_a_node_that_is_not_ready_is_asked_nothing_else(self):
        world = World(1)
        world.calm = True
        client = self.open(world)
        client.start(15)
        world.synced, world.requests = False, []
        with self.assertRaisesRegex(Retry, "not ready"):
            client.round()
        self.assertEqual((world.requests, client.newest()[0]), (["readiness"], 15))

    def test_a_block_that_the_node_no_longer_has_is_not_skipped(self):
        world = World(1)
        world.calm = True
        client = self.open(world)
        client.start(15)
        pruned, call = world.blocks[world.blocks[world.applied][1]][1], world.call
        with unittest.mock.patch.object(world, "call", lambda path, body=None: (
                404, 1, {}) if path.endswith(f"{pruned}/transactions") else call(path, body)):
            for _ in range(2):
                with self.assertRaisesRegex(Retry, "404"):
                    client.round()
        self.assertLess(client.newest()[0], 18)
        self.rounds()
        self.assertEqual(client.newest()[1], world.applied)

    def test_a_node_that_restarts_after_it_was_ready_does_not_stop_the_client(self):
        world = World(1)
        world.calm = True
        client, call = self.open(world), world.call
        client.start(15)
        unborn = Client(world, self.directory / "new.db")
        self.addCleanup(unborn.db.close)
        with unittest.mock.patch.object(world, "call", lambda path, body=None: (200, 1, {
                "best_full_block": {"height": 0, "header_id": ""}}) if path.endswith("/tip") else call(path, body)):
            for step in unborn.start, client.round:
                with self.assertRaisesRegex(Retry, "just started"):
                    step()
        self.assertTrue(client.round())

    def test_a_node_with_another_chain_stops_the_client(self):
        world = World(1)
        world.calm = True
        client = self.open(world)
        client.start(18)
        client.round()
        before = client.newest()
        world.back(5)
        for _ in range(9):
            world.extend()
        with self.assertRaisesRegex(Stop, "none of the newest 3 stored blocks"):
            client.round()
        self.assertEqual(client.newest(), before)

    def test_a_reorg_that_no_node_can_follow_stops_the_client(self):
        world = World(1)
        world.calm = True
        client = self.open(world)
        client.start(12)
        for _ in range(deposit_client.MAX_UNDO + 1):
            world.extend()
        client.round()
        before = client.newest()
        world.back(deposit_client.MAX_UNDO + 1)
        world.extend()
        with self.assertRaisesRegex(Stop, "none of the newest 201 stored blocks"):
            client.round()
        self.assertEqual(client.newest(), before)

    def test_two_copies_of_the_client_do_not_mix(self):
        world = World(1)
        world.calm = True
        client = self.open(world)
        client.start(15)
        other, reads = self.second_copy(world), 0

        def interrupt(_):
            nonlocal reads
            reads += 1
            if reads == 5:
                other.round()
        world.on_request = interrupt
        with self.assertRaisesRegex(Retry, "another copy"):
            client.round()
        world.on_request = lambda path: None
        self.assertTrue(client.round())

    def test_a_branch_that_comes_back_during_the_walk(self):
        """A second copy removes rows and adds them again while the first one looks for them."""
        world = World(1)
        world.calm = True
        world.payments["ab" * 32] = ["1"], [(ALICE, 50)], {}
        client, common = self.open(world), world.applied
        client.add_address(ALICE, "alice")
        client.start(15)
        first = kept = world.add(common, ["ab" * 32])
        fork = common
        for _ in range(CONFIRMATIONS):
            kept, fork = world.add(kept), world.add(fork)
        fork, newer, other = world.add(fork), world.add(kept), self.second_copy(world)

        def follow(tip):
            world.on_request, world.applied = lambda path: None, tip
            for _ in range(2):  # the first round can end with a reversal to review
                other.round()
                other.reviewed(10**6)
            world.on_request = switch

        def switch(path):
            if path.endswith(newer):
                follow(fork)
            elif path.endswith(first):
                follow(kept)
                world.applied = newer
        follow(kept)
        world.applied = newer
        with contextlib.suppress(Retry):
            client.round()
        follow(newer)
        self.assertEqual([amount for amount, in client.db.execute("SELECT amount FROM ledger")], [50, -50, 50])


class Books(Case):
    """Single rules about one output or one payment."""

    def setUp(self):
        super().setUp()
        self.world = World(1)
        self.world.calm = True
        self.open(self.world, assets=("ERG", "t1"))
        self.client.start(15)
        self.client.round()

    def record(self, address, box_id="b1", value="5", assets=(), inputs=(spend("x"),)):
        with self.client.transaction() as db:
            self.client.record(db, 20, {"tx_id": "tx " + box_id, "inputs": inputs, "outputs": [
                {"box_id": box_id, "address": address, "value": value,
                 "assets": [{"token_id": token, "amount": amount} for token, amount in assets]}]})
        return self.client.db.execute("SELECT box_id, asset, amount FROM deposits ORDER BY box_id, asset").fetchall()

    def test_tokens_are_added_up_and_unknown_ones_ignored(self):
        self.client.add_address(ALICE, "alice")
        rows = self.record(ALICE, assets=[("t1", "3"), ("other", "9"), ("t1", str(2**60))])
        self.assertEqual(rows, [("b1", "ERG", 5), ("b1", "t1", 2**60 + 3)])

    def test_moving_a_deposit_is_not_a_new_deposit(self):
        self.client.add_address(ALICE, "alice")
        self.record(ALICE)
        self.assertEqual(self.record(ALICE, box_id="b2", inputs=[spend("x"), spend("b1")]), [("b1", "ERG", 5)])
        self.assertIn("your own transfer", self.warnings[0])

    def test_storage_rent_is_not_a_new_deposit(self):
        self.client.add_address(ALICE, "alice")
        self.assertEqual(self.record(ALICE, inputs=[spend("a box from years ago", rent=0)]), [])
        self.assertIn("storage rent", self.warnings[0])
        # The miner pays the rent to a customer's address: that is new money, also when a deposit was charged.
        self.record(ALICE, box_id="b2")
        rows = self.record(ALICE, box_id="b3", inputs=[spend("b2", rent=1), spend("y", rent=100)])
        self.assertEqual([row[0] for row in rows], ["b2", "b3"])

    def test_how_an_input_names_the_output_after_rent(self):
        for value, index in (("0300", 0), ("0302", 1), ("03ac02", 150), ("0301", None), ("0402", None), ("", None)):
            proof = {"proof_bytes": "", "extension": {"127": value} if value else {}}
            self.assertEqual(self.client.charged({"spending_proof": proof}), index, value)
        proof = {"proof_bytes": "ab", "extension": {"127": "0302"}}
        self.assertIsNone(self.client.charged({"spending_proof": proof}))

    def test_an_address_belongs_to_one_customer(self):
        self.client.add_address(ALICE, "alice")
        self.client.add_address(ALICE, "alice")
        with self.assertRaises(sqlite3.IntegrityError):
            self.client.add_address(ALICE, "bob")

    def test_a_reversal_that_nobody_saw_still_waits(self):
        for entry in (1, 2):
            self.client.db.execute("INSERT INTO ledger VALUES (?, 'alice', 'ERG', -1, 'reversal', 'b', 0)", (entry,))
        self.client.reviewed(1)
        self.assertEqual([reversal[0] for reversal in self.client.unreviewed()], [2])

    def test_a_commit_survives_a_power_cut(self):
        client = Client(self.world, self.directory / "new.db")
        self.addCleanup(client.db.close)
        self.assertEqual(client.db.execute("PRAGMA synchronous").fetchone(), (3,))  # EXTRA

    def test_only_one_copy_at_a_time_can_read_and_write(self):
        other = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        self.addCleanup(other.close)
        with self.client.transaction():
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                other.execute("BEGIN IMMEDIATE")

    def pay(self, payment, tx_id, *inputs, accepted=200, **options):
        with unittest.mock.patch.object(self.world, "call", return_value=(accepted, 1, {"tx_id": tx_id})):
            self.client.store_transaction(payment, tx_id, tx_id.encode(), list(inputs), **options)

    def grow(self, count, *transactions):
        """New blocks, the first one with these transactions, and the round after them."""
        for tx in transactions:
            self.world.payments[tx] = ["y"], [(PAYEE, 40)], {}
        self.world.applied = self.world.add(self.world.applied, transactions)
        for _ in range(count - 1):
            self.world.applied = self.world.add(self.world.applied)
        self.assertTrue(self.client.round())

    def sent(self):
        """What the next round sends."""
        sent, call = [], self.world.call
        with unittest.mock.patch.object(self.world, "call", lambda path, body=None: (
                body and sent.append(body.decode()), call(path, body))[1]):
            self.grow(1)
        return sent

    def test_a_cancelled_payment_is_given_back_once(self):
        self.client.db.execute("INSERT INTO ledger VALUES (1, 'alice', 'ERG', 100, 'deposit', 'b', 1)")
        self.client.request_payment("P1", "alice", PAYEE, "ERG", 40)
        self.pay("P1", "paid", "a")
        self.pay("P1", "cancelled", "a", "b", cancels=True)
        self.assertEqual(self.sent(), ["cancelled"], "only the newest one")
        fork = self.world.applied
        self.grow(CONFIRMATIONS - 1, "cancelled")
        self.assertEqual(self.client.balances()["alice", "ERG"], 60)
        self.grow(1)
        self.grow(1)
        self.assertEqual((self.client.balances()["alice", "ERG"], self.sent()), (100, []))
        # The block with it is replaced: the refund is taken back like a credit, and the payment goes on.
        self.world.applied = fork
        self.grow(CONFIRMATIONS + 5)
        self.assertEqual([row[1:4] for row in self.client.unreviewed()], [("alice", "ERG", -40)])
        self.client.reviewed(10**6)
        self.assertEqual((self.client.balances()["alice", "ERG"], self.sent()), (60, ["cancelled"]))
        self.grow(CONFIRMATIONS + 1, "paid")
        self.assertEqual((self.client.balances()["alice", "ERG"], self.sent()), (60, []))
        self.assertEqual(self.client.final("P1"), "paid")

    def test_a_payment_that_a_person_gave_back_is_not_sent(self):
        self.client.db.execute("INSERT INTO ledger VALUES (1, 'alice', 'ERG', 100, 'deposit', 'b', 1)")
        self.client.request_payment("P1", "alice", PAYEE, "ERG", 40)
        self.pay("P1", "t1", "a")
        self.assertEqual(self.sent(), ["t1"])
        self.client.db.execute("UPDATE payments SET refunded = 1")
        self.assertEqual(self.sent(), [])

    def test_every_transaction_of_a_payment_spends_its_guard(self):
        self.client.db.execute("INSERT INTO ledger VALUES (1, 'alice', 'ERG', 100, 'deposit', 'b', 1)")
        for payment in ("P1", "P2", "P1"):
            self.client.request_payment(payment, "alice", PAYEE, "ERG", 40)
        self.assertEqual(self.client.balances()["alice", "ERG"], 20, "the repeated request takes nothing")
        for other in ("alice", PAYEE, "ERG", 41), ("bob", PAYEE, "ERG", 40):
            with self.assertRaisesRegex(ValueError, "is another one"):
                self.client.request_payment("P1", *other)
        with self.assertRaisesRegex(ValueError, "too small"):
            self.client.request_payment("P3", "alice", PAYEE, "ERG", 21)
        with self.assertRaisesRegex(ValueError, "does not accept"):
            self.pay("P1", "t0", "a", accepted=400)
        self.pay("P1", "t1", "a", "b")
        with self.assertRaisesRegex(ValueError, "must spend a"):
            self.pay("P1", "t2", "b", "c")
        self.pay("P1", "t3", "c", "a")
        with self.assertRaisesRegex(ValueError, "belongs to payment P1"):
            self.pay("P2", "t4", "d", "c")
        self.assertEqual([row[0] for row in self.client.unsigned()], ["P2"], "a refused transaction leaves nothing")
        self.client.send((self.client.newest()[0] + deposit_client.WAITING_BLOCKS, ""))
        self.assertEqual(self.warnings, [])
        self.client.send((self.client.newest()[0] + deposit_client.WAITING_BLOCKS + 1, ""))
        self.assertIn("payment P1 is in no block", self.warnings[0])


class Http(unittest.TestCase):
    """The request code against a real socket."""

    def test_limits_and_broken_answers(self):
        script = iter([(429, b"{}"), (504, b"{}"), (503, b"{}"), (200, b'{"a": 1}'), (200, b"cut off"), (200, b'{"a": 2}'), (200, b"late"),
                       (200, b'{"a": 3}'), (404, b"{}")])

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                status, body = next(script)
                if body == b"late":
                    threading.Event().wait(0.5)
                self.send_response(status)
                self.send_header("Retry-After", "0")
                self.send_header("Content-Length", str(len(body) + (body == b"cut off")))
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = body == b"cut off"

            def log_message(self, *_):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            server.handle_error = lambda *_: None  # the client hangs up on the late answer
            threading.Thread(target=server.serve_forever, daemon=True).start()
            node = Node(f"http://127.0.0.1:{server.server_port}")
            node.connection.timeout = 0.2
            with unittest.mock.patch("time.sleep"):
                self.assertEqual([node.get("/x") for _ in range(3)], [{"a": 1}, {"a": 2}, {"a": 3}])
                with self.assertRaisesRegex(Retry, "404"):
                    node.get("/x")
            node.connection.close()
            server.shutdown()


class Guide(unittest.TestCase):
    """The guide and the client say the same."""

    @classmethod
    def setUpClass(cls):
        cls.guide = GUIDE.read_text(encoding="utf-8")
        cls.source = Path(deposit_client.__file__).read_text(encoding="utf-8")

    def test_tables(self):
        self.assertIn("```sql" + deposit_client.SCHEMA + "```", self.guide)

    def test_steps(self):
        steps = {int(step) for step in re.findall(r"Step (\d)", self.source)}
        self.assertEqual(steps, {int(step) for step in re.findall(r"(?m)^(\d)\. \*\*", self.guide)})

    def test_requests(self):
        for path in re.findall(r'"(/api/v1/[^"]+)"', self.source):
            self.assertIn(re.sub(r"\{.*?\}", "{header_id}", path), self.guide)

    def test_numbers(self):
        for number in (deposit_client.FIRST_ROW_DEPTH, deposit_client.MAX_UNDO, deposit_client.WAITING_BLOCKS):
            self.assertRegex(self.guide, rf"\b{number} blocks")
        self.assertIn(f"{deposit_client.MAX_UNDO + 1} rows", self.guide)


if __name__ == "__main__":
    unittest.main()
