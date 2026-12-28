#!/usr/bin/env python3
"""Example client for docs/integrators.md: credit deposits and follow payments, each exactly once.

It needs only Python's standard library and keeps everything in one SQLite file. The step numbers
are those of the guide. scripts/test_deposit_client.py runs it against recorded answers of a node.

    deposit_client.py deposits.db address 9f... alice      save an address BEFORE a customer sees it
    deposit_client.py deposits.db run                      follow the chain; the first run chooses the first row
    deposit_client.py deposits.db status                   balances, and what needs a person
    deposit_client.py deposits.db reviewed 17              a person has dealt with the reversals up to entry 17
"""

import argparse
from collections import Counter
from contextlib import contextmanager
import http.client
import json
import sqlite3
import sys
import time
import urllib.parse

SCHEMA = """
CREATE TABLE blocks (            -- the applied chain, one row per height, without gaps
  height INTEGER PRIMARY KEY, header_id TEXT NOT NULL UNIQUE);
CREATE TABLE addresses (address TEXT PRIMARY KEY, customer TEXT NOT NULL);
CREATE TABLE deposits (          -- only deposits in a block of the table above
  box_id TEXT NOT NULL, asset TEXT NOT NULL,             -- 'ERG' or a token id
  amount INTEGER NOT NULL, customer TEXT NOT NULL, tx_id TEXT NOT NULL,
  height INTEGER NOT NULL REFERENCES blocks,
  credited INTEGER NOT NULL DEFAULT 0,                   -- 0 or 1
  PRIMARY KEY (box_id, asset));
CREATE TABLE ledger (            -- append only; a balance is the sum of its rows
  entry INTEGER PRIMARY KEY, customer TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL,
  kind TEXT NOT NULL,                                    -- 'deposit', 'reversal', 'payment' or 'refund'
  reference TEXT NOT NULL,                               -- box id or payment number
  reviewed INTEGER NOT NULL DEFAULT 1);                  -- 0: a reversal nobody has looked at
CREATE TABLE payments (
  payment TEXT PRIMARY KEY, customer TEXT NOT NULL,      -- your number for the customer's request
  address TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL,
  guard TEXT UNIQUE,                                     -- box that every transaction of it spends
  refunded INTEGER NOT NULL DEFAULT 0);                  -- 1: cancelled, and the money given back
CREATE TABLE payment_inputs (box_id TEXT PRIMARY KEY, payment TEXT NOT NULL REFERENCES payments);
CREATE TABLE transactions (
  attempt INTEGER PRIMARY KEY,                           -- the highest one of a payment is sent
  tx_id TEXT NOT NULL UNIQUE, payment TEXT NOT NULL REFERENCES payments,
  cancels INTEGER NOT NULL,                              -- 1: pays yourself, to cancel the payment
  signed BLOB NOT NULL, stored_at INTEGER NOT NULL,      -- height of the newest row at that time
  height INTEGER REFERENCES blocks);                     -- NULL: not in a block of the table above
"""

FIRST_ROW_DEPTH = 720   # how far below the tip the first run starts, when no height is given
MAX_UNDO = 200          # the node follows no deeper reorg with its default keep_versions
GROUP = 20              # blocks per database transaction while the client catches up
WAITING_BLOCKS = 100    # a payment that is in no block after so many needs a person


class Retry(Exception):
    """This round cannot be finished. Nothing is wrong with the data; a later round repeats it."""


class Stop(Exception):
    """The client must not go on before a person has found out why."""


class Node:
    """The few requests that the client makes. What a block id stands for never changes."""

    def __init__(self, url="http://127.0.0.1:9099"):
        self.connection = http.client.HTTPConnection(urllib.parse.urlsplit(url).netloc, timeout=30)

    def call(self, path, body=None):
        """One request: status, Retry-After in seconds and the JSON answer."""
        headers = {} if body is None else {"Content-Type": "application/octet-stream"}
        try:
            self.connection.request("GET" if body is None else "POST", path, body, headers)
            response = self.connection.getresponse()
            return response.status, int(response.getheader("Retry-After", 1)), json.loads(response.read())
        except (OSError, http.client.HTTPException, ValueError) as error:
            self.connection.close()  # a late answer must not be taken for the next one
            raise Retry(f"{path}: {error!r}") from error

    def get(self, path, tries=5):
        for left in reversed(range(tries)):
            try:
                status, wait, answer = self.call(path)
            except Retry:
                if not left:
                    raise
                status, wait = 503, 1
            if status == 200:
                return answer
            if not (status == 429 or status >= 500) or not left:
                raise Retry(f"{path}: {status}")
            time.sleep(wait)

    def ready(self):
        return self.call("/api/v1/node/readiness")[0] == 200

    def tip(self):
        """The newest block that the node has checked and applied."""
        block = self.get("/api/v1/node/tip")["best_full_block"]
        if not block["height"]:
            raise Retry("the node has just started")
        return block["height"], block["header_id"]

    def parent(self, block):
        height, header_id = block
        header = self.get(f"/api/v1/chain/headers/{header_id}")
        if (header["height"], header["header_id"]) != block:
            raise Stop(f"the node returned another header for {header_id}")
        return height - 1, header["parent_id"]

    def transactions(self, header_id):
        return self.get(f"/api/v1/chain/blocks/{header_id}/transactions")["items"]


class Client:
    def __init__(self, node, database, confirmations=30, assets=("ERG",), warn=print):
        self.node, self.confirmations, self.assets, self.warn = node, confirmations, set(assets), warn
        self.db = sqlite3.connect(database, isolation_level=None)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute("PRAGMA synchronous = EXTRA")  # a commit also survives a power cut
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE name = 'transactions'").fetchone():
            self.db.executescript("BEGIN;" + SCHEMA + "COMMIT;")
        self.deep_enough = 0  # height of the newest block with enough confirmations, set by each round
        self.sent = None

    def one(self, query, *values):
        return self.db.execute(query, values).fetchone()

    def newest(self):
        return self.one("SELECT height, header_id FROM blocks ORDER BY height DESC LIMIT 1")

    @contextmanager
    def transaction(self, newest=None):
        """All or nothing. With `newest`: only if no other copy of the client moved the chain meanwhile."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if newest and self.newest() != newest:
                raise Retry("another copy of this client is running")
            yield self.db
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    # ---- following the chain ----

    def start(self, first_height=None):
        """The first row: the applied block at `first_height`. Deposits are looked for above it."""
        if self.newest():
            return
        if not self.node.ready():
            raise Retry("the node is not ready")
        block = self.node.tip()
        first_height = max(1, block[0] - FIRST_ROW_DEPTH) if first_height is None else first_height
        if not 1 <= first_height <= block[0]:
            raise Stop(f"the first height must be from 1 to {block[0]}")
        while block[0] > first_height:
            block = self.node.parent(block)
        with self.transaction() as db:
            if not self.newest():
                db.execute("INSERT INTO blocks VALUES (?, ?)", block)

    def round(self):
        """One round. True when it is finished, False when the next one should follow at once."""
        # Step 1: a node that is behind can report an old tip.
        if not self.node.ready():
            raise Retry("the node is not ready")
        # Step 2: the applied chain is this block and its ancestors, whatever the node does meanwhile.
        tip = self.node.tip()
        # Step 3: walk from the tip through parent ids to a stored block. The rows are read once: another
        # copy of the client can remove some and add them again meanwhile.
        rows = self.db.execute("SELECT height, header_id FROM blocks ORDER BY height DESC LIMIT ?",
                               (MAX_UNDO + 1,)).fetchall()
        newest, oldest, block, new = rows[0], rows[-1], tip, []
        while block not in rows:
            if block[0] <= oldest[0]:
                raise Stop(f"the node's chain holds none of the newest {len(rows)} stored blocks, "
                           f"from height {oldest[0]} to {newest[0]}")
            new.append(block)
            block = self.node.parent(block)
        # Step 4: the rows above that block are replaced, but only when another block took their place.
        if new and newest != block:
            self.undo(newest, block)
            newest = block
        # Step 5: read the new blocks, oldest first, and store them in groups.
        while new:
            group = [new.pop() for _ in range(min(GROUP, len(new)))]
            contents = [self.node.transactions(header_id) for _, header_id in group]
            with self.transaction(newest) as db:
                for (height, header_id), transactions in zip(group, contents):
                    db.execute("INSERT INTO blocks VALUES (?, ?)", (height, header_id))
                    for transaction in transactions:
                        self.record(db, height, transaction)
            newest = group[-1]
        # Step 6: credit, but only against the tip of this moment.
        if self.node.tip() != tip:
            return False
        self.deep_enough = tip[0] - self.confirmations + 1
        if self.one("SELECT 1 FROM ledger WHERE NOT reviewed"):
            self.warn("credits and payments wait until a person has reviewed the reversals")
            return True
        with self.transaction(newest) as db:
            add, deep_enough = "INSERT INTO ledger (customer, asset, amount, kind, reference)", (self.deep_enough,)
            db.execute(f"{add} SELECT customer, asset, amount, 'deposit', box_id FROM deposits "
                       "WHERE NOT credited AND height <= ?", deep_enough)
            db.execute("UPDATE deposits SET credited = 1 WHERE NOT credited AND height <= ?", deep_enough)
            cancelled = "payment IN (SELECT payment FROM transactions WHERE cancels AND height <= ?)"
            db.execute(f"{add} SELECT customer, asset, amount, 'refund', payment FROM payments "
                       f"WHERE NOT refunded AND {cancelled}", deep_enough)
            db.execute(f"UPDATE payments SET refunded = 1 WHERE NOT refunded AND {cancelled}", deep_enough)
        self.send(tip)
        return True

    def undo(self, newest, common):
        """Step 4: remove the rows above `common`, and take back what was credited for them."""
        take = "INSERT INTO ledger (customer, asset, amount, kind, reference, reviewed) SELECT customer, asset, -amount"
        refunded = "refunded AND payment IN (SELECT payment FROM transactions WHERE height > ?)"
        with self.transaction(newest) as db:
            taken_back = db.execute(f"{take}, 'reversal', box_id, 0 FROM deposits WHERE credited AND height > ?",
                                    common[:1]).rowcount
            taken_back += db.execute(f"{take}, 'reversal', payment, 0 FROM payments WHERE {refunded}",
                                     common[:1]).rowcount
            db.execute(f"UPDATE payments SET refunded = 0 WHERE {refunded}", common[:1])
            db.execute("DELETE FROM deposits WHERE height > ?", common[:1])
            db.execute("UPDATE transactions SET height = NULL WHERE height > ?", common[:1])
            db.execute("DELETE FROM blocks WHERE height > ?", common[:1])
        self.warn(f"{newest[0] - common[0]} blocks above {common[0]} were replaced; {taken_back} credits taken back")

    def record(self, db, height, transaction):
        """Step 5: the deposits and own payments of one transaction."""
        tx_id = transaction["tx_id"]
        db.execute("UPDATE transactions SET height = ? WHERE tx_id = ?", (height, tx_id))
        found = [(index, output, *customer) for index, output in enumerate(transaction["outputs"])
                 if (customer := self.one("SELECT customer FROM addresses WHERE address = ?", output["address"]))]
        if not found:
            return
        # Not every output is new money: a box can be charged for storage, and only you can move a deposit.
        charged = [self.charged(spent) for spent in transaction["inputs"]]
        moved = any(index is None and self.one("SELECT 1 FROM deposits WHERE box_id = ?", spent["box_id"])
                    for index, spent in zip(charged, transaction["inputs"]))
        for index, output, customer in found:
            if moved or index in charged:
                reason = "your own transfer" if moved else "an old box after storage rent"
                self.warn(f"not credited: output {index} of {tx_id} is {reason}")
                continue
            amounts = Counter(ERG=int(output["value"]))
            for asset in output["assets"]:  # one output can list a token twice
                amounts[asset["token_id"]] += int(asset["amount"])
            db.executemany("INSERT INTO deposits (box_id, asset, amount, customer, tx_id, height) "
                           "VALUES (?, ?, ?, ?, ?, ?)",
                           [(output["box_id"], asset, amount, customer, tx_id, height)
                            for asset, amount in amounts.items() if asset in self.assets])

    @staticmethod
    def charged(spent):
        """Storage rent: the output that a miner created in place of this input, or None for any other input."""
        proof = spent["spending_proof"]
        value = bytes.fromhex(proof["extension"].get("127", ""))
        if proof["proof_bytes"] or value[:1] != b"\3":
            return None
        number = sum((byte & 127) << 7 * position for position, byte in enumerate(value[1:]))
        return None if number & 1 else number >> 1

    def add_address(self, address, customer):
        """Save it before the customer sees it: blocks that are already read are not read again."""
        with self.transaction() as db:
            if self.one("SELECT customer FROM addresses WHERE address = ?", address) != (customer,):
                db.execute("INSERT INTO addresses VALUES (?, ?)", (address, customer))

    # ---- payments ----

    def request_payment(self, payment, customer, address, asset, amount):
        """Take the money off the customer's balance. A repeated request with the same number does nothing."""
        with self.transaction() as db:
            known = self.one("SELECT customer, address, asset, amount FROM payments WHERE payment = ?", payment)
            if known:
                if known != (customer, address, asset, amount):
                    raise ValueError(f"payment {payment} is another one: {known}")
                return
            if amount <= 0 or self.balances()[customer, asset] < amount:
                raise ValueError("the balance is too small")
            db.execute("INSERT INTO payments (payment, customer, address, asset, amount) VALUES (?, ?, ?, ?, ?)",
                       (payment, customer, address, asset, amount))
            db.execute("INSERT INTO ledger (customer, asset, amount, kind, reference) "
                       "VALUES (?, ?, ?, 'payment', ?)", (customer, asset, -amount, payment))

    def unsigned(self):
        """Payments that have no transaction yet: number, address, asset, amount."""
        return self.db.execute("SELECT payment, address, asset, amount FROM payments WHERE guard IS NULL").fetchall()

    def store_transaction(self, payment, tx_id, signed, inputs, cancels=False):
        """Store a signed transaction before anyone else sees it. Only stored ones are ever sent.

        `cancels`: it pays yourself. When it is final, a round gives the customer the money back.
        """
        if self.one("SELECT 1 FROM transactions WHERE tx_id = ?", tx_id):
            return
        status, _, answer = self.node.call("/api/v1/transactions/check", signed)
        if status != 200 or answer["tx_id"] != tx_id:
            raise ValueError(f"the node does not accept {tx_id}: {status} {answer}")
        with self.transaction() as db:
            guard, = self.one("SELECT guard FROM payments WHERE payment = ?", payment)
            if guard is None:
                db.execute("UPDATE payments SET guard = ? WHERE payment = ?", (inputs[0], payment))
            elif guard not in inputs:
                raise ValueError(f"every transaction for {payment} must spend {guard}")
            for box_id in inputs:
                owner = self.one("SELECT payment FROM payment_inputs WHERE box_id = ?", box_id)
                if owner and owner != (payment,):
                    raise ValueError(f"{box_id} belongs to payment {owner[0]}")
                db.execute("INSERT OR IGNORE INTO payment_inputs VALUES (?, ?)", (box_id, payment))
            db.execute("INSERT INTO transactions (tx_id, payment, cancels, signed, stored_at) VALUES (?, ?, ?, ?, ?)",
                       (tx_id, payment, cancels, signed, self.newest()[0]))

    def send(self, tip):
        """Step 7: once per tip, send again what is in no block. The answer never decides anything."""
        waiting = self.db.execute(
            "SELECT payment, tx_id, signed, stored_at FROM transactions AS t JOIN payments USING (payment) WHERE NOT "
            "refunded AND NOT EXISTS (SELECT 1 FROM transactions WHERE payment = t.payment AND (height IS NOT NULL "
            "OR attempt > t.attempt))").fetchall()
        if self.sent == (tip, waiting):
            return
        self.sent = tip, waiting
        for payment, tx_id, signed, stored_at in waiting:
            try:
                status, _, answer = self.node.call("/api/v1/transactions/submit", signed)
            except Retry as lost:
                status, answer, self.sent = None, lost, None  # it may have arrived; the next round repeats it
            if tip[0] - stored_at > WAITING_BLOCKS:
                self.warn(f"payment {payment} is in no block since height {stored_at}: {status} {answer}")

    def final(self, payment):
        """The transaction of the payment that has enough confirmations, or None."""
        row = self.one("SELECT tx_id FROM transactions WHERE payment = ? AND height <= ?", payment, self.deep_enough)
        return row and row[0]

    # ---- for people ----

    def balances(self):
        rows = self.db.execute("SELECT customer, asset, sum(amount) FROM ledger GROUP BY customer, asset")
        return Counter({(customer, asset): amount for customer, asset, amount in rows})

    def unreviewed(self):
        """Reversals that nobody has looked at: entry, customer, asset, amount, box id."""
        return self.db.execute(
            "SELECT entry, customer, asset, amount, reference FROM ledger WHERE NOT reviewed ORDER BY entry").fetchall()

    def reviewed(self, last_entry):
        """Up to this entry, so that a reversal which came meanwhile still waits."""
        self.db.execute("UPDATE ledger SET reviewed = 1 WHERE entry <= ?", (last_entry,))

    def run(self, first_height=None):
        while True:
            try:
                self.start(first_height)
                finished = self.round()
            except Retry as reason:
                self.warn(f"try again: {reason}")
                finished = True
            if finished:
                time.sleep(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database")
    parser.add_argument("--node", default="http://127.0.0.1:9099")
    parser.add_argument("--confirmations", type=int, default=30)
    parser.add_argument("--token", action="append", default=[], help="id of a token to credit besides ERG")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run").add_argument("--first-height", type=int)
    address = commands.add_parser("address")
    address.add_argument("address")
    address.add_argument("customer")
    commands.add_parser("status")
    commands.add_parser("reviewed").add_argument("last_entry", type=int)
    options = parser.parse_args()
    client = Client(Node(options.node), options.database, options.confirmations,
                    assets=("ERG", *options.token), warn=lambda text: print(text, file=sys.stderr, flush=True))
    if options.command == "run":
        try:
            client.run(options.first_height)
        except Stop as reason:
            sys.exit(f"stopped, a person has to look at this: {reason}")
    elif options.command == "address":
        client.add_address(options.address, options.customer)
    elif options.command == "reviewed":
        client.reviewed(options.last_entry)
    else:
        print("newest block:", client.newest())
        for (customer, asset), amount in sorted(client.balances().items()):
            print(f"{customer} {asset} {amount}" + (" NEGATIVE" if amount < 0 else ""))
        for reversal in client.unreviewed():
            print("reversal to review, entry", *reversal)


if __name__ == "__main__":
    main()
