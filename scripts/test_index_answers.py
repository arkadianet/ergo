"""Coverage of the recorded HTTP surface and of the comparison rules."""
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import index_answers as answers


KEYS = dict(box="b"*64, spent="c"*64, tx="d"*64, token="e"*64,
            block="f"*64, address="address", template="a"*64, tree="0008cd",
            box_index=42, tx_index=7, boxes=200, txs=98, maturity=1_052_000)


class Fixture:
    def __init__(self):
        self.tip = "a"
        self.cursor = "opaque+/=="
        self.paths = []

    def anchor(self):
        return {"bestFullHeaderId": self.tip, "fullHeight": 12, "stateRoot": "root"}

    def read(self, path, body):
        self.paths.append(path)
        if path.endswith("/abc"):
            status = 400
        elif path.endswith("cursor=!") or ("&order=asc&state=all" in path and
                                           ("/by-template/" in path or "/by-token/" in path)):
            status = 400
        elif path.endswith(("0"*64, "/byIndex/200", "/byIndex/98")) or "/mempool/transactions/" in path:
            status = 404
        else:
            status = 200
        data = {"items": [{"value": "9007199254740993"}, {"value": None}]}
        if "/holders?" in path and "cursor=" not in path:
            data["page"] = {"has_more": True, "next_cursor": self.cursor}
        return {"body": data, "type": "application/json", "status": status}


class IndexAnswers(unittest.TestCase):
    def test_each_registered_blockchain_method_including_both_range_verbs(self):
        src = Path(__file__).resolve().parents[1] / "ergo-api" / "src" / "server"
        seen = {(("GET" if body is None else "POST"), path.split("?")[0])
                for _, path, body, _ in answers.queries(KEYS) if path.startswith("/blockchain/")}
        routes = set()
        for file in ("scala_api.rs", "rust_api.rs"):
            source = (src / file).read_text()
            for path, verbs in re.findall(
                    r'\.route\(\s*"(/blockchain/[^"]+)",\s*"[^"]+",\s*&\[([^\]]+)\]', source):
                pattern = re.sub(r"\{[^}]+\}", "[^/]+", path)
                for verb in re.findall(r'"(\w+)"', verbs):
                    routes.add((verb.upper(), pattern))
        self.assertGreaterEqual(len(routes), 27)
        for verb, pattern in routes:
            self.assertTrue(any(v == verb and re.fullmatch(pattern, p) for v, p in seen),
                            (verb, pattern))
        for verb, path in seen:
            self.assertTrue(any(v == verb and re.fullmatch(p, path) for v, p in routes),
                            (verb, path))

    def test_native_index_queries(self):
        seen = {("GET" if body is None else "POST", path.split("?")[0])
                for _, path, body, _ in answers.queries(KEYS)}
        for suffix in ("indexer/status", "boxes/" + KEYS["box"],
                       "boxes/by-address/address", "boxes/by-template/" + KEYS["template"],
                       "boxes/by-token/" + KEYS["token"], "boxes/storage-rent",
                       "addresses/address/balance", "addresses/address/transactions",
                       "tokens/" + KEYS["token"], "tokens/" + KEYS["token"] + "/holders",
                       "transactions/" + KEYS["tx"], "transactions/" + KEYS["tx"] + "/status",
                       "mempool/transactions", "mempool/transactions/" + KEYS["tx"]):
            self.assertIn(("GET", "/api/v1/" + suffix), seen)
        self.assertIn(("POST", "/api/v1/boxes/by-ergo-tree"), seen)

    def test_json_distinctions(self):
        self.assertIsNone(answers.first_difference({"a": 4, "b": [1]}, {"b": [1], "a": 4}))
        for old, new in ((None, 0), (False, 0), ("123", 123), ([1, 2], [2, 1]),
                         ({"n": None}, {}), ([1], []), (2**63, 2**63+1)):
            self.assertIsNotNone(answers.first_difference(old, new))
        for bad in ('{"n": 1, "n": 2}', '[NaN]'):
            with self.assertRaises(ValueError):
                answers.parse(bad)

    def record(self):
        with patch.object(answers, "discover", return_value=KEYS):
            return answers.run(Fixture())

    def test_replay_checks_status_body_and_coverage(self):
        for key, message in (("status", "status"), ("body", "body")):
            old = self.record()
            old["answers"]["v1-box"]["response"][key] = 418
            with self.assertRaisesRegex(ValueError, message):
                answers.run(Fixture(), old)
        old = self.record()
        old["answers"]["extra"] = {}
        with self.assertRaisesRegex(ValueError, "coverage"):
            answers.run(Fixture(), old)

    def test_replays_old_cursor_and_never_sends_a_request_from_the_recording(self):
        old = self.record()
        node = Fixture()
        self.assertEqual(answers.run(node, old), old)
        node.cursor = "new"
        with self.assertRaisesRegex(ValueError, "next_cursor"):
            answers.run(node, old)
        self.assertIn("/api/v1/tokens/" + KEYS["token"] + "/holders?limit=1&cursor=opaque%2B%2F%3D%3D",
                      node.paths)
        old["answers"]["v1-box"]["request"]["path"] = "/different"
        with self.assertRaisesRegex(ValueError, "request changed"):
            answers.run(node, old)
        self.assertNotIn("/different", node.paths)

    def test_rejects_a_different_or_moving_tip(self):
        old = self.record()
        node = Fixture()
        node.tip = "b"
        with self.assertRaisesRegex(ValueError, "different applied chain"):
            answers.run(node, old)
        self.assertFalse(node.paths)
        with patch.object(node, "anchor", side_effect=[old["anchor"], node.anchor()]):
            with self.assertRaisesRegex(ValueError, "chain changed"):
                answers.run(node, old)


if __name__ == "__main__":
    unittest.main()
