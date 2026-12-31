#!/usr/bin/env python3
"""Record and check index-backed HTTP answers on a stopped-at-tip test chain.

Use a separate node on loopback, with the index caught up, peers disconnected
and its mempool empty. The only POSTs below are read queries. Never take
arbitrary request paths or HTTP verbs from a recording.
"""
import argparse
import hashlib
import http.client
import json
import sys
import time
from pathlib import Path
from urllib.parse import quote


def unique(fields):
    obj = dict(fields)
    if len(obj) != len(fields):
        raise ValueError("duplicate JSON key")
    return obj


def invalid_number(text):
    raise ValueError(f"invalid JSON number {text}")


def parse(text):
    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)


def normalized(value):
    # Keep type distinctions such as false vs 0, plus array order and nulls.
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":"))


class Node:
    def __init__(self, port):
        self.port = port

    def read(self, path, body=None):
        method = "GET" if body is None else "POST"
        data = None if body is None else normalized(body).encode()
        for delay in (0, 1, 2, 4):
            if delay:
                time.sleep(delay)
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
            try:
                c.request(method, path, data, {"Content-Type": "application/json"})
                response = c.getresponse()
                raw = response.read()
                status = response.status
                media = response.getheader("Content-Type", "").split(";")[0]
            finally:
                c.close()
            if status == 429:
                continue
            if status >= 500:
                raise ValueError(f"{method} {path} returned {status}")
            text = raw.decode()
            content = parse(text) if media == "application/json" else text
            return {"status": status, "type": media, "body": content}
        raise ValueError(f"rate limited on {path}")

    def get(self, path):
        answer = self.read(path)
        if answer["status"] != 200:
            raise ValueError(f"GET {path} returned {answer['status']}")
        return answer["body"]

    def anchor(self):
        info = self.get("/info")
        indexed = self.get("/blockchain/indexedHeight")
        if (indexed["status"] != "caughtUp"
                or indexed["indexedHeight"] != indexed["fullHeight"]
                or indexed["fullHeight"] != info["fullHeight"]):
            raise ValueError("need a caught-up index at the applied height")
        if info.get("unconfirmedCount", 0):
            raise ValueError("need an empty mempool")
        return {k: info[k] for k in ("fullHeight", "bestFullHeaderId", "stateRoot")}


def discover(node, explicit):
    """Save the lookup keys separately, so both runs use the old index's keys."""
    ids = [explicit] if explicit else node.get("/blockchain/box/range?limit=100")
    for key in ids:
        box = node.get("/blockchain/box/byId/" + quote(key, safe=""))
        if (box["assets"] and box["ergoTree"].startswith("0008cd")
                and box["spentTransactionId"] is None):
            break
    else:
        raise ValueError("supply --box-id for an indexed unspent P2PK box with a token")
    tx = node.get("/blockchain/transaction/byId/" + box["transactionId"])
    token = box["assets"][0]["tokenId"]
    tree = bytes.fromhex(box["ergoTree"])
    # Establish that this is a positive template query, not an empty page.
    for script in (tree[1:], tree):
        template = hashlib.blake2b(script, digest_size=32).hexdigest()
        page = node.get("/blockchain/box/byTemplateHash/" + template + "?limit=1")
        if page["items"]:
            break
    else:
        raise ValueError("no matching template for the selected box")
    totals = node.get("/api/v1/indexer/status")["totals"]
    rents = node.get("/api/v1/boxes/storage-rent?limit=1")["items"]
    maturity = rents[0]["matures_at_height"] if rents else box["creationHeight"] + 1_051_200
    return {
        "box": box["boxId"], "spent": tx["inputs"][0]["boxId"],
        "box_index": box["globalIndex"], "tx": tx["id"],
        "tx_index": tx["globalIndex"], "block": tx["blockId"],
        "address": box["address"], "tree": box["ergoTree"], "token": token,
        "template": template, "boxes": totals["boxes"], "txs": totals["txs"],
        "maturity": maturity,
    }


def queries(keys):
    """Yield name, path, JSON payload and expected status. None means GET."""
    k = {name: quote(str(v), safe="") for name, v in keys.items()}
    missing = "00" * 32
    b, v = "/blockchain", "/api/v1"
    yield "indexed-height", b + "/indexedHeight", None, 200
    yield "status", v + "/indexer/status", None, 200
    for kind, field, total in (("box", "box", "boxes"), ("transaction", "tx", "txs")):
        base = f"{b}/{kind}"
        yield kind, base + "/byId/" + k[field], None, 200
        yield kind + "-missing", base + "/byId/" + missing, None, 404
        for name, n in (("first", 0), ("known", keys[field+"_index"]),
                        ("middle", keys[total] // 2), ("last", keys[total]-1),
                        ("past", keys[total])):
            yield f"{kind}-{name}", f"{base}/byIndex/{int(n)}", None, 404 if name == "past" else 200
        for name, n in (("first", 0), ("middle", keys[total] // 2),
                        ("last", keys[total]-1), ("past", keys[total])):
            url = f"{base}/range?offset={int(n)}&limit=3"
            yield f"{kind}-range-{name}", url, None, 200
            yield f"{kind}-range-{name}-post", url, {}, 200
    yield "spent", b + "/box/byId/" + k["spent"], None, 200
    yield "block", b + "/block/byHeaderId/" + k["block"], None, 200
    yield "blocks", b + "/block/byHeaderIds", [keys["block"], keys["block"]], 200
    yield "balance", b + "/balance", keys["address"], 200
    yield "balance-get", b + "/balanceForAddress/" + k["address"], None, 200
    yield "token", b + "/token/byId/" + k["token"], None, 200
    yield "tokens", b + "/tokens", [keys["token"], missing, keys["token"]], 200

    for kind in ("box", "box/unspent", "transaction"):
        base = f"{b}/{kind}"
        lookups = [("byAddress/" + k["address"], None), ("byAddress", keys["address"])]
        if kind != "transaction":
            lookups.extend([("byErgoTree", keys["tree"]),
                            ("byTemplateHash/" + k["template"], None),
                            ("byTokenId/" + k["token"], None)])
        for suffix, payload in lookups:
            for offset in (0, 2):
                q = f"?offset={offset}&limit=2"
                if kind == "box/unspent":
                    q += "&sortDirection=" + ("asc" if offset else "desc")
                name = suffix.split("/")[0] + ("-post" if payload else "-get")
                yield f"{kind}-{name}-{offset}", f"{base}/{suffix}{q}", payload, 200
    height = int(keys["maturity"])
    rent = b + "/storageRent/"
    yield "eligible", rent + f"eligibleAt/{height}?limit=3", None, 200
    yield "matures", rent + f"maturesAt/{height}?limit=3", None, 200
    yield "maturity-range", rent + f"maturesInRange?fromHeight={height}&toHeight={height+1}&limit=3", None, 200

    yield "v1-box", v + "/boxes/" + k["box"] + "?decode=true", None, 200
    yield "v1-spent", v + "/boxes/" + k["spent"], None, 200
    yield "v1-balance", v + "/addresses/" + k["address"] + "/balance", None, 200
    yield "v1-token", v + "/tokens/" + k["token"], None, 200
    for path, token in (("boxes", "box"), ("tokens", "token"), ("transactions", "tx")):
        yield f"v1-{token}-missing", f"{v}/{path}/{missing}", None, 404
        yield f"v1-{token}-invalid", f"{v}/{path}/abc", None, 400
    for name, key in (("confirmed", k["tx"]), ("unknown", missing)):
        yield "v1-state-" + name, f"{v}/transactions/{key}/status", None, 200
    yield "v1-tx", v + "/transactions/" + k["tx"], None, 200
    yield "v1-pool-list", v + "/mempool/transactions?limit=2", None, 200
    yield "v1-pool-absent", v + "/mempool/transactions/" + k["tx"], None, 404
    yield "v1-holders", v + "/tokens/" + k["token"] + "/holders?limit=1", None, 200
    for order in ("asc", "desc"):
        q = "?limit=1&order=" + order
        yield "v1-transactions-" + order, v + "/addresses/" + k["address"] + "/transactions" + q, None, 200
        yield "v1-rent-" + order, v + "/boxes/storage-rent" + q, None, 200
        for accessor, payload in (
                ("by-address/" + k["address"], None),
                ("by-template/" + k["template"], None),
                ("by-token/" + k["token"], None),
                ("by-ergo-tree", {"ergo_tree": keys["tree"]})):
            for state in ("all", "unspent"):
                opts = q + "&state=" + state
                if state == "unspent":
                    opts += "&include_unconfirmed=true&exclude_mempool_spent=true"
                name = f"v1-{accessor.split('/')[0]}-{state}-{order}"
                # The full template and token histories are descending only.
                unsupported = (state == "all" and order == "asc"
                               and accessor.startswith(("by-template/", "by-token/")))
                yield name, v + "/boxes/" + accessor + opts, payload, 400 if unsupported else 200
    yield "bad-cursor", v + "/boxes/by-address/" + k["address"] + "?cursor=!", None, 400


def first_difference(want, got, path="$"):
    if type(want) is not type(got):
        return f"{path} expected {type(want).__name__}, got {type(got).__name__}"
    if isinstance(want, dict):
        if want.keys() != got.keys():
            return f"{path} different keys {sorted(want.keys() ^ got.keys())!r}"
        for key in sorted(want):
            difference = first_difference(want[key], got[key], f"{path}.{key}")
            if difference:
                return difference
    elif isinstance(want, list):
        if len(want) != len(got):
            return f"{path} expected length {len(want)}, got {len(got)}"
        for i, (x, y) in enumerate(zip(want, got)):
            difference = first_difference(x, y, f"{path}[{i}]")
            if difference:
                return difference
    elif want != got:
        return f"{path} expected {normalized(want)[:100]}, got {normalized(got)[:100]}"
    return None


def run(node, old=None, box_id=None):
    anchor = node.anchor()
    if old is None:
        keys = discover(node, box_id)
    else:
        if old.get("schema") != 1:
            raise ValueError("unknown recording version")
        if first_difference(old["anchor"], anchor):
            raise ValueError("different applied chain or height")
        keys = old["keys"]
    answers = {}
    problems = []

    def request(name, path, body, expected):
        if name in answers:
            raise ValueError("duplicate request name " + name)
        request_fields = {"method": "GET" if body is None else "POST",
                          "path": path, "body": body}
        if old is not None:
            saved = old["answers"][name]
            if first_difference(saved["request"], request_fields):
                raise ValueError("request changed for " + name)
        result = node.read(path, body)
        answers[name] = {"request": request_fields, "response": result}
        if old is None:
            if result["status"] != expected:
                problems.append(f"{name} expected HTTP {expected}, got {result['status']}")
            return result["body"]
        difference = first_difference(saved["response"], result)
        if difference:
            problems.append(f"{name} {difference}")
        return saved["response"]["body"]

    for name, path, body, expected in queries(keys):
        value = request(name, path, body, expected)
        # Replay the old continuation token even if today's first page moved.
        if path.startswith("/api/v1/") and isinstance(value, dict):
            page = value.get("page") or {}
            if page.get("has_more"):
                cursor = quote(page["next_cursor"], safe="")
                request(name + "-next", path + "&cursor=" + cursor, body, 200)
    if old is not None and answers.keys() != old["answers"].keys():
        raise ValueError("request coverage changed")
    if first_difference(anchor, node.anchor()):
        raise ValueError("chain changed while reading")
    if problems:
        raise ValueError(f"{len(problems)} differing answers\n" + "\n".join(problems))
    return {"schema": 1, "anchor": anchor, "keys": keys, "answers": answers}


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("action", choices=["record", "check"])
    arg.add_argument("file", type=Path)
    arg.add_argument("--port", type=int, required=True, help="isolated node on 127.0.0.1")
    arg.add_argument("--box-id", help="record using a specific unspent P2PK box with a token")
    opts = arg.parse_args()
    if opts.action == "check" and opts.box_id is not None:
        arg.error("check takes all keys from the old recording")
    node = Node(opts.port)
    if opts.action == "record":
        if opts.file.exists():
            arg.error("choose a new recording file")
        data = run(node, box_id=opts.box_id)
        with opts.file.open("x", encoding="utf-8") as output:
            json.dump(data, output, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
            output.write("\n")
    else:
        data = run(node, old=parse(opts.file.read_text(encoding="utf-8")))
    print(f"{opts.action} succeeded for {len(data['answers'])} answers at height "
          f"{data['anchor']['fullHeight']} ({data['anchor']['bestFullHeaderId']})")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, IndexError, http.client.HTTPException) as error:
        sys.exit(f"index answers failed with {error}")
