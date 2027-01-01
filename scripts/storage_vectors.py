"""Build the small storage-v1 examples independently of the Rust codecs.

With no arguments, compare every byte with the files in the repository.
Use --write explicitly when reviewing a change to the draft.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parents[1] / "test-vectors"
VECTORS = ROOT / "storage-v1"
DICTIONARY = b"Ergo file test. " * 8
PAGE = 4096


def h(data):
    return hashlib.blake2b(data, digest_size=32).digest()


def le(fmt, *values):
    return struct.pack("<" + fmt, *values)


def crc(data):
    return le("I", zlib.crc32(data))


def v(n):
    assert 0 <= n < 2**64
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + v(n >> 7)


def fields(*numbers):
    return b"".join(map(v, numbers))


def page(i, kind, payload):
    assert len(payload) <= 4080
    start = le("4sIBBH", b"EIP1", i, kind, 0, len(payload)) + payload
    data = start.ljust(4092, b"\0")
    return data + crc(data)


def seal(pages):
    # All examples fit in a single group. One deliberately needs two lanes.
    assert 0 < len(pages) <= 16384
    parity = [0] * ((len(pages) + 63) // 64)
    for i, p in enumerate(pages):
        assert len(p) == PAGE
        parity[i % len(parity)] ^= int.from_bytes(p, "little")
    checks = b"".join(map(crc, pages))
    return b"".join(pages) + checks + b"".join(p.to_bytes(PAGE, "little") for p in parity)


STORE_ID = bytes(range(16))


def block_header(stream, number):
    prefix = le("8sHBBQI32s16sI", b"ERGOBLK1", 1, stream, 0, number,
                len(DICTIONARY), h(DICTIONARY), STORE_ID, 0)
    assert len(prefix) == 76
    return (prefix + crc(prefix) + DICTIONARY).ljust(PAGE, b"\0")


def part(kind, height, header, root, data, start=0, end=None):
    section_id = h(bytes([kind]) + header + root)
    chunk = data[start:end]
    entry = le("32sB3xIIII", section_id, kind, height, start, len(data), len(chunk))
    return entry, chunk, height


def frame(stream, parts, zstd=False, backref=False):
    table = b"".join(p[0] for p in parts)
    plain = b"".join(p[1] for p in parts)
    heights = [p[2] for p in parts]
    encoded = plain
    if backref:
        # A fixed standard frame with one match against the raw dictionary.
        # zstd -3 --no-check --stream-size=128 -D dictionary
        assert zstd and plain == DICTIONARY
        encoded = bytes.fromhex("28b52ffd20803d00000001007da40a08")
    elif zstd:
        # Standard single-segment Zstd frame with one final literal block.
        # No dependency on the compressor build or its choice of matches.
        assert 0 < len(plain) < 256
        block = (1 | len(plain) << 3).to_bytes(3, "little")
        encoded = bytes.fromhex("28b52ffd20") + bytes([len(plain)]) + block + plain
    prefix = le("4sBBHIIII", b"EGF1", zstd, stream, len(parts),
                len(plain), len(encoded), min(heights), max(heights)) + crc(plain)
    return prefix + crc(prefix + table + encoded) + table + encoded


def index_header(kind, head, root, count, first=1):
    data = le("HBBII32sQQQQIQ", 1, kind, 0, first, first + 1, head,
              first - 1, 2, 2 * (first - 1), 4, root, count)
    assert len(data) == 88
    return page(0, 0, data)


def leaf(entries):
    prev = b""
    data = le("H", len(entries))
    for key, value in sorted(entries.items()):
        assert key > prev
        n = 0
        while n < len(prev) and prev[n] == key[n]:
            n += 1
        data += fields(n, len(key) - n) + key[n:] + v(1 + len(value)) + value
        prev = key
    return page(1, 3, data)


def manifest(head, directory, run):
    prefix = le("8sH2xQI32sQQI", b"ERGOIDX1", 1, 1, 2, head, 2, 4, 2)
    for kind, pages, data in [(1, 3, directory), (2, 2, run)]:
        prefix += le("B3xIII32s", kind, 1, 2, pages, h(data))
    return prefix + h(prefix)


def branches(head):
    """A structural example with a prefix, a deletion and a two-page value."""
    def key(i):
        return b"\x27" + bytes(31) + bytes([i])

    def token(n):
        return bytes(32) + fields(1, 0, n) + b"d" * n + le("i", 0)

    def entry(common, suffix, data):
        return fields(common, len(suffix)) + suffix + v(1 + len(data))

    short, long = token(2100), token(4200)
    gone = b"\x20" + bytes(32)
    first = (le("H", 3) + fields(0, len(gone)) + gone + v(0)
             + entry(0, key(1), short) + short
             + entry(32, b"\x02", long) + le("I", 2))
    second = le("H", 1) + entry(0, key(3), short) + short
    root = (le("H", 2) + v(33) + gone + le("IQ", 1, 3)
            + v(33) + key(3) + le("IQ", 4, 1))
    return seal([index_header(2, head, 5, 4, first=3), page(1, 3, first),
                 page(2, 5, long[:4080]), page(3, 5, long[4080:]),
                 page(4, 3, second), page(5, 4, root)])


def tokens(head):
    """Structural fixture for token history, live listings and ordering."""
    a, k, box = h(b"address"), h(b"token"), h(b"box")
    number = (2).to_bytes(8, "big")
    rows = {
        b"\x13" + k + number + b"\x00": b"",
        b"\x13" + k + number + b"\x01": b"",
        b"\x20" + box: fields(2, 1000000, 2, 1, 150) + a + fields(0, 2) + k + v(100) + k + v(200),
        b"\x23" + k + number: b"",
        b"\x26" + a + k: v(300) + number + bytes(4),
    }
    return seal([index_header(2, head, 1, len(rows)), leaf(rows)])


def two_lanes():
    """One full literal section and a dictionary-dependent legacy section."""
    data = block_header(1, 3)
    literal = bytes(range(256)) * 1008  # 63 pages
    data += frame(1, [part(0, 0, bytes(32), h(literal), literal)])
    copied = part(0, 0, bytes(32), h(DICTIONARY), DICTIONARY)
    data += frame(1, [copied], zstd=True, backref=True)
    data = data.ljust(65 * PAGE, b"\0")
    return seal([data[i:i + PAGE] for i in range(0, len(data), PAGE)])


def mainnet():
    blocks = json.loads((ROOT / "mainnet/blocks_1_5.json").read_bytes())
    headers = json.loads((ROOT / "mainnet/headers_1_10.json").read_bytes())
    for height, (block, hdr) in enumerate(zip(blocks[:2], headers), 1):
        header = bytes.fromhex(hdr["bytes"])
        head = h(header)
        assert head.hex() == block["headerId"] == hdr["id"]
        tx, = block["transactions"]
        wire = bytes.fromhex(tx["bytes"])
        assert h(wire).hex() == tx["id"]  # Both spending proofs are empty.
        ext = block["extension"]
        payload = head + v(len(ext["fields"]))
        for k, val in ext["fields"]:
            value = bytes.fromhex(val)
            payload += bytes.fromhex(k) + bytes([len(value)]) + value
        yield height, head, header[65:97], wire, bytes.fromhex(ext["digest"]), payload


def add_rows(table, height, wire, outputs):
    """First two coinbases have one input, no tokens, two outputs."""
    assert len(wire) == 341 and wire[:1] == b"\x01"
    assert wire[33:38] == b"\0\0\0\0\x02"
    txid = h(wire)
    tx = height - 1
    table[b"\x02" + txid[:8] + v(tx)] = b""
    if height == 2:
        assert wire[1:33] == outputs[0]
        table[b"\x03" + bytes(8)] = fields(1, 0)
    for ordinal, candidate in enumerate([wire[38:278], wire[278:]]):
        number = len(outputs)
        box = candidate + txid + v(ordinal)
        box_id = h(box)
        outputs.append(box_id)
        # Tree bytes follow the value and precede height, token and register counts.
        cut = 9 if ordinal == 0 else 6
        amount, tree = candidate[:cut], candidate[cut:-3]
        assert candidate[-3:] == bytes([height, 0, 0])
        body = bytes.fromhex("d19683" if ordinal == 0 else "ea02d192")
        address, template = h(tree), h(tree[tree.index(body):])
        n = number.to_bytes(8, "big")
        table[b"\x01" + box_id[:8] + v(number)] = b""
        table[b"\x10" + address + n] = b""
        table[b"\x11" + address + tx.to_bytes(8, "big")] = b""
        table[b"\x12" + template + n] = b""
        if number == 0:
            continue  # Spent by the second coinbase.
        table[b"\x20" + box_id] = (
            v(number) + amount + fields(height, height, len(box))
            + address + b"\x01" + template + v(0)
        )
        table[b"\x21" + address + n] = b""
        table[b"\x22" + template + n] = b""
        table[b"\x24" + height.to_bytes(4, "big") + n] = box_id + amount + v(len(box))
        table[b"\x25" + address] = amount


def examples():
    body_frames, entries, outputs = [], {}, []
    stream = offsets = b""
    for height, head, root, wire, ext_root, ext in mainnet():
        add_rows(entries, height, wire, outputs)
        tx_bytes = head + v(1) + wire
        if height == 1:
            first = part(102, 1, head, root, tx_bytes, end=139)
            body_frames.append((1, frame(1, [first], zstd=True)))
        remaining = part(102, height, head, root, tx_bytes, 139 if height == 1 else 0)
        extension = part(108, height, head, ext_root, ext)
        body_frames.append((height, frame(1, [remaining, extension])))
        offsets += le("III", len(stream), height - 1, (height - 1) * 2)
        stream += head + bytes([1]) + fields(33, 1, len(wire), len(wire))
        # Transaction ID, token table count, output count and lengths,
        # input count and length, input box number (genesis at height 1).
        stream += h(wire) + fields(1, 0, 2, 240, 63, 1, 34, 0)
    directory = seal([index_header(1, head, 0, 2), page(1, 1, offsets), page(2, 2, stream)])
    run = seal([index_header(2, head, 1, len(entries)), leaf(entries)])
    fixture = {"directory.idx": directory, "run.idx": run,
               "manifest.bin": manifest(head, directory, run),
               "branches.idx": branches(head), "tokens.idx": tokens(head),
               "two-lanes.blk": two_lanes()}
    proof = b"example"
    proof_data = head + v(len(proof)) + proof
    part_p = part(104, 2, head, h(proof), proof_data)
    p_frames = [(2, frame(2, [part_p], zstd=True))]
    catalog = {
        "state_meta": {"block_files": (le("H", 1) + STORE_ID
                                       + h(DICTIONARY) + le("Q", 3)).hex()},
        "block_files_v1": {}, "block_frames_v1": {},
        "block_by_id_v1": {"ff" * 32: "00"},
        "block_removed_v1": {"3": 6, "8": 9},
        "block_links_v1": {"1": len(body_frames) + 2, "2": len(p_frames)},
        "block_side_height_v1": {(struct.pack(">I", 1) + first[0][:32]).hex(): ""},
        "block_active_v1": {},
    }
    # A by-ID override of the split transaction, as during a fork.
    refs = b""
    offset = PAGE
    for _, raw in body_frames[:2]:
        refs += le("QII", 1, offset, len(raw)) + h(raw)
        offset += len(raw)
    override = le("BBII", 1, 102, 1, 374) + v(2) + refs
    catalog["block_by_id_v1"][first[0][:32].hex()] = override.hex()
    for number, frames in [(1, body_frames), (2, p_frames)]:
        data = block_header(number, number)
        for height, raw in frames:
            locator = struct.pack(">BIQI", number, height, number, len(data))
            value = le("II", height, len(raw)) + h(raw)
            catalog["block_frames_v1"][locator.hex()] = value.hex()
            if number == 2:
                key = struct.pack(">QI", number, len(data))
                count, = struct.unpack_from("<H", raw, 6)
                prefix = raw[:32 + count * 52]
                catalog["block_active_v1"][key.hex()] = (h(raw) + prefix).hex()
            data += raw
        if number == 1:
            data = seal([data[:PAGE], data[PAGE:].ljust(PAGE, b"\0")])
            row = le("BBI", 1, 1, 2 * PAGE) + h(data)
        else:
            row = le("BBI", 2, 0, len(data)) + bytes(32)
            data = data.ljust(2 * PAGE, b"\0")
        catalog["block_files_v1"][str(number)] = row.hex()
        fixture["body.blk" if number == 1 else "proof.blk"] = data
    catalog["box_ids"] = [b.hex() for b in outputs]
    fixture["catalog.json"] = (json.dumps(catalog, indent=2) + "\n").encode()
    return fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, expected in examples().items():
        path = VECTORS / name
        if args.write:
            path.write_bytes(expected)
        elif not path.is_file() or path.read_bytes() != expected:
            raise SystemExit(f"storage example differs at {name}")
        print(name, len(expected), h(expected).hex())


if __name__ == "__main__":
    main()
