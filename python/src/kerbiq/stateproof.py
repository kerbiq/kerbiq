"""Post-quantum chain check: transaction -> block -> Algorand state proof (Falcon-1024 + sumhash512).

Port of github.com/algorand/go-stateproof-verification, standard library only. The same logic as
stateproof/src/stateproof.mjs in the KERBIQ repository.
"""
from __future__ import annotations

import base64
import hashlib
import math
from typing import Any, Callable, Optional

INTERVAL = 256          # rounds covered by one state proof
ANCHORS_PER_FILE = 512  # state proofs per anchor file
_GENESIS = base64.b64decode("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=")
_M64 = (1 << 64) - 1


class StateProofError(Exception):
    pass


def _need(cond: Any, msg: str) -> None:
    if not cond:
        raise StateProofError(msg)


def _le(v: int, n: int) -> bytes:
    return int(v).to_bytes(n, "little")


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _sha512_256(b: bytes) -> bytes:
    return hashlib.new("sha512_256", b).digest()


def _b64(s: Optional[str]) -> bytes:
    return base64.b64decode(s or "", validate=True)


# ---------------------------------------------------------------- msgpack (only what Algorand uses)
def msgpack_decode(b: bytes) -> "tuple[Any, dict]":
    """Returns (value, ranges); ranges maps the top-level keys to their raw byte range."""
    pos = 0
    ranges: dict = {}

    def take(n: int) -> bytes:
        nonlocal pos
        _need(pos + n <= len(b), "msgpack: truncated")
        pos += n
        return b[pos - n:pos]

    def num(n: int) -> int:
        return int.from_bytes(take(n), "big")

    def seq(n: int, d: int) -> list:
        return [val(d + 1) for _ in range(n)]

    def mapping(n: int, d: int) -> dict:
        out: dict = {}
        for _ in range(n):
            k = val(d + 1)
            _need(isinstance(k, (str, int)) and k not in out, "msgpack: bad key")
            start = pos
            out[k] = val(d + 1)
            if d == 0:
                ranges[k] = (start, pos)
        return out

    def val(d: int) -> Any:
        _need(d < 16, "msgpack: too deep")
        t = num(1)
        if t < 0x80:
            return t
        if t < 0x90:
            return mapping(t & 15, d)
        if t < 0xA0:
            return seq(t & 15, d)
        if t < 0xC0:
            return take(t & 31).decode("utf-8", "replace")
        if t in (0xC0, 0xC2, 0xC3):
            return {0xC0: None, 0xC2: False, 0xC3: True}[t]
        if t in (0xC4, 0xC5, 0xC6):
            return take(num(1 << (t - 0xC4)))
        if 0xCC <= t <= 0xCF:
            return num(1 << (t - 0xCC))
        if t in (0xD9, 0xDA, 0xDB):
            return take(num(1 << (t - 0xD9))).decode("utf-8", "replace")
        if t in (0xDC, 0xDD):
            return seq(num(2 << (t - 0xDC)), d)
        if t in (0xDE, 0xDF):
            return mapping(num(2 << (t - 0xDE)), d)
        raise StateProofError("msgpack: unsupported type")

    value = val(0)
    _need(pos == len(b), "msgpack: trailing bytes")
    return value, ranges


def _mp(v: Any) -> bytes:
    """Canonical encoding: keys sorted, zero values omitted (Algorand rule)."""
    if isinstance(v, dict):
        items = sorted((k, x) for k, x in v.items() if x)
        _need(len(items) < 16, "msgpack: map too large")
        return bytes([0x80 | len(items)]) + b"".join(_mp(k) + _mp(x) for k, x in items)
    if isinstance(v, str):
        u = v.encode()
        return (bytes([0xA0 | len(u)]) if len(u) < 32 else bytes([0xD9, len(u)])) + u
    if isinstance(v, bytes):
        return (bytes([0xC4, len(v)]) if len(v) < 256 else b"\xc5" + len(v).to_bytes(2, "big")) + v
    _need(isinstance(v, int) and v >= 0, "msgpack: bad value")
    if v < 128:
        return bytes([v])
    for tag, n in ((0xCC, 1), (0xCD, 2), (0xCE, 4), (0xCF, 8)):
        if v < 1 << (8 * n):
            return bytes([tag]) + v.to_bytes(n, "big")
    raise StateProofError("msgpack: number too large")


# ---------------------------------------------------------------- sumhash512 (subset-sum hash, 8 x 1024 matrix)
_TABLE: Optional[list] = None


def _sumhash_table() -> list:
    # One big integer per input byte value: eight 64-bit sums side by side, 80 bits apart so carries never meet.
    raw = hashlib.shake_256(_le(64, 2) + _le(8, 2) + _le(1024, 2) + b"Algorand").digest(65536)
    cols = [sum(int.from_bytes(raw[(i * 1024 + j) * 8:(i * 1024 + j) * 8 + 8], "little") << (80 * i) for i in range(8))
            for j in range(1024)]
    table = []
    for t in range(128):
        row = [0] * 256
        for v in range(1, 256):
            low = v & -v
            row[v] = row[v ^ low] + cols[t * 8 + low.bit_length() - 1]
        table.append(row)
    return table


def sumhash512(m: bytes) -> bytes:
    global _TABLE
    if _TABLE is None:
        _TABLE = _sumhash_table()
    r = len(m) % 64
    d = m + b"\x01" + bytes((48 - r if r < 48 else 112 - r) - 1) + _le(len(m) * 8, 16)
    h = bytes(64)
    for o in range(0, len(d), 64):
        x = sum(row[c] for row, c in zip(_TABLE, h + d[o:o + 64]))
        h = b"".join(((x >> (80 * i)) & _M64).to_bytes(8, "little") for i in range(8))
    return h


# ---------------------------------------------------------------- vector commitments
def _bitrev(i: int, d: int) -> int:
    return int(format(i, f"0{d}b")[::-1], 2) if d else 0


def vector_commitment_root(leaves: dict, hints: list, depth: int, hash_: Callable[[bytes], bytes], size: int) -> bytes:
    _need(leaves and isinstance(depth, int) and 0 <= depth <= 20, "commitment: bad shape")
    _need(all(isinstance(i, int) and 0 <= i < 1 << depth for i in leaves), "commitment: position out of range")
    level = sorted((_bitrev(i, depth), h) for i, h in leaves.items())
    used = 0
    for _ in range(depth):
        nxt, i = [], 0
        while i < len(level):
            pos, h = level[i]
            if i + 1 < len(level) and level[i + 1][0] == pos ^ 1:
                i += 1
                s = level[i][1]
            else:
                _need(used < len(hints), "commitment: path too short")
                s = hints[used] or bytes(size)
                used += 1
            _need(isinstance(s, bytes) and len(s) == size, "commitment: bad node size")
            nxt.append((pos >> 1, hash_(b"MA" + (s + h if pos & 1 else h + s))))
            i += 1
        level = nxt
    _need(used == len(hints), "commitment: path too long")
    return level[0][1]


def _split32(s: Optional[str]) -> list:
    b = _b64(s)
    _need(len(b) % 32 == 0, "path: bad length")
    return [b[i:i + 32] for i in range(0, len(b), 32)]


# ---------------------------------------------------------------- deterministic Falcon-1024
_Q, _N, _BOUND = 12289, 1024, 70265242


def _falcon_s2(sig: bytes) -> list:
    """Decodes the compressed signature polynomial (strict: canonical, no trailing data)."""
    _need(len(sig) > 2 and sig[0] == 0xBA, "falcon: bad header")
    bits = int.from_bytes(sig[2:], "big")
    s = format(bits, f"0{(len(sig) - 2) * 8}b")
    out, p = [], 0
    for _ in range(_N):
        _need(p + 9 <= len(s), "falcon: truncated")
        low, end = int(s[p + 1:p + 8], 2), s.find("1", p + 8)
        _need(0 <= end < p + 24, "falcon: coefficient")
        m = low + 128 * (end - p - 8)
        _need(m <= 2047 and not (m == 0 and s[p] == "1"), "falcon: coefficient")
        out.append(-m if s[p] == "1" else m)
        p = end + 1
    _need(len(s) - p < 8 and "1" not in s[p:], "falcon: trailing data")
    return out


def _falcon_verify(sig: bytes, s2: list, msg: bytes, key: bytes) -> bool:
    if len(key) != 1793 or key[0] != 0x0A:
        return False
    kb = int.from_bytes(key[1:], "big")
    h = [(kb >> (14 * (_N - 1 - i))) & 16383 for i in range(_N)]
    if max(h) >= _Q:
        return False
    salt = bytes([sig[1], 10]) + b"FALCON_DET" + bytes(28)
    stream, c, need = hashlib.shake_256(salt + msg), [], 4096
    raw = stream.digest(need)
    for i in range(0, need, 2):
        v = raw[i] << 8 | raw[i + 1]
        if v < 5 * _Q:
            c.append(v % _Q)
            if len(c) == _N:
                break
    if len(c) < _N:
        return False
    # negacyclic product s2*h mod (x^1024 + 1) through one big-integer multiplication (6 bytes per coefficient)
    def pack(a: list) -> int:
        return int.from_bytes(b"".join((x % _Q).to_bytes(6, "little") for x in a), "little")
    prod = (pack(s2) * pack(h)).to_bytes(12 * _N, "little")
    co = [int.from_bytes(prod[i:i + 6], "little") for i in range(0, 12 * _N, 6)]
    norm = sum(x * x for x in s2)
    for i in range(_N):
        x = (c[i] - co[i] + co[i + _N]) % _Q
        if x > _Q // 2:
            x -= _Q
        norm += x * x
    return norm <= _BOUND


def _constant_time(sig: bytes, s2: list) -> bytes:
    v = 0
    for x in s2:
        v = v << 12 | (x & 4095)
    return bytes([0xDA, sig[1]]) + v.to_bytes(1536, "big")


# ---------------------------------------------------------------- state proof
def message_hash(m: dict) -> bytes:
    return _sha256(b"spm" + _mp({"b": _b64(m["BlockHeadersCommitment"]), "v": _b64(m["VotersCommitment"]), "P": m["LnProvenWeight"],
                                 "f": m["FirstAttestedRound"], "l": m["LastAttestedRound"]}))


def _check_weights(w: int, ln_p: int, nr: int) -> None:
    _need(0 < nr <= 640, "state proof: number of reveals")
    _need(w > 0, "state proof: no weight")
    d, t = w.bit_length() - 1, 45427
    y = w * w + (w << (d + 2)) + (1 << 2 * d)
    x = 3 * 65536 * (w * w - (1 << 2 * d))
    _need(nr * (x + d * (t - 1) * y) >= (256 * t + nr * ln_p) * y, "state proof: not enough signed stake")


def verify_state_proof(message: dict, state_proof: str, anchor: "tuple[bytes, int]") -> int:
    """Verifies one state proof against anchor = (voters commitment, ln proven weight). Returns the number of signatures."""
    first, last = message["FirstAttestedRound"], message["LastAttestedRound"]
    voters, ln_p = anchor
    _need(isinstance(last, int) and last % INTERVAL == 0 and first == last - INTERVAL + 1, "state proof: bad interval")
    _need(len(voters) == 64, "state proof: bad anchor")
    s, _ = msgpack_decode(_b64(state_proof))
    data = message_hash(message)

    def tree(t: dict, max_depth: int) -> "tuple[list, int]":
        _need(t.get("hsh", {}).get("t") == 1 and t.get("td", 0) <= max_depth, "state proof: hash type")
        return t.get("pth") or [], t.get("td", 0)

    weight, positions, reveals = s.get("w", 0), s["pr"], s["r"]
    _check_weights(weight, ln_p, len(positions))
    sigs, parts = {}, {}
    for pos, r in reveals.items():
        g, part = r["s"]["s"], r["p"]
        sig, key, idx = g["sig"], g["vkey"]["k"], g.get("idx", 0)
        cmt, life, w = part["p"]["cmt"], part["p"].get("lf", 0), part.get("w", 0)
        path, depth = tree(g["prf"], 16)
        _need(len(key) == 1793 and len(cmt) == 64 and life > 0 and sig[1] == s.get("v", 0), "state proof: malformed reveal")
        leaf = sumhash512(b"KP" + bytes(2) + _le(last - last % life, 8) + key)
        _need(vector_commitment_root({idx: leaf}, path, depth, sumhash512, 64) == cmt,
              "state proof: one-time key does not belong to the participant")
        s2 = _falcon_s2(sig)
        _need(_falcon_verify(sig, s2, data, key), "state proof: Falcon signature invalid")
        fixed = bytes([depth]) + bytes(64 * (16 - depth)) + b"".join(p or bytes(64) for p in path)
        sigs[pos] = sumhash512(b"sps" + _le(r["s"].get("l", 0), 8) + bytes(2) + _constant_time(sig, s2) + key + _le(idx, 8) + fixed)
        parts[pos] = sumhash512(b"spp" + _le(w, 8) + _le(life, 8) + cmt)
    _need(vector_commitment_root(sigs, *tree(s["S"], 20), sumhash512, 64) == s["c"], "state proof: signature tree")
    _need(vector_commitment_root(parts, *tree(s["P"], 20), sumhash512, 64) == voters, "state proof: signers do not match the anchor")
    seed = hashlib.shake_256(b"spc" + bytes(1) + voters + _le(ln_p, 8) + s["c"] + _le(weight, 8) + data)
    stream, at, limit = seed.digest(8 * (len(positions) * 4 + 256)), 0, (1 << 64) // weight * weight
    for p in positions:
        while True:
            _need(at + 8 <= len(stream), "state proof: sampling")
            z = int.from_bytes(stream[at:at + 8], "little")
            at += 8
            if z < limit:
                break
        coin, r = z % weight, reveals.get(p)
        _need(r is not None and r["s"].get("l", 0) <= coin < r["s"].get("l", 0) + r["p"].get("w", 0), "state proof: sampled signer missing")
    return len(reveals)


# ---------------------------------------------------------------- stamp transaction -> block -> interval
def _address_key(a: str) -> bytes:
    raw = base64.b32decode(a + "======")
    _need(len(raw) == 36, "bad address")
    return raw[:32]


def stamp_transaction_bytes(t: dict, txid: str) -> bytes:
    """Rebuilds the stamp transaction from indexer fields; returns its raw bytes if the ID matches."""
    pay = t.get("payment-transaction") or {}
    _need(t.get("tx-type") == "pay" and not any(t.get(k) for k in ("lease", "group", "rekey-to")) and not pay.get("close-remainder-to"),
          "transaction: not a plain stamp")
    raw = b"TX" + _mp({"amt": pay.get("amount"), "fee": t.get("fee"), "fv": t.get("first-valid"), "gen": t.get("genesis-id"),
                       "gh": _b64(t.get("genesis-hash")), "lv": t.get("last-valid"), "note": _b64(t.get("note")),
                       "rcv": _address_key(pay["receiver"]), "snd": _address_key(t["sender"]), "type": "pay"})
    _need(base64.b32encode(_sha512_256(raw)).decode().rstrip("=") == txid, "transaction: fields do not match the transaction ID")
    return raw


def parse_header(b: bytes) -> dict:
    """Parses algod's ?header-only=true&format=msgpack answer. The hash is computed here, not taken from the node."""
    v, ranges = msgpack_decode(b)
    h = v.get("block") if isinstance(v, dict) else None
    _need(isinstance(h, dict), "block header: malformed")
    a, z = ranges["block"]
    spt = (h.get("spt") or {}).get(0) or {}
    return {"hash": _sha512_256(b"BH" + b[a:z]), "round": h.get("rnd"), "time": h.get("ts"), "txn256": h.get("txn256"),
            "genesis": h.get("gh"), "voters": spt.get("v"), "stake": spt.get("t", 0)}


def anchor_from_header(h: dict) -> "tuple[bytes, int]":
    _need(h["round"] % INTERVAL == 0 and h["voters"] and h["stake"] > 0, "anchor header: no voters commitment")
    return h["voters"], math.ceil(math.log(float(h["stake"] * 1288490188 >> 32)) * 65536)


def anchor_from_list(lst: Any, last: int) -> "Optional[tuple[bytes, int]]":
    """Anchor from a published list {first, voters: [base64|null], ln: [int]}, or None."""
    if not isinstance(lst, dict) or not isinstance(lst.get("first"), int):
        return None
    i, rest = divmod(last - lst["first"], INTERVAL)
    voters = lst.get("voters") or []
    return (_b64(voters[i]), lst["ln"][i]) if rest == 0 and 0 <= i < len(voters) and voters[i] else None


def anchor_file_number(last: int) -> int:
    return (last // INTERVAL - 1) // ANCHORS_PER_FILE


def verify_chain(proof: dict, tx: dict, header: dict, anchor: "tuple[bytes, int]") -> dict:
    """Full chain for one KERBIQ proof. Raises StateProofError when anything does not match."""
    inc, rnd = proof["inclusion"], proof["chain"].get("round") or tx["confirmed-round"]
    sp, tp, lp = inc["stateProof"], inc["txProof"], inc["lightHeaderProof"]
    msg = sp["Message"]
    raw = stamp_transaction_bytes(tx, proof["chain"]["txid"])
    _need(_b64(tx["genesis-hash"]) == _GENESIS and header["genesis"] == _GENESIS, "block header: not mainnet")
    _need(header["round"] == rnd, "block header: wrong round")
    path, stib = _split32(tp["proof"]), _b64(tp["stibhash"])
    _need(tp.get("hashtype") == "sha256" and len(stib) == 32 and len(path) == tp.get("treedepth", 0), "transaction path: malformed")
    root = vector_commitment_root({tp.get("idx", 0): _sha256(b"TL" + _sha256(raw) + stib)}, path, len(path), _sha256, 32)
    _need(root == header["txn256"], "transaction is not in this block")
    _need(msg["FirstAttestedRound"] <= rnd <= msg["LastAttestedRound"], "state proof covers other rounds")
    light = _sha256(b"B256" + _mp({"1": header["hash"], "gh": header["genesis"], "r": rnd, "tc": root}))
    path, idx = _split32(lp["proof"]), lp.get("index", 0)
    _need(idx == rnd - msg["FirstAttestedRound"] and len(path) == 8, "block path: wrong position")
    _need(vector_commitment_root({idx: light}, path, 8, _sha256, 32) == _b64(msg["BlockHeadersCommitment"]),
          "block is not covered by the state proof")
    n = verify_state_proof(msg, sp["StateProof"], anchor)
    _need(header["time"] == tx.get("round-time"), "block time does not match")
    return {"round": rnd, "time": header["time"], "state_proof_round": msg["LastAttestedRound"], "signatures": n}


def check_post_quantum(proof: dict, tx: dict, *, algod: str, get_bytes: Callable[[str], bytes],
                       load_anchors: Optional[Callable[[int], Any]] = None) -> dict:
    """Loads the block header and the start value, then runs verify_chain().
    ok: True = verified, False = something does not match, None = could not be checked right now."""
    def url(r: int) -> str:
        return f"{algod}/v2/blocks/{r}?header-only=true&format=msgpack"
    try:
        last = proof["inclusion"]["stateProof"]["Message"]["LastAttestedRound"]
        _need(isinstance(last, int) and last >= 2 * INTERVAL and last % INTERVAL == 0, "state proof: bad interval")
    except (StateProofError, KeyError, TypeError):
        return {"ok": False, "reason": "state proof: bad interval"}
    anchor = None
    if load_anchors:
        try:
            anchor = anchor_from_list(load_anchors(anchor_file_number(last)), last)
        except Exception:  # list not reachable or unreadable: fall back to the node
            anchor = None
    try:
        raw_header = get_bytes(url(tx["confirmed-round"]))
        raw_anchor = None if anchor else get_bytes(url(last - INTERVAL))
    except Exception as e:
        return {"ok": None, "reason": str(e)}
    source = "list" if anchor else "node"
    try:
        if raw_anchor is not None:
            h = parse_header(raw_anchor)
            _need(h["round"] == last - INTERVAL, "anchor header: wrong round")
            anchor = anchor_from_header(h)
        return {"ok": True, "anchor": source, **verify_chain(proof, tx, parse_header(raw_header), anchor)}
    except StateProofError as e:
        return {"ok": False, "anchor": source, "reason": str(e)}
    except (KeyError, TypeError, ValueError, IndexError, AttributeError, OverflowError):
        return {"ok": False, "anchor": source, "reason": "malformed data"}
