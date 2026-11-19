"""
Pure-Python Ethereum Keccak-256, EIP-55 Checksum, secp256k1 ECDSA (RFC 6979) & ABI Primitives.

Zero external pip dependencies required — runs natively on standard Python 3.10+
and matches Ethereum / Solidity / Base Mainnet EVM hashing & signature recovery bit-for-bit.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Sequence

# ---------------------------------------------------------------------------
# 1. Exact Ethereum Keccak-256 (pre-NIST 0x01 domain padding, NOT SHA3-256)
# ---------------------------------------------------------------------------

_RC: tuple[int, ...] = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_ROT: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64 if shift else val


def _keccak_f1600(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(0, 25, 5):
                state[x + y] ^= dx

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _ROT[x][y])

        for y in range(0, 25, 5):
            for x in range(5):
                state[x + y] = b[x + y] ^ ((~b[(x + 1) % 5 + y]) & b[(x + 2) % 5 + y] & _MASK64)

        state[0] ^= rc


def keccak256(data: bytes | str) -> bytes:
    """Compute Ethereum Keccak-256 (32 bytes)."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    rate = 136  # (1600 - 512) // 8
    state = [0] * 25

    padded = bytearray(raw)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes | str) -> str:
    return "0x" + keccak256(data).hex()


def function_selector(signature: str) -> str:
    """Return 4-byte hex selector (0x........) for a canonical Solidity function signature."""
    return "0x" + keccak256(signature)[:4].hex()


# ---------------------------------------------------------------------------
# 2. EIP-55 Checksum Address Utilities
# ---------------------------------------------------------------------------


def to_checksum_address(address: str | bytes) -> str:
    if isinstance(address, bytes):
        if len(address) != 20:
            raise ValueError(f"Expected 20-byte address, got {len(address)}")
        hex_addr = address.hex()
    else:
        clean = address.strip()
        if clean.startswith(("0x", "0X")):
            clean = clean[2:]
        if len(clean) != 40:
            raise ValueError(f"Invalid Ethereum address length: {address}")
        int(clean, 16)
        hex_addr = clean.lower()

    digest = keccak256(hex_addr.encode("ascii")).hex()
    chars = [
        ch.upper() if int(digest[idx], 16) >= 8 else ch
        for idx, ch in enumerate(hex_addr)
    ]
    return "0x" + "".join(chars)


def normalize_address(address: str) -> str:
    return to_checksum_address(address)


# ---------------------------------------------------------------------------
# 3. secp256k1 ECDSA Sign & Public-Key Recovery (EIP-2 low-s + RFC 6979)
# ---------------------------------------------------------------------------

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_N_HALF = SECP256K1_N // 2
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
Point = tuple[int, int] | None


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % SECP256K1_P == 0:
        return None
    if x1 == x2 and y1 == y2:
        if y1 == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP256K1_P, -1, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _scalar_mult(k: int, point: Point = (SECP256K1_GX, SECP256K1_GY)) -> Point:
    k = k % SECP256K1_N
    if k == 0 or point is None:
        return None
    result: Point = None
    addend: Point = point
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def private_key_to_address(private_key: bytes | str) -> str:
    pk_bytes = bytes.fromhex(private_key.removeprefix("0x")) if isinstance(private_key, str) else private_key
    if len(pk_bytes) != 32:
        raise ValueError("Private key must be 32 bytes")
    d = int.from_bytes(pk_bytes, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("Private key scalar out of secp256k1 range")
    pt = _scalar_mult(d)
    assert pt is not None
    pub_uncompressed = pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    return to_checksum_address(keccak256(pub_uncompressed)[12:])


def _rfc6979_k(priv_int: int, msg_hash32: bytes) -> int:
    x = priv_int.to_bytes(32, "big")
    h1 = (int.from_bytes(msg_hash32, "big") % SECP256K1_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < SECP256K1_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(digest32: bytes, private_key: bytes | str) -> bytes:
    """Sign a 32-byte digest and return 65-byte Ethereum signature (r || s || v with v in {27, 28})."""
    if len(digest32) != 32:
        raise ValueError("Digest must be 32 bytes")
    pk_bytes = bytes.fromhex(private_key.removeprefix("0x")) if isinstance(private_key, str) else private_key
    d = int.from_bytes(pk_bytes, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("Invalid secp256k1 scalar")

    z = int.from_bytes(digest32, "big")
    k = _rfc6979_k(d, digest32)
    pt = _scalar_mult(k)
    assert pt is not None
    r = pt[0] % SECP256K1_N
    if r == 0:
        raise RuntimeError("Invalid zero r")
    rec_id = pt[1] & 1
    if pt[0] >= SECP256K1_N:
        rec_id |= 2
    s = (pow(k, -1, SECP256K1_N) * (z + r * d)) % SECP256K1_N
    if s == 0:
        raise RuntimeError("Invalid zero s")
    # EIP-2 canonical low-s normalization
    if s > SECP256K1_N_HALF:
        s = SECP256K1_N - s
        rec_id ^= 1
    v = 27 + (rec_id & 1)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def ecrecover_address(digest32: bytes, signature: bytes | str) -> str:
    """Recover EIP-55 Ethereum signer address from 32-byte digest and 65-byte signature."""
    if len(digest32) != 32:
        raise ValueError("Digest must be 32 bytes")
    sig_bytes = bytes.fromhex(signature.removeprefix("0x")) if isinstance(signature, str) else bytes(signature)
    if len(sig_bytes) != 65:
        raise ValueError("Signature must be 65 bytes")

    r = int.from_bytes(sig_bytes[0:32], "big")
    s = int.from_bytes(sig_bytes[32:64], "big")
    v = sig_bytes[64]
    if v < 27:
        v += 27
    if v not in (27, 28):
        raise ValueError("Invalid recovery v")
    if not (1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_N_HALF):
        raise ValueError("Invalid or malleable r/s")

    x = r
    alpha = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    beta = pow(alpha, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (beta * beta) % SECP256K1_P != alpha:
        raise ValueError("Point not on curve")

    rec_parity = v - 27
    y = beta if (beta & 1) == rec_parity else (SECP256K1_P - beta)
    r_point: Point = (x, y)

    z = int.from_bytes(digest32, "big") % SECP256K1_N
    r_inv = pow(r, -1, SECP256K1_N)
    u1 = (-z * r_inv) % SECP256K1_N
    u2 = (s * r_inv) % SECP256K1_N
    q = _point_add(_scalar_mult(u1), _scalar_mult(u2, r_point))
    if q is None:
        raise ValueError("Recovered point at infinity")

    pub_bytes = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return to_checksum_address(keccak256(pub_bytes)[12:])


# ---------------------------------------------------------------------------
# 4. Static EVM ABI Word Encoders & Decoders
# ---------------------------------------------------------------------------


def abi_encode_uint256(val: int) -> bytes:
    if not (0 <= val < (1 << 256)):
        raise ValueError(f"uint256 out of bounds: {val}")
    return val.to_bytes(32, "big")


def abi_encode_int256(val: int) -> bytes:
    if not (-(1 << 255) <= val < (1 << 255)):
        raise ValueError(f"int256 out of bounds: {val}")
    if val < 0:
        val = (1 << 256) + val
    return val.to_bytes(32, "big")


def abi_encode_address(addr: str) -> bytes:
    clean = addr.strip().removeprefix("0x").removeprefix("0X").lower()
    if len(clean) != 40:
        raise ValueError(f"Invalid address: {addr}")
    return b"\x00" * 12 + bytes.fromhex(clean)


def abi_encode_bool(flag: bool) -> bytes:
    return (1 if flag else 0).to_bytes(32, "big")


def abi_encode_bytes32(val: bytes | str) -> bytes:
    raw = bytes.fromhex(val.removeprefix("0x")) if isinstance(val, str) else bytes(val)
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


def abi_encode_words(words: Sequence[bytes]) -> bytes:
    return b"".join(words)


def abi_decode_uint256(hex_or_bytes: str | bytes, word_index: int = 0) -> int:
    raw = bytes.fromhex(hex_or_bytes.removeprefix("0x")) if isinstance(hex_or_bytes, str) else bytes(hex_or_bytes)
    start = word_index * 32
    chunk = raw[start : start + 32]
    if len(chunk) < 32:
        raise ValueError("Insufficient ABI bytes for uint256")
    return int.from_bytes(chunk, "big")


def abi_decode_int256(hex_or_bytes: str | bytes, word_index: int = 0) -> int:
    u = abi_decode_uint256(hex_or_bytes, word_index)
    return u - (1 << 256) if u >= (1 << 255) else u


def abi_decode_address(hex_or_bytes: str | bytes, word_index: int = 0) -> str:
    raw = bytes.fromhex(hex_or_bytes.removeprefix("0x")) if isinstance(hex_or_bytes, str) else bytes(hex_or_bytes)
    start = word_index * 32
    chunk = raw[start : start + 32]
    if len(chunk) < 32:
        raise ValueError("Insufficient ABI bytes for address")
    return to_checksum_address(chunk[12:32])


def abi_decode_string(hex_or_bytes: str | bytes) -> str:
    raw = bytes.fromhex(hex_or_bytes.removeprefix("0x")) if isinstance(hex_or_bytes, str) else bytes(hex_or_bytes)
    if len(raw) == 32:
        return raw.rstrip(b"\x00").decode("utf-8", errors="replace")
    if len(raw) < 64:
        return ""
    offset = int.from_bytes(raw[0:32], "big")
    length = int.from_bytes(raw[offset : offset + 32], "big")
    str_bytes = raw[offset + 32 : offset + 32 + length]
    return str_bytes.decode("utf-8", errors="replace")
