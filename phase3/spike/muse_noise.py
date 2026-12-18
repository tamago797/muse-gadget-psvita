#!/usr/bin/env python3
"""Phase 3 protocol spike: Muse Noise stack in pure Python stdlib.

Written from the Noise Protocol Framework spec (XX pattern) and the wire
formats documented/implemented in facebookincubator/muse-gadget-sdk
(linux/src/musegadget/noise/, linux/src/musegadget/link_client.py).
No third-party crypto: X25519 and AES-256-GCM are implemented here so the
exact primitive set a Vita C port needs is visible and testable.

NOT production crypto code (pure Python, not constant-time). Spike only.
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import os
import struct

# ---------------------------------------------------------------- X25519
_P = 2**255 - 19
_A24 = 121665  # (486662 - 2) / 4


def _decode_u(b: bytes) -> int:
    return int.from_bytes(b, "little") & ((1 << 255) - 1)


def _decode_scalar(b: bytes) -> int:
    k = bytearray(b)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 X25519. Raises ValueError on all-zero (low-order) output."""
    k = _decode_scalar(scalar_bytes)
    x1 = _decode_u(u_bytes)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, _P - 2, _P) % _P
    out = result.to_bytes(32, "little")
    if out == bytes(32):
        raise ValueError("x25519: low-order point / all-zero output")
    return out


BASE_POINT = (9).to_bytes(32, "little")


def x25519_keypair(private: bytes | None = None) -> tuple[bytes, bytes]:
    priv = private if private is not None else os.urandom(32)
    return priv, x25519(priv, BASE_POINT)


# ---------------------------------------------------------------- AES-256
def _gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _make_sbox() -> list[int]:
    sbox = []
    for x in range(256):
        inv = 0 if x == 0 else pow(x, 254, 0x11B) if False else None
        # GF(2^8) inverse via exponentiation with polynomial 0x11b
        if x == 0:
            inv = 0
        else:
            # brute-force inverse (init-time only)
            inv = next(y for y in range(1, 256) if _gf_mul(x, y) == 1)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append((s ^ 0x63) & 0xFF)
    return sbox


_SBOX = _make_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


def _aes256_round_keys(key: bytes) -> list[bytes]:
    assert len(key) == 32
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - 8][j] ^ temp[j] for j in range(4)])
    return [bytes(b for w in words[r * 4:(r + 1) * 4] for b in w)
            for r in range(15)]


def _aes_encrypt_block(round_keys: list[bytes], block: bytes) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]  # column-major state
    for rnd in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows: state index = row + 4*col
        s = [s[(i % 4) + 4 * ((i // 4 + i % 4) % 4)] for i in range(16)]
        if rnd < 14:  # MixColumns
            out = [0] * 16
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                out[4 * c + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
                out[4 * c + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
                out[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
                out[4 * c + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
            s = out
        s = [s[i] ^ round_keys[rnd][i] for i in range(16)]
    return bytes(s)


# ---------------------------------------------------------------- AES-GCM
def _ghash(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    def gf128_mul(x: int, y: int) -> int:
        z = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ 0xE1000000000000000000000000000000
            else:
                v >>= 1
        return z

    h_int = int.from_bytes(h, "big")
    y = 0

    def absorb(data: bytes) -> None:
        nonlocal y
        for i in range(0, len(data), 16):
            block = data[i:i + 16].ljust(16, b"\x00")
            y = gf128_mul(y ^ int.from_bytes(block, "big"), h_int)

    absorb(aad)
    absorb(ciphertext)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)
    y = gf128_mul(y ^ int.from_bytes(lengths, "big"), h_int)
    return y.to_bytes(16, "big")


def _gctr(round_keys: list[bytes], icb: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = int.from_bytes(icb, "big")
    for i in range(0, len(data), 16):
        keystream = _aes_encrypt_block(round_keys, counter.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
    return bytes(out)


def aes256_gcm_encrypt(key: bytes, nonce12: bytes, plaintext: bytes,
                       aad: bytes = b"") -> bytes:
    """Returns ciphertext || 16-byte tag (Noise/CipherState convention)."""
    rk = _aes256_round_keys(key)
    h = _aes_encrypt_block(rk, bytes(16))
    j0 = nonce12 + b"\x00\x00\x00\x01"
    icb = nonce12 + b"\x00\x00\x00\x02"
    ciphertext = _gctr(rk, icb, plaintext)
    s = _ghash(h, aad, ciphertext)
    tag = bytes(a ^ b for a, b in zip(s, _aes_encrypt_block(rk, j0)))
    return ciphertext + tag


def aes256_gcm_decrypt(key: bytes, nonce12: bytes, ct_and_tag: bytes,
                       aad: bytes = b"") -> bytes:
    if len(ct_and_tag) < 16:
        raise ValueError("ciphertext shorter than tag")
    ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    rk = _aes256_round_keys(key)
    h = _aes_encrypt_block(rk, bytes(16))
    j0 = nonce12 + b"\x00\x00\x00\x01"
    s = _ghash(h, aad, ciphertext)
    expected = bytes(a ^ b for a, b in zip(s, _aes_encrypt_block(rk, j0)))
    if not _hmac.compare_digest(expected, tag):
        raise ValueError("AES-GCM tag mismatch")
    icb = nonce12 + b"\x00\x00\x00\x02"
    return _gctr(rk, icb, ciphertext)


# ---------------------------------------------------------------- Noise XX
PROTOCOL_NAME = b"Noise_XX_25519_AESGCM_SHA256"


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()


def _noise_hkdf(ck: bytes, ikm: bytes, n: int) -> tuple[bytes, ...]:
    temp = _hmac_sha256(ck, ikm)
    out1 = _hmac_sha256(temp, b"\x01")
    out2 = _hmac_sha256(temp, out1 + b"\x02")
    if n == 2:
        return out1, out2
    return out1, out2, _hmac_sha256(temp, out2 + b"\x03")


class CipherState:
    def __init__(self, key: bytes | None = None):
        self._key = key
        self._nonce = 0

    def _nonce_bytes(self) -> bytes:
        # Noise AESGCM nonce: 32 zero bits || 64-bit big-endian counter.
        n = self._nonce
        self._nonce += 1
        return b"\x00\x00\x00\x00" + n.to_bytes(8, "big")

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self._key is None:
            return plaintext
        return aes256_gcm_encrypt(self._key, self._nonce_bytes(), plaintext, ad)

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self._key is None:
            return ciphertext
        return aes256_gcm_decrypt(self._key, self._nonce_bytes(), ciphertext, ad)


class _SymmetricState:
    def __init__(self):
        padded = bytearray(32)
        padded[:len(PROTOCOL_NAME)] = PROTOCOL_NAME
        self._h = bytes(padded)
        self._ck = self._h
        self._cipher = CipherState()
        self.mix_hash(b"")  # empty prologue

    def mix_hash(self, data: bytes) -> None:
        self._h = hashlib.sha256(self._h + data).digest()

    def mix_key(self, ikm: bytes) -> None:
        self._ck, temp_k = _noise_hkdf(self._ck, ikm, 2)
        self._cipher = CipherState(temp_k)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self._cipher.encrypt_with_ad(self._h, plaintext)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        pt = self._cipher.decrypt_with_ad(self._h, ciphertext)
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> tuple[CipherState, CipherState]:
        k1, k2 = _noise_hkdf(self._ck, b"", 2)
        return CipherState(k1), CipherState(k2)

    @property
    def handshake_hash(self) -> bytes:
        return self._h


class NoiseXXInitiator:
    """Device side. Static keypair is fresh per connection (as in the
    SDK Linux client, which constructs NoiseXXInitiator() with no key)."""

    def __init__(self, static_priv: bytes | None = None,
                 ephemeral_priv: bytes | None = None):
        self._ss = _SymmetricState()
        self._s_priv, self._s_pub = x25519_keypair(static_priv)
        self._e_priv, self._e_pub = x25519_keypair(ephemeral_priv)
        self._re_pub: bytes | None = None
        self._rs_pub: bytes | None = None

    def write_message1(self, payload: bytes = b"") -> bytes:
        self._ss.mix_hash(self._e_pub)
        return self._e_pub + self._ss.encrypt_and_hash(payload)

    def read_message2(self, msg: bytes) -> bytes:
        if len(msg) < 32 + 48 + 16:
            raise ValueError("message2 too short")
        self._re_pub, rest = msg[:32], msg[32:]
        self._ss.mix_hash(self._re_pub)
        self._ss.mix_key(x25519(self._e_priv, self._re_pub))          # ee
        self._rs_pub = self._ss.decrypt_and_hash(rest[:48])
        self._ss.mix_key(x25519(self._e_priv, self._rs_pub))          # es
        return self._ss.decrypt_and_hash(rest[48:])

    def write_message3(self, payload: bytes = b"") -> bytes:
        enc_s = self._ss.encrypt_and_hash(self._s_pub)
        self._ss.mix_key(x25519(self._s_priv, self._re_pub))          # se
        return enc_s + self._ss.encrypt_and_hash(payload)

    def split(self) -> tuple[CipherState, CipherState]:
        return self._ss.split()  # (send, recv) for initiator


class NoiseXXResponder:
    """VM side, for local interop tests only."""

    def __init__(self, static_priv: bytes | None = None,
                 ephemeral_priv: bytes | None = None):
        self._ss = _SymmetricState()
        self._s_priv, self._s_pub = x25519_keypair(static_priv)
        self._e_priv, self._e_pub = x25519_keypair(ephemeral_priv)
        self._re_pub: bytes | None = None
        self._rs_pub: bytes | None = None

    def read_message1(self, msg: bytes) -> bytes:
        if len(msg) < 32:
            raise ValueError("message1 too short")
        self._re_pub = msg[:32]
        self._ss.mix_hash(self._re_pub)
        return self._ss.decrypt_and_hash(msg[32:])

    def write_message2(self, payload: bytes = b"") -> bytes:
        self._ss.mix_hash(self._e_pub)
        self._ss.mix_key(x25519(self._e_priv, self._re_pub))          # ee
        enc_s = self._ss.encrypt_and_hash(self._s_pub)
        self._ss.mix_key(x25519(self._s_priv, self._re_pub))          # es
        return self._e_pub + enc_s + self._ss.encrypt_and_hash(payload)

    def read_message3(self, msg: bytes) -> bytes:
        if len(msg) < 48 + 16:
            raise ValueError("message3 too short")
        self._rs_pub = self._ss.decrypt_and_hash(msg[:48])
        self._ss.mix_key(x25519(self._e_priv, self._rs_pub))          # se
        return self._ss.decrypt_and_hash(msg[48:])

    def split(self) -> tuple[CipherState, CipherState]:
        recv, send = self._ss.split()
        return send, recv  # (send, recv) for responder


# ------------------------------------------------- protobuf wire (minimal)
def _varint(value: int) -> bytes:
    out = bytearray()
    value &= (1 << 64) - 1
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _field_varint(num: int, value: int) -> bytes:
    return _varint(num << 3) + _varint(value)


def _field_bytes(num: int, payload: bytes) -> bytes:
    return _varint((num << 3) | 2) + _varint(len(payload)) + payload


def _parse_fields(data: bytes) -> dict[int, list]:
    fields: dict[int, list] = {}
    pos = 0
    while pos < len(data):
        key, pos = _read_varint(data, pos)
        num, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _read_varint(data, pos)
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            value, pos = data[pos:pos + length], pos + length
        else:
            raise ValueError(f"unsupported wire type {wire}")
        fields.setdefault(num, []).append(value)
    return fields


# --------------------------------------- Noise transport framing (chunking)
# SDK linux noise/framing.py: NoiseTransportFrame protobuf
#   1: chunk_id (int64), 2: chunk_index (uint32),
#   3: total_chunks (uint32), 4: payload (bytes); zero fields omitted.
MAX_CHUNK_PAYLOAD = 65489


def encode_noise_frames(payload: bytes, chunk_id: int = 1) -> list[bytes]:
    chunks = [payload[i:i + MAX_CHUNK_PAYLOAD]
              for i in range(0, max(len(payload), 1), MAX_CHUNK_PAYLOAD)]
    frames = []
    for idx, chunk in enumerate(chunks):
        frame = b""
        if chunk_id != 0:
            frame += _field_varint(1, chunk_id)
        if idx != 0:
            frame += _field_varint(2, idx)
        if len(chunks) != 0:
            frame += _field_varint(3, len(chunks))
        if chunk:
            frame += _field_bytes(4, chunk)
        frames.append(frame)
    return frames


def decode_noise_frame(frame: bytes) -> tuple[int, int, int, bytes]:
    f = _parse_fields(frame)
    chunk_id = f.get(1, [0])[0]
    if chunk_id >= 1 << 63:
        chunk_id -= 1 << 64
    return chunk_id, f.get(2, [0])[0], f.get(3, [1])[0], f.get(4, [b""])[0]


# ------------------------------------------ service envelope
# Field numbers from SDK linux noise/envelope.py:
#   ServiceRequest  { 1: service (varint, omitted when 0/daemon),
#                     2: payload (bytes, a ServiceFrame) }
#   ServiceResponse { 1: payload (bytes, a ServiceFrame) }
#   ServiceFrame    { 1: stream_id (int64), 2: request, 3: response,
#                     4: body_chunk, 5: reset }  (oneof by field number)
#   ApplicationRequest  { 1: verb, 2: path, 3: headers[], 4: body,
#                         5: end_body }
#   ApplicationResponse { 1: status, 2: headers[], 3: body, 4: end_body }
#   BodyChunk { 1: data, 2: end_body }   Header { 1: key, 2: value }
#   Reset     { 1: code, 2: reason }
# Zero/empty fields are omitted (proto3 style).
SERVICE_GADGET = 6
SERVICE_DAEMON = 0


def _encode_header(key: str, value: str) -> bytes:
    out = b""
    if key:
        out += _field_bytes(1, key.encode())
    if value:
        out += _field_bytes(2, value.encode())
    return out


def encode_application_request(verb: str, path: str,
                               headers: list[tuple[str, str]] = (),
                               body: bytes = b"",
                               end_body: bool = False) -> bytes:
    out = b""
    if verb:
        out += _field_bytes(1, verb.encode())
    if path:
        out += _field_bytes(2, path.encode())
    for k, v in headers:
        out += _field_bytes(3, _encode_header(k, v))
    if body:
        out += _field_bytes(4, body)
    if end_body:
        out += _field_varint(5, 1)
    return out


def encode_service_frame_request(stream_id: int, app_request: bytes) -> bytes:
    out = b""
    if stream_id != 0:
        out += _field_varint(1, stream_id)
    return out + _field_bytes(2, app_request)


def encode_service_frame_body_chunk(stream_id: int, data: bytes,
                                    end_body: bool = False) -> bytes:
    chunk = b""
    if data:
        chunk += _field_bytes(1, data)
    if end_body:
        chunk += _field_varint(2, 1)
    out = b""
    if stream_id != 0:
        out += _field_varint(1, stream_id)
    return out + _field_bytes(4, chunk)


def encode_service_request(service: int, payload: bytes) -> bytes:
    out = b""
    if service != SERVICE_DAEMON:
        out += _field_varint(1, service)
    if payload:
        out += _field_bytes(2, payload)
    return out


def decode_service_response(data: bytes) -> bytes:
    """Returns the inner ServiceFrame bytes."""
    return _parse_fields(data).get(1, [b""])[0]


def decode_service_frame(data: bytes) -> tuple[int, str, dict]:
    """Returns (stream_id, kind, fields) with kind in
    request/response/body_chunk/reset/empty."""
    f = _parse_fields(data)
    stream_id = f.get(1, [0])[0]
    if stream_id >= 1 << 63:
        stream_id -= 1 << 64
    for num, kind in ((2, "request"), (3, "response"),
                      (4, "body_chunk"), (5, "reset")):
        if num in f:
            return stream_id, kind, _parse_fields(f[num][0])
    return stream_id, "empty", {}


# ------------------------------------------ control stream messages
def encode_control_message(obj: dict) -> bytes:
    """link_client.encode_message: u32 little-endian length + compact JSON."""
    data = json.dumps(obj, separators=(",", ":")).encode()
    return struct.pack("<I", len(data)) + data


def decode_control_messages(buf: bytes) -> tuple[list[dict], bytes]:
    messages = []
    while len(buf) >= 4:
        (length,) = struct.unpack_from("<I", buf)
        if len(buf) < 4 + length:
            break
        raw, buf = buf[4:4 + length], buf[4 + length:]
        if raw:
            messages.append(json.loads(raw))
    return messages, buf


def link_register_message(request_id: str, node_id: str, display_name: str,
                          version: str, commands: dict,
                          model_id: str = "muse-gadget-vita",
                          model_name: str = "PS Vita gadget") -> dict:
    return {
        "type": "req", "id": request_id, "method": "link.register",
        "params": {
            "node_id": node_id, "display_name": display_name,
            "platform": "linux", "version": version,
            "device_family": "gadget", "model_id": model_id,
            "metadata": {"model_name": model_name},
            "is_wakeup_supported": False, "commands_v2": commands,
        },
    }


# ------------------------------------------ token proof (BLE side, vectors)
def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = _hmac_sha256(salt, ikm)
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = _hmac_sha256(prk, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def token_proof(access_token: str, node_id: str, client_nonce: bytes,
                device_nonce: bytes) -> tuple[bytes, bytes, bytes]:
    """mgcommands.h Token proof; vectors in mg-token-proof-v1.json."""
    k = hkdf_sha256(b"mg token proof v1", access_token.encode(),
                    node_id.encode(), 32)
    device_mac = _hmac_sha256(k, b"mg token proof v1 device"
                              + client_nonce + device_nonce)
    client_mac = _hmac_sha256(k, b"mg token proof v1 client"
                              + client_nonce + device_nonce)
    return k, device_mac, client_mac
