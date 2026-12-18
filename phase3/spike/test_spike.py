#!/usr/bin/env python3
"""Phase 3 spike tests. Run: python3 test_spike.py

Stdlib only for the core tests. Two optional interop groups run when
available and are reported as SKIP otherwise:
  * official token-proof vectors (needs the SDK clone; set
    MUSE_SDK_DIR or have it at ~/workspace/twatch-muse-gadget/muse-gadget-sdk)
  * byte-for-byte interop with the SDK Linux Noise implementation
    (needs the `cryptography` package + SDK clone)
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import muse_noise as mn

PASS = FAIL = SKIP = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {detail}")


def skip(name: str, why: str) -> None:
    global SKIP
    SKIP += 1
    print(f"SKIP {name} ({why})")


# ------------------------------------------------------------ primitives
def test_x25519_rfc7748() -> None:
    # RFC 7748 section 5.2 test vector
    out = mn.x25519(bytes.fromhex(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
    check("x25519 rfc7748 vector",
          out.hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    alice_priv = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub = mn.x25519(alice_priv, mn.BASE_POINT)
    check("x25519 rfc7748 alice pub",
          alice_pub.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_priv = bytes.fromhex(
        "5dab087ebb8a309a624da16a1c8b8d8f3d3a4b6e1f2c3d4e5f60718293a4b5c6d7"[:64])
    _, bob_pub = mn.x25519_keypair(bob_priv)
    check("x25519 dh symmetry",
          mn.x25519(alice_priv, bob_pub) == mn.x25519(bob_priv, alice_pub))
    try:
        mn.x25519(alice_priv, bytes(32))
        check("x25519 low-order rejected", False)
    except ValueError:
        check("x25519 low-order rejected", True)


def test_aes_gcm() -> None:
    # NIST GCM test case: AES-256, zero key/IV, 16 zero plaintext bytes
    ct = mn.aes256_gcm_encrypt(bytes(32), bytes(12), bytes(16))
    check("aes256-gcm nist zero vector",
          ct.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
                      "d0d1c8a799996bf0265b98b5d48ab919")
    key, nonce = os.urandom(32), os.urandom(12)
    msg = b"hello vita" * 100
    sealed = mn.aes256_gcm_encrypt(key, nonce, msg, aad=b"ad")
    check("aes256-gcm roundtrip",
          mn.aes256_gcm_decrypt(key, nonce, sealed, aad=b"ad") == msg)
    try:
        mn.aes256_gcm_decrypt(key, nonce, sealed, aad=b"wrong")
        check("aes256-gcm bad aad rejected", False)
    except ValueError:
        check("aes256-gcm bad aad rejected", True)


# ------------------------------------------------------------ Noise XX
def test_noise_xx_self() -> None:
    ini = mn.NoiseXXInitiator()
    res = mn.NoiseXXResponder()
    m1 = ini.write_message1()
    check("noise msg1 len", len(m1) == 32)
    check("noise msg1 payload empty", res.read_message1(m1) == b"")
    m2 = res.write_message2()
    check("noise msg2 len", len(m2) == 32 + 48 + 16)
    check("noise msg2 payload empty", ini.read_message2(m2) == b"")
    m3 = ini.write_message3()
    check("noise msg3 len", len(m3) == 48 + 16)
    check("noise msg3 payload empty", res.read_message3(m3) == b"")
    ini_send, ini_recv = ini.split()
    res_send, res_recv = res.split()
    wire = ini_send.encrypt_with_ad(b"", b"ping")
    check("noise transport i->r", res_recv.decrypt_with_ad(b"", wire) == b"ping")
    wire = res_send.encrypt_with_ad(b"", b"pong")
    check("noise transport r->i", ini_recv.decrypt_with_ad(b"", wire) == b"pong")
    # tamper detection
    bad = bytearray(ini_send.encrypt_with_ad(b"", b"x"))
    bad[0] ^= 1
    try:
        res_recv.decrypt_with_ad(b"", bytes(bad))
        check("noise tamper rejected", False)
    except ValueError:
        check("noise tamper rejected", True)


# ------------------------------------------------------------ framing
def test_framing() -> None:
    small = mn.encode_noise_frames(b"abc", chunk_id=7)
    check("framing single chunk", len(small) == 1
          and mn.decode_noise_frame(small[0]) == (7, 0, 1, b"abc"))
    big = os.urandom(mn.MAX_CHUNK_PAYLOAD * 2 + 5)
    frames = mn.encode_noise_frames(big, chunk_id=-3)
    parts = [mn.decode_noise_frame(f) for f in frames]
    check("framing multi chunk count", len(frames) == 3)
    check("framing multi chunk reassembly",
          b"".join(p[3] for p in parts) == big
          and [p[1] for p in parts] == [0, 1, 2]
          and all(p[0] == -3 and p[2] == 3 for p in parts))


def test_envelope_and_control() -> None:
    app = mn.encode_application_request(
        "POST", "/api/gadget/control",
        headers=[("Content-Type", "application/json")], end_body=False)
    frame = mn.encode_service_frame_request(1, app)
    req = mn.encode_service_request(mn.SERVICE_GADGET, frame)
    sid, kind, fields = mn.decode_service_frame(
        mn._parse_fields(req)[2][0])
    check("envelope control stream request",
          sid == 1 and kind == "request"
          and fields[1][0] == b"POST"
          and fields[2][0] == b"/api/gadget/control")
    msg = mn.link_register_message("req-1", "gadget-1a2b3c", "Vita",
                                   "0.1.0", {"device.status": {}})
    wire = mn.encode_control_message(msg) + mn.encode_control_message(
        {"type": "event", "method": "link.unpaired"})
    decoded, rest = mn.decode_control_messages(wire[:10])
    check("control partial buffer", decoded == [] and rest == wire[:10])
    decoded, rest = mn.decode_control_messages(wire)
    check("control roundtrip", len(decoded) == 2 and rest == b""
          and decoded[0]["method"] == "link.register"
          and decoded[0]["params"]["device_family"] == "gadget")


def test_full_stack_local() -> None:
    """Handshake + one encrypted control-stream request, all local."""
    ini, res = mn.NoiseXXInitiator(), mn.NoiseXXResponder()
    res.read_message1(ini.write_message1())
    ini.read_message2(res.write_message2())
    res.read_message3(ini.write_message3())
    ini_send, _ = ini.split()
    _, res_recv = res.split()
    app = mn.encode_application_request("POST", "/api/gadget/control")
    req = mn.encode_service_request(
        mn.SERVICE_GADGET, mn.encode_service_frame_request(1, app))
    wire_frames = [ini_send.encrypt_with_ad(b"", f)
                   for f in mn.encode_noise_frames(req)]
    plain = b"".join(mn.decode_noise_frame(
        res_recv.decrypt_with_ad(b"", w))[3] for w in wire_frames)
    sid, kind, fields = mn.decode_service_frame(mn._parse_fields(plain)[2][0])
    check("full stack local control request",
          sid == 1 and kind == "request"
          and fields[2][0] == b"/api/gadget/control")


# ------------------------------------------------------------ SDK vectors
def sdk_dir() -> Path | None:
    env = os.environ.get("MUSE_SDK_DIR")
    candidates = [Path(env)] if env else []
    candidates.append(Path.home()
                      / "workspace/twatch-muse-gadget/muse-gadget-sdk")
    for c in candidates:
        if (c / "protocols/test-vectors").is_dir():
            return c
    return None


def test_token_proof_vectors() -> None:
    sdk = sdk_dir()
    if sdk is None:
        skip("token-proof vectors", "SDK clone not found")
        return
    data = json.loads((sdk / "protocols/test-vectors"
                       / "mg-token-proof-v1.json").read_text())
    ok = 0
    for v in data["vectors"]:
        k, dmac, cmac = mn.token_proof(
            v["access_token"], v["node_id"],
            bytes.fromhex(v["client_nonce"]),
            bytes.fromhex(v["device_nonce"]))
        if (k.hex() == v["K"] and dmac.hex() == v["device_mac"]
                and cmac.hex() == v["client_mac"]):
            ok += 1
    check(f"token-proof official vectors {ok}/{len(data['vectors'])}",
          ok == len(data["vectors"]))


def test_sdk_interop() -> None:
    sdk = sdk_dir()
    if sdk is None:
        skip("sdk noise interop", "SDK clone not found")
        return
    sys.path.insert(0, str(sdk / "linux/src"))
    try:
        from musegadget.noise import (NoiseXXInitiator as SdkIni,
                                      NoiseXXResponder as SdkRes)
        from musegadget.noise.envelope import (
            ApplicationRequest, Header, ServiceFrame, ServiceRequest,
            ServiceType, encode_service_frame, encode_service_request)
        from musegadget.noise.framing import encode_noise_frames as sdk_frames
    except ImportError as exc:
        skip("sdk noise interop", f"import failed: {exc}")
        return

    # spike initiator <-> SDK responder
    ini, res = mn.NoiseXXInitiator(), SdkRes()
    res.initialize()
    msg2 = res.read_message1_and_write_message2(ini.write_message1())
    ini.read_message2(msg2)
    res.read_message3(ini.write_message3())
    ini_send, ini_recv = ini.split()
    res_send, res_recv = res.split()
    check("interop spike-ini -> sdk-res",
          res_recv.decrypt_with_ad(
              b"", ini_send.encrypt_with_ad(b"", b"hello")) == b"hello")
    check("interop sdk-res -> spike-ini",
          ini_recv.decrypt_with_ad(
              b"", res_send.encrypt_with_ad(b"", b"world")) == b"world")

    # SDK initiator <-> spike responder
    ini2, res2 = SdkIni(), mn.NoiseXXResponder()
    ini2.initialize()
    res2.read_message1(ini2.write_message1())
    ini2.read_message2(res2.write_message2())
    res2.read_message3(ini2.write_message3())
    s_send, s_recv = ini2.split()
    r_send, r_recv = res2.split()
    check("interop sdk-ini -> spike-res",
          r_recv.decrypt_with_ad(
              b"", s_send.encrypt_with_ad(b"", b"ping")) == b"ping")
    check("interop spike-res -> sdk-ini",
          s_recv.decrypt_with_ad(
              b"", r_send.encrypt_with_ad(b"", b"pong")) == b"pong")

    # envelope + framing byte equality
    sdk_req = encode_service_request(ServiceRequest(
        service=ServiceType.SERVICE_GADGET,
        payload=encode_service_frame(ServiceFrame.request(
            1, ApplicationRequest(
                verb="POST", path="/api/gadget/control",
                headers=[Header("Content-Type", "application/json")])))))
    my_req = mn.encode_service_request(
        mn.SERVICE_GADGET,
        mn.encode_service_frame_request(1, mn.encode_application_request(
            "POST", "/api/gadget/control",
            headers=[("Content-Type", "application/json")])))
    check("envelope bytes == SDK", sdk_req == my_req,
          f"sdk={sdk_req.hex()} mine={my_req.hex()}")
    # SDK picks a random int64 chunk_id when none is given; pin it here.
    check("framing bytes == SDK",
          [bytes(f) for f in sdk_frames(my_req, chunk_id=1)]
          == mn.encode_noise_frames(my_req, chunk_id=1))


def main() -> int:
    test_x25519_rfc7748()
    test_aes_gcm()
    test_noise_xx_self()
    test_framing()
    test_envelope_and_control()
    test_full_stack_local()
    test_token_proof_vectors()
    test_sdk_interop()
    print(f"\n{PASS} passed, {FAIL} failed, {SKIP} skipped")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
