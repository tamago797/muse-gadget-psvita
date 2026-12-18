"""Host tests: fake Muse app drives the full pairing exchange."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from muse_pairing.framing import ChunkAssembler, encode_chunks
from muse_pairing.identity import Identity, generate_mac, load_or_create
from muse_pairing.pairing_session import (
    PairingSession, b64url_decode, b64url_encode, build_transcript,
    derive_session_keys, record_aad, record_nonce,
)
from muse_pairing.setup_controller import SetupController
from muse_pairing.store import load_sdk_token, make_provision

FAKE_SDK_TOKEN = "mgst_" + "A" * 43


class FakeTransport:
    def __init__(self, mtu: int = 163) -> None:
        self.packets: list[bytes] = []
        self._mtu = mtu
        self.disconnects: list[float] = []
        self.assembler = ChunkAssembler()

    def send_packets(self, packets: list[bytes]) -> None:
        self.packets.extend(packets)

    def mtu(self) -> int:
        return self._mtu

    def disconnect(self, delay: float) -> None:
        self.disconnects.append(delay)

    def messages(self) -> list:
        out = []
        for packet in self.packets:
            message = self.assembler.feed(packet)
            if message is not None:
                try:
                    out.append(json.loads(message))
                except ValueError:
                    out.append(message.decode())
        self.packets.clear()
        return out


class FakeApp:
    """Mobile side of pairing v5, derived independently from the spec."""

    def __init__(self, identity: Identity, version: str = "0.1.0") -> None:
        self.identity = identity
        self.version = version
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        self.nonce = bytes(range(16))
        self.session_id = ""
        self.tx = None
        self.rx = None
        self.tx_counter = 0
        self.rx_counter = 0

    def hello(self) -> dict:
        return {
            "action": "pairing_client_hello", "version": 5,
            "pairing_auth": "none", "pairing_policy": "confirm_app",
            "mobile_pub": b64url_encode(self.pub),
            "mobile_nonce": b64url_encode(self.nonce),
        }

    def accept_ready(self, ready: dict) -> None:
        transcript = build_transcript(
            device_id=self.identity.device_id, node_id=self.identity.node_id,
            mac=self.identity.mac, firmware_version=self.version,
            mobile_pub=b64url_encode(self.pub),
            device_pub=ready["device_pub"],
            mobile_nonce=b64url_encode(self.nonce),
            device_nonce=ready["device_nonce"])
        digest = hashlib.sha256(transcript.encode()).digest()
        assert b64url_encode(digest) == ready["transcript_hash"]
        peer = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), b64url_decode(ready["device_pub"]))
        secret = self.key.exchange(ec.ECDH(), peer)
        tx_key, rx_key, session_id = derive_session_keys(
            secret, self.nonce, b64url_decode(ready["device_nonce"]), digest)
        assert b64url_encode(session_id) == ready["session_id"]
        self.session_id = ready["session_id"]
        self.tx, self.rx = AESGCM(tx_key), AESGCM(rx_key)

    def encrypt(self, obj: dict) -> dict:
        counter = self.tx_counter
        sealed = self.tx.encrypt(
            record_nonce(0, counter),
            json.dumps(obj, separators=(",", ":")).encode(),
            record_aad(self.session_id, 0, counter))
        self.tx_counter += 1
        return {"action": "pairing_encrypted", "session_id": self.session_id,
                "counter": str(counter),
                "ciphertext": b64url_encode(sealed[:-16]),
                "tag": b64url_encode(sealed[-16:])}

    def decrypt(self, envelope: dict) -> dict:
        counter = int(envelope["counter"])
        assert counter == self.rx_counter, (counter, self.rx_counter)
        self.rx_counter += 1
        plain = self.rx.decrypt(
            record_nonce(1, counter),
            b64url_decode(envelope["ciphertext"]) + b64url_decode(envelope["tag"]),
            record_aad(self.session_id, 1, counter))
        return json.loads(plain)


def make_controller(tmp: Path, mtu: int = 163, sdk_token=FAKE_SDK_TOKEN):
    identity = Identity("02:11:22:33:ab:cd")
    transport = FakeTransport(mtu)
    pairing = PairingSession(
        node_id=identity.node_id, device_id=identity.device_id,
        mac=identity.mac, firmware_version="0.1.0", sdk_token=sdk_token)
    done = []
    controller = SetupController(
        pairing=pairing, identity=identity, version="0.1.0",
        transport=transport,
        provision=make_provision(tmp, identity.node_id, sdk_token),
        on_complete=lambda: done.append(True))
    return identity, transport, controller, done


def send(controller, obj, mtu: int = 163) -> None:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    for packet in encode_chunks(raw, mtu):
        controller.on_write(packet)
    # Drain synchronously instead of running the worker thread.
    while not controller._inbox.empty():
        controller.handle_message(controller._inbox.get())


def wait_done(done: list) -> None:
    for _ in range(200):
        if done:
            return
        time.sleep(0.01)
    raise AssertionError("provision did not complete")


class PairingFlowTest(unittest.TestCase):
    def test_full_pairing_writes_vita_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            identity, transport, controller, done = make_controller(out)
            app = FakeApp(identity)

            send(controller, {"action": "get_device_info"})
            (info,) = transport.messages()
            self.assertEqual(info["type"], "device_info")
            self.assertEqual(info["node_id"], "gadget-33abcd")
            self.assertEqual(info["pairing_protocol"], 5)
            self.assertEqual(info["pairing_policy"], "confirm_app")

            send(controller, app.hello())
            (ready,) = transport.messages()
            self.assertEqual(ready["type"], "pairing_ready")
            app.accept_ready(ready)

            send(controller, app.encrypt({"action": "pairing_client_finished"}))
            (envelope,) = transport.messages()
            confirmed = app.decrypt(envelope)
            self.assertEqual(confirmed["status"], "pairing_confirmed")
            self.assertEqual(confirmed["sdk_token"], FAKE_SDK_TOKEN)

            send(controller, app.encrypt({"action": "wifi_scan"}))
            (envelope,) = transport.messages()
            scan = app.decrypt(envelope)
            self.assertEqual(scan["type"], "wifi_scan_result")
            self.assertFalse(scan["networks"][0]["secure"])

            send(controller, app.encrypt({
                "action": "provision_v2", "ssid": "HomeWiFi",
                "password": "secret-pw", "access_token": "acc-123",
                "refresh_token": "ref-456", "token_type": "device",
                "username": "user@example.com",
                "api_url": "https://hatch-api.meta.ai",
                "api_url_v2": "https://api.muse.ai",
                "noise_host": "hatch.metaaivm.com",
                "preferred_vm_id": "vm-abc",
            }))
            wait_done(done)
            statuses = [app.decrypt(m)["status"] for m in transport.messages()]
            self.assertEqual(
                statuses, ["wifi_connecting", "wifi_connected", "auth_ok"])

            record = json.loads((out / "pairing.json").read_text())
            # Fields the Vita muse_store parser requires:
            self.assertEqual(record["access_token"], "acc-123")
            self.assertEqual(record["refresh_token"], "ref-456")
            self.assertTrue(re.fullmatch(r"[a-z]+-[0-9a-f]{6}", record["node_id"]))
            self.assertEqual(record["node_id"], identity.node_id)
            self.assertIsInstance(record["access_token_saved_at"], int)
            self.assertGreater(record["access_token_saved_at"], 0)
            # Stored fields, no Wi-Fi password, no full SDK token:
            self.assertEqual(record["api_url_v2"], "https://api.muse.ai")
            self.assertEqual(record["noise_host"], "hatch.metaaivm.com")
            self.assertEqual(record["preferred_vm_id"], "vm-abc")
            self.assertNotIn("secret-pw", json.dumps(record))
            self.assertNotIn(FAKE_SDK_TOKEN, json.dumps(record))
            self.assertEqual(record["sdk_token_hint"], FAKE_SDK_TOKEN[:12])

    def test_small_mtu_chunking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            identity, transport, controller, done = make_controller(
                Path(tmp), mtu=23)
            app = FakeApp(identity)
            send(controller, app.hello(), mtu=23)
            (ready,) = transport.messages()
            app.accept_ready(ready)
            send(controller, app.encrypt({"action": "pairing_client_finished"}), mtu=23)
            (envelope,) = transport.messages()
            self.assertEqual(app.decrypt(envelope)["status"], "pairing_confirmed")

    def test_plaintext_sensitive_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, transport, controller, _ = make_controller(Path(tmp))
            send(controller, {"action": "provision_v2", "ssid": "x"})
            self.assertEqual(transport.messages(), ["error_encryption_required"])

    def test_invalid_hello(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            identity, transport, controller, _ = make_controller(Path(tmp))
            app = FakeApp(identity)
            hello = app.hello()
            hello["pairing_policy"] = "confirm_press"
            send(controller, hello)
            self.assertEqual(
                transport.messages(), ["error_pairing_invalid_hello"])

    def test_bad_json_and_unknown_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, transport, controller, _ = make_controller(Path(tmp))
            send(controller, b"not json")
            send(controller, {"action": "nope"})
            # Statuses outside the plaintext allowlist are suppressed.
            self.assertEqual(transport.messages(), [])

    def test_replayed_counter_disconnects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            identity, transport, controller, _ = make_controller(Path(tmp))
            app = FakeApp(identity)
            send(controller, app.hello())
            (ready,) = transport.messages()
            app.accept_ready(ready)
            record = app.encrypt({"action": "pairing_client_finished"})
            send(controller, record)
            transport.messages()
            send(controller, record)  # replay
            self.assertEqual(transport.disconnects, [0.3])

    def test_disallowed_host_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            identity, transport, controller, done = make_controller(out)
            app = FakeApp(identity)
            send(controller, app.hello())
            app.accept_ready(transport.messages()[0])
            send(controller, app.encrypt({"action": "pairing_client_finished"}))
            app.decrypt(transport.messages()[0])
            send(controller, app.encrypt({
                "action": "provision_v2", "ssid": "x", "password": "y",
                "access_token": "a", "refresh_token": "r",
                "token_type": "device", "api_url_v2": "https://evil.example",
                "noise_host": "hatch.metaaivm.com",
            }))
            (envelope,) = transport.messages()
            self.assertEqual(app.decrypt(envelope)["status"], "error_invalid_host")
            self.assertFalse((out / "pairing.json").exists())
            self.assertEqual(done, [])


class FramingTest(unittest.TestCase):
    def test_roundtrip_and_unchunked(self) -> None:
        assembler = ChunkAssembler()
        self.assertEqual(assembler.feed(b"hello"), b"hello")
        data = bytes(range(256)) * 4
        result = None
        for packet in encode_chunks(data, 23):
            result = assembler.feed(packet)
        self.assertEqual(result, data)

    def test_out_of_order_discards(self) -> None:
        assembler = ChunkAssembler()
        packets = encode_chunks(b"x" * 100, 23)
        self.assertIsNone(assembler.feed(packets[1]))
        self.assertIsNone(assembler.feed(packets[2]))


class IdentityAndTokenTest(unittest.TestCase):
    def test_generate_mac_locally_administered(self) -> None:
        mac = generate_mac(lambda n: bytes([0xFF] * n))
        self.assertEqual(mac, "fe:ff:ff:ff:ff:ff")
        identity = Identity(mac)
        self.assertEqual(identity.node_id, "gadget-ffffff")
        self.assertEqual(identity.ble_name, "MuseGadgetFFFFFF")
        self.assertEqual(identity.device_id, "hatch-link:" + mac)

    def test_identity_reused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = load_or_create(Path(tmp))
            second = load_or_create(Path(tmp))
            self.assertEqual(first, second)
            stored = json.loads((Path(tmp) / "identity.json").read_text())
            self.assertEqual(stored, {"mac": first.mac})

    def test_sdk_token_file_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            self.assertIsNone(load_sdk_token(path, interactive=False))
            (path / "sdk_token.txt").write_text(FAKE_SDK_TOKEN + "\n")
            self.assertEqual(load_sdk_token(path, interactive=False), FAKE_SDK_TOKEN)
            (path / "sdk_token.txt").write_text("mgst_too-short")
            with self.assertRaises(ValueError):
                load_sdk_token(path, interactive=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
