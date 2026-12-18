"""Device side of Muse Gadget BLE pairing, protocol version 5.

Community mode only, matching the official Linux client: pairing_auth is
"none" and the policy is confirm_app, so a valid client-finished record
confirms the session without a physical button. Wire format, transcript,
key schedule and record encryption follow the SDK reference so the Muse
app pairs unchanged. This protects setup secrets from passive observers;
it does not authenticate the ECDH peer.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import json
import os
import re
import threading
import time
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

PAIRING_VERSION = 5
PAIRING_MODEL = "hatch_link"
PAIRING_SUITE = "p256-hkdf-sha256-aes-gcm-v1"
POLICY_APP = "confirm_app"
AUTH_COMMUNITY = "none"

RECORD_LABEL = "hatch-link ble setup v1"
SESSION_ID_LABEL = b"hatch-link session id v1"

CLIENT_FINISHED_TIMEOUT_S = 60
CONFIRMED_TIMEOUT_S = 120
PROVISIONING_TIMEOUT_S = 120

ERROR_INVALID_HELLO = "error_pairing_invalid_hello"
ERROR_DECRYPT = "error_pairing_decrypt"

_P256_POINT_BYTES = 65
_NONCE_BYTES = 16
_SESSION_ID_BYTES = 16
_TAG_BYTES = 16
_MAX_B64_CHARS = 4096
_MAX_CIPHERTEXT_B64_CHARS = 16384
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
_DECIMAL_RE = re.compile(r"[0-9]+")
_TO_DEVICE = 0
_FROM_DEVICE = 1


class PairingError(Exception):
    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


class PairingState(enum.Enum):
    IDLE = "idle"
    WAIT_CLIENT_FINISHED = "wait_client_finished"
    READY = "ready"
    PROVISIONING = "provisioning"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: object, max_chars: int = _MAX_B64_CHARS) -> bytes:
    if not isinstance(text, str) or not 0 < len(text) <= max_chars:
        raise ValueError("invalid base64url length")
    if len(text) % 4 == 1 or not _B64URL_RE.fullmatch(text):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def parse_counter(text: object) -> int:
    if not isinstance(text, str) or not _DECIMAL_RE.fullmatch(text):
        raise ValueError("invalid counter")
    value = int(text)
    if value >= 1 << 64:
        raise ValueError("counter overflow")
    return value


def build_transcript(*, device_id: str, node_id: str, mac: str,
                     firmware_version: str, mobile_pub: str, device_pub: str,
                     mobile_nonce: str, device_nonce: str) -> str:
    fields = (device_id, node_id, mac, firmware_version,
              mobile_pub, device_pub, mobile_nonce, device_nonce)
    if not all(fields):
        raise ValueError("transcript fields must be non-empty")
    return "\n".join([
        f"hatch-link-pairing-v{PAIRING_VERSION}",
        f"version={PAIRING_VERSION}",
        "initiator_role=mobile",
        "responder_role=link",
        f"device_id={device_id}",
        f"node_id={node_id}",
        f"mac={mac}",
        f"model={PAIRING_MODEL}",
        f"firmware_version={firmware_version}",
        f"selected_cipher_suite={PAIRING_SUITE}",
        f"pairing_auth={AUTH_COMMUNITY}",
        "pairing_auth_epoch=0",
        f"pairing_policy={POLICY_APP}",
        "confirm_timeout_seconds=0",
        f"mobile_pub={mobile_pub}",
        f"device_pub={device_pub}",
        f"mobile_nonce={mobile_nonce}",
        f"device_nonce={device_nonce}",
    ])


def derive_session_keys(ecdh_secret: bytes, mobile_nonce: bytes,
                        device_nonce: bytes,
                        transcript_hash: bytes) -> tuple[bytes, bytes, bytes]:
    salt = hashlib.sha256(mobile_nonce + device_nonce + transcript_hash).digest()
    session_secret = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt,
        info=RECORD_LABEL.encode(),
    ).derive(ecdh_secret)
    mobile_tx = HKDFExpand(
        algorithm=hashes.SHA256(), length=32, info=b"mobile->device",
    ).derive(session_secret)
    mobile_rx = HKDFExpand(
        algorithm=hashes.SHA256(), length=32, info=b"device->mobile",
    ).derive(session_secret)
    session_id = hashlib.sha256(
        SESSION_ID_LABEL + transcript_hash + ecdh_secret,
    ).digest()[:_SESSION_ID_BYTES]
    return mobile_tx, mobile_rx, session_id


def record_nonce(direction: int, counter: int) -> bytes:
    return bytes([direction, 0, 0, 0]) + counter.to_bytes(8, "big")


def record_aad(session_id_b64: str, direction: int, counter: int) -> bytes:
    arrow = "m2d" if direction == _TO_DEVICE else "d2m"
    return f"{RECORD_LABEL}|{session_id_b64}|{arrow}|{counter}".encode()


class PairingSession:
    """One pairing session state machine; safe to call from several threads."""

    def __init__(self, *, node_id: str, device_id: str, mac: str,
                 firmware_version: str, sdk_token: str | None,
                 clock: Callable[[], float] = time.monotonic,
                 random_bytes: Callable[[int], bytes] = os.urandom) -> None:
        self._node_id = node_id
        self._device_id = device_id
        self._mac = mac
        self._firmware_version = firmware_version or "unknown"
        self._sdk_token = sdk_token
        self._clock = clock
        self._random_bytes = random_bytes
        self._lock = threading.Lock()
        self._generation = 0
        self._reset_locked()

    def device_info(self) -> dict:
        return {
            "device_id": self._device_id,
            "mac": self._mac,
            "model": PAIRING_MODEL,
            "pairing_protocol": PAIRING_VERSION,
            "pairing_auth": AUTH_COMMUNITY,
            "pairing_auth_epoch": 0,
            "pairing_policy": POLICY_APP,
        }

    @property
    def state(self) -> PairingState:
        with self._lock:
            self._expire_locked()
            return self._state

    @property
    def confirmed(self) -> bool:
        return self.state in (PairingState.READY, PairingState.PROVISIONING)

    def reset(self) -> None:
        with self._lock:
            self._reset_locked()

    def handle_hello(self, message: dict) -> dict:
        version = message.get("version")
        if (isinstance(version, bool)
                or not isinstance(version, (int, float))
                or version != PAIRING_VERSION
                or message.get("pairing_auth") != AUTH_COMMUNITY
                or message.get("pairing_policy") != POLICY_APP):
            raise PairingError(ERROR_INVALID_HELLO)
        with self._lock:
            self._reset_locked()
            try:
                mobile_pub = b64url_decode(message.get("mobile_pub"))
                mobile_nonce = b64url_decode(message.get("mobile_nonce"))
                if (len(mobile_pub) != _P256_POINT_BYTES
                        or mobile_pub[0] != 0x04
                        or len(mobile_nonce) != _NONCE_BYTES):
                    raise ValueError("invalid hello key material")
                peer = ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256R1(), mobile_pub)
            except ValueError:
                self._reset_locked()
                raise PairingError(ERROR_INVALID_HELLO) from None
            device_key = ec.generate_private_key(ec.SECP256R1())
            device_pub = device_key.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint)
            device_nonce = self._random_bytes(_NONCE_BYTES)
            transcript = build_transcript(
                device_id=self._device_id, node_id=self._node_id, mac=self._mac,
                firmware_version=self._firmware_version,
                mobile_pub=b64url_encode(mobile_pub),
                device_pub=b64url_encode(device_pub),
                mobile_nonce=b64url_encode(mobile_nonce),
                device_nonce=b64url_encode(device_nonce))
            transcript_hash = hashlib.sha256(transcript.encode()).digest()
            ecdh_secret = device_key.exchange(ec.ECDH(), peer)
            rx_key, tx_key, session_id = derive_session_keys(
                ecdh_secret, mobile_nonce, device_nonce, transcript_hash)
            self._rx = AESGCM(rx_key)
            self._tx = AESGCM(tx_key)
            self._session_id_b64 = b64url_encode(session_id)
            self._rx_counter = 0
            self._tx_counter = 0
            self._state = PairingState.WAIT_CLIENT_FINISHED
            self._deadline = self._clock() + CLIENT_FINISHED_TIMEOUT_S
            return {
                "type": "pairing_ready",
                "version": PAIRING_VERSION,
                "device_id": self._device_id,
                "node_id": self._node_id,
                "mac": self._mac,
                "model": PAIRING_MODEL,
                "firmware_version": self._firmware_version,
                "pairing_auth": AUTH_COMMUNITY,
                "pairing_auth_epoch": 0,
                "pairing_policy": POLICY_APP,
                "device_pub": b64url_encode(device_pub),
                "device_nonce": b64url_encode(device_nonce),
                "transcript_hash": b64url_encode(transcript_hash),
                "session_id": self._session_id_b64,
            }

    def decrypt(self, envelope: dict) -> str:
        with self._lock:
            if self._expire_locked() or self._state is PairingState.IDLE:
                self._reset_locked()
                raise PairingError(ERROR_DECRYPT)
            try:
                if envelope.get("session_id") != self._session_id_b64:
                    raise ValueError("wrong session")
                counter = parse_counter(envelope.get("counter"))
                if counter != self._rx_counter:
                    raise ValueError("unexpected counter")
                ciphertext = b64url_decode(
                    envelope.get("ciphertext"), _MAX_CIPHERTEXT_B64_CHARS)
                tag = b64url_decode(envelope.get("tag"))
                if len(tag) != _TAG_BYTES:
                    raise ValueError("invalid tag length")
                plaintext = self._rx.decrypt(
                    record_nonce(_TO_DEVICE, counter), ciphertext + tag,
                    record_aad(self._session_id_b64, _TO_DEVICE, counter),
                ).decode("utf-8")
            except (ValueError, InvalidTag):
                self._reset_locked()
                raise PairingError(ERROR_DECRYPT) from None
            self._rx_counter += 1
            return plaintext

    def handle_client_finished(self, command: dict) -> int:
        with self._lock:
            ok = (command == {"action": "pairing_client_finished"}
                  and not self._expire_locked()
                  and self._state is PairingState.WAIT_CLIENT_FINISHED
                  and self._rx_counter == 1)
            if not ok:
                self._reset_locked()
                return 0
            self._generation += 1
            self._state = PairingState.READY
            self._deadline = self._clock() + CONFIRMED_TIMEOUT_S
            return self._generation

    def mark_provisioning(self) -> int:
        with self._lock:
            if not self._expire_locked() and self._state is PairingState.READY:
                self._generation += 1
                self._state = PairingState.PROVISIONING
                self._deadline = self._clock() + PROVISIONING_TIMEOUT_S
            return self._generation if self._state is PairingState.PROVISIONING else 0

    def commit_provisioning(self, generation: int,
                            commit: Callable[[], bool]) -> bool:
        with self._lock:
            valid = (generation != 0 and generation == self._generation
                     and not self._expire_locked()
                     and self._state is PairingState.PROVISIONING)
            return valid and bool(commit())

    def encrypt_json(self, plaintext: str, generation: int = 0) -> dict | None:
        with self._lock:
            if ((generation and generation != self._generation)
                    or self._expire_locked()
                    or self._state is PairingState.IDLE):
                return None
            counter = self._tx_counter
            sealed = self._tx.encrypt(
                record_nonce(_FROM_DEVICE, counter), plaintext.encode("utf-8"),
                record_aad(self._session_id_b64, _FROM_DEVICE, counter))
            self._tx_counter += 1
            return {
                "type": "pairing_encrypted",
                "session_id": self._session_id_b64,
                "counter": str(counter),
                "ciphertext": b64url_encode(sealed[:-_TAG_BYTES]),
                "tag": b64url_encode(sealed[-_TAG_BYTES:]),
            }

    def encrypt_status(self, status: str, generation: int = 0) -> dict | None:
        message = {"type": "status", "status": status}
        # The app reads the SDK token only from pairing_confirmed.
        if self._sdk_token and status == "pairing_confirmed":
            message["sdk_token"] = self._sdk_token
        return self.encrypt_json(
            json.dumps(message, separators=(",", ":")), generation)

    def _reset_locked(self) -> None:
        self._generation += 1
        self._clear_locked()

    def _clear_locked(self) -> None:
        self._state = PairingState.IDLE
        self._deadline = 0.0
        self._rx: AESGCM | None = None
        self._tx: AESGCM | None = None
        self._session_id_b64 = ""
        self._rx_counter = 0
        self._tx_counter = 0

    def _expire_locked(self) -> bool:
        if self._state is PairingState.IDLE or self._clock() <= self._deadline:
            return False
        self._clear_locked()
        return True
