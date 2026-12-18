"""BLE setup command dispatch (transport-independent).

Mirrors the official Linux client's SetupController. Differences, by
design for this one-shot pairing tool:
- The PC is assumed online; wifi_connecting/wifi_connected are reported
  without joining anything, and the ssid/password the app sends are
  dropped (the Vita uses its own Wi-Fi settings). wifi_scan returns one
  synthetic open entry so the app can skip the password step.
- provision() only writes output/pairing.json; it does not verify the
  device token against the Muse API (the Vita verifies on first connect).
Logs never include credential values, only action/status names.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
from dataclasses import dataclass
from typing import Callable, Protocol

from .framing import ChunkAssembler, encode_chunks
from .identity import Identity
from .pairing_session import PairingError, PairingSession

log = logging.getLogger(__name__)

SENSITIVE_ACTIONS = frozenset({
    "provision", "provision_v2", "wifi_scan", "ota", "device.ota",
    "unpair", "set_wifi", "set_auth",
})
PLAINTEXT_STATUSES = frozenset({
    "error_encryption_required",
    "error_pairing_invalid_hello",
    "error_pairing_unavailable",
    "error_pairing_decrypt",
})
DISCONNECT_AFTER_ERROR_S = 0.3

# The only servers pairing may name (same allowlist as the Linux client).
API_URLS = ("https://api.muse.ai", "https://hatch-api.meta.ai")
NOISE_HOSTS = ("hatch.metaaivm.com",)
VM_ID_MAX = 64


class Transport(Protocol):
    def send_packets(self, packets: list[bytes]) -> None: ...
    def mtu(self) -> int: ...
    def disconnect(self, delay: float) -> None: ...


@dataclass(frozen=True)
class Credentials:
    access_token: str
    refresh_token: str
    username: str
    api_url: str
    api_url_v2: str
    noise_host: str
    preferred_vm_id: str = ""


class ProvisionFailed(Exception):
    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


def preferred_vm(value: object) -> str:
    if value is None or value == "":
        return ""
    if (isinstance(value, str) and 0 < len(value) <= VM_ID_MAX
            and all("!" <= c <= "~" for c in value)):
        return value
    log.warning("setup's preferred_vm_id isn't a VM id; ignored")
    return ""


def _compact(obj: dict) -> str:
    return json.dumps(obj, separators=(",", ":"))


class SetupController:
    def __init__(self, *, pairing: PairingSession, identity: Identity,
                 version: str, transport: Transport,
                 provision: Callable[[Credentials, Callable[[Callable[[], bool]], bool]], None],
                 on_complete: Callable[[], None] = lambda: None) -> None:
        self._pairing = pairing
        self._identity = identity
        self._version = version
        self._transport = transport
        self._provision = provision
        self._on_complete = on_complete
        self._assembler = ChunkAssembler()
        self._inbox: queue.Queue[bytes | None] = queue.Queue()
        self._tx_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._plaintext_blocked = False
        self._provisioning = False
        self._worker: threading.Thread | None = None

    def on_write(self, packet: bytes) -> None:
        message = self._assembler.feed(packet)
        if message is not None:
            self._inbox.put(message)

    def on_disconnect(self) -> None:
        log.info("BLE client disconnected; clearing pairing session")
        self._assembler.reset()
        with self._state_lock:
            self._plaintext_blocked = False
        self._pairing.reset()

    def start(self) -> None:
        self._worker = threading.Thread(
            target=self._run, name="ble-setup", daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._inbox.put(None)

    def _run(self) -> None:
        while (message := self._inbox.get()) is not None:
            try:
                self.handle_message(message)
            except Exception:
                log.exception("setup command failed")

    def handle_message(self, raw: bytes, decrypted: bool = False) -> None:
        try:
            command = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            log.warning("invalid command JSON (%d bytes)", len(raw))
            self.send_status("error_invalid_command")
            return
        if not isinstance(command, dict):
            self.send_status("error_invalid_command")
            return
        action = command.get("action")
        action = action if isinstance(action, str) else ""
        log.info("RX action: %s%s", action or "?",
                 " (encrypted)" if decrypted else "")
        with self._state_lock:
            plaintext_blocked = self._plaintext_blocked
        if not decrypted and action == "pairing_client_hello":
            self._handle_hello(command)
        elif not decrypted and action == "pairing_encrypted":
            self._handle_record(command)
        elif action == "get_device_info":
            self.send_json(self.device_info())
        elif not decrypted and plaintext_blocked:
            log.warning("plaintext command ignored after pairing started: %s", action)
        elif not decrypted and action in SENSITIVE_ACTIONS:
            self.send_status("error_encryption_required")
        elif decrypted and action == "pairing_client_finished":
            self._handle_client_finished(command)
        elif decrypted and action in SENSITIVE_ACTIONS and not self._pairing.confirmed:
            self.send_status("error_pairing_confirm_required")
        elif decrypted and action == "wifi_scan":
            self.send_encrypted_json({
                "type": "wifi_scan_result",
                "networks": [{"ssid": "Current connection",
                              "rssi": -40, "secure": False}],
            })
        elif decrypted and action == "provision_v2":
            self._handle_provision(command)
        else:
            self.send_status("error_unknown_action")

    def device_info(self) -> dict:
        return {
            "type": "device_info",
            "node_id": self._identity.node_id,
            "version": self._version,
            **self._pairing.device_info(),
            "build_sha": "",
            "network_ready": True,
        }

    def _handle_hello(self, command: dict) -> None:
        try:
            ready = self._pairing.handle_hello(command)
        except PairingError as err:
            self.send_status(err.status)
            return
        with self._state_lock:
            self._plaintext_blocked = True
        self.send_json(ready)

    def _handle_record(self, envelope: dict) -> None:
        try:
            plaintext = self._pairing.decrypt(envelope)
        except PairingError as err:
            self.send_status(err.status)
            self._transport.disconnect(DISCONNECT_AFTER_ERROR_S)
            return
        self.handle_message(plaintext.encode("utf-8"), decrypted=True)

    def _handle_client_finished(self, command: dict) -> None:
        generation = self._pairing.handle_client_finished(command)
        if not generation:
            self.send_status("error_pairing_decrypt")
            self._transport.disconnect(DISCONNECT_AFTER_ERROR_S)
            return
        log.info("pairing confirmed (app consent)")
        self.send_status("pairing_confirmed", generation)

    def _handle_provision(self, command: dict) -> None:
        def text(key: str) -> str:
            value = command.get(key)
            return value if isinstance(value, str) else ""

        if (not isinstance(command.get("ssid"), str)
                or not isinstance(command.get("password"), str)
                or not text("access_token")
                or not text("refresh_token")
                or text("token_type") != "device"):
            self.send_status("error_missing_credentials")
            return
        if not ((not text("api_url") or text("api_url") in API_URLS)
                and (not text("api_url_v2") or text("api_url_v2") in API_URLS)
                and (not text("noise_host") or text("noise_host") in NOISE_HOSTS)):
            log.warning("setup named a server this client doesn't allow")
            self.send_status("error_invalid_host")
            return
        generation = 0
        with self._state_lock:
            if self._provisioning:
                refusal = "error_operation_in_progress"
            else:
                generation = self._pairing.mark_provisioning()
                refusal = None if generation else "error_pairing_confirm_required"
                self._provisioning = bool(generation)
        if refusal:
            self.send_status(refusal)
            return
        # Wi-Fi fields deliberately dropped: the Vita joins its own network.
        credentials = Credentials(
            access_token=text("access_token"),
            refresh_token=text("refresh_token"),
            username=text("username"),
            api_url=text("api_url"),
            api_url_v2=text("api_url_v2"),
            noise_host=text("noise_host"),
            preferred_vm_id=preferred_vm(command.get("preferred_vm_id")),
        )
        threading.Thread(target=self._run_provision,
                         args=(credentials, generation),
                         name="provision", daemon=True).start()

    def _run_provision(self, credentials: Credentials, generation: int) -> None:
        try:
            self.send_status("wifi_connecting", generation)
            self.send_status("wifi_connected", generation)

            def commit(save: Callable[[], bool]) -> bool:
                return self._pairing.commit_provisioning(generation, save)

            try:
                self._provision(credentials, commit)
            except ProvisionFailed as err:
                log.warning("provisioning failed: %s", err.status)
                self.send_status(err.status, generation)
                self._transport.disconnect(0.5)
                return
            self.send_status("auth_ok", generation)
            log.info("setup complete")
            self._on_complete()
        finally:
            with self._state_lock:
                self._provisioning = False

    def send_status(self, status: str, generation: int = 0) -> None:
        with self._tx_lock:
            envelope = self._pairing.encrypt_status(status, generation)
            if envelope is not None:
                self._send_locked(_compact(envelope))
                log.info("TX status (encrypted #%s): %s",
                         envelope["counter"], status)
                return
            with self._state_lock:
                blocked = self._plaintext_blocked
            if generation or blocked or status not in PLAINTEXT_STATUSES:
                log.info("TX status suppressed: %s", status)
                return
            self._transport.send_packets([status.encode()])
            log.info("TX status: %s", status)

    def send_json(self, obj: dict) -> None:
        with self._tx_lock:
            self._send_locked(_compact(obj))
            log.info("TX %s", obj.get("type"))

    def send_encrypted_json(self, obj: dict, generation: int = 0) -> None:
        with self._tx_lock:
            envelope = self._pairing.encrypt_json(_compact(obj), generation)
            if envelope is None:
                log.info("TX %s suppressed: no session", obj.get("type"))
                return
            self._send_locked(_compact(envelope))
            log.info("TX %s (encrypted #%s)", obj.get("type"), envelope["counter"])

    def _send_locked(self, text: str) -> None:
        packets = encode_chunks(text.encode("utf-8"), self._transport.mtu())
        self._transport.send_packets(packets)
