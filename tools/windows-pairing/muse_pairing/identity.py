"""Stable device identity for the Vita, generated on the pairing PC.

Same rules as the official Linux client: a random locally-administered
MAC-shaped value; node_id and BLE name end in the same six hex digits.
The identity is kept in output/identity.json and reused across retries so
a failed attempt does not change the device the app paired with. It is
never derived from the PC's real Bluetooth/Wi-Fi address.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

NODE_ID_PREFIX = "gadget-"
BLE_NAME_PREFIX = "MuseGadget"
_MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


@dataclass(frozen=True)
class Identity:
    mac: str

    @property
    def suffix(self) -> str:
        return self.mac.replace(":", "")[-6:]

    @property
    def node_id(self) -> str:
        return NODE_ID_PREFIX + self.suffix

    @property
    def device_id(self) -> str:
        return "hatch-link:" + self.mac

    @property
    def ble_name(self) -> str:
        return BLE_NAME_PREFIX + self.suffix.upper()


def generate_mac(random_bytes: Callable[[int], bytes] = os.urandom) -> str:
    octets = bytearray(random_bytes(6))
    octets[0] = (octets[0] & 0xFC) | 0x02  # unicast, locally administered
    return ":".join(f"{b:02x}" for b in octets)


def load_or_create(directory: Path) -> Identity:
    path = directory / "identity.json"
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stored = {}
    mac = stored.get("mac") if isinstance(stored, dict) else None
    if isinstance(mac, str) and _MAC_RE.fullmatch(mac):
        return Identity(mac)
    identity = Identity(generate_mac())
    directory.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mac": identity.mac}, indent=2) + "\n", encoding="utf-8")
    return identity
