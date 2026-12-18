"""SDK token loading and pairing.json output.

The pairing record fields match what the Vita client's muse_store parser
requires (access_token, refresh_token, node_id, access_token_saved_at)
plus the fields the official Linux client stores.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

from .setup_controller import Credentials, ProvisionFailed

# mgst_ plus 43 canonical base64url characters, as issued by gadgets.muse.ai.
_SDK_TOKEN_RE = re.compile(r"mgst_[A-Za-z0-9_-]{43}")


def load_sdk_token(tool_dir: Path, interactive: bool = True) -> str | None:
    """Token from sdk_token.txt, else a no-echo prompt. Never logged."""
    token = ""
    path = tool_dir / "sdk_token.txt"
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    if not token and interactive:
        token = getpass.getpass(
            "貼上 SDK token (mgst_ 開頭，輸入不會顯示；直接按 Enter 表示沒有): "
        ).strip()
    if not token:
        return None
    if not _SDK_TOKEN_RE.fullmatch(token):
        raise ValueError(
            "SDK token 格式不對（應為 mgst_ 開頭共 48 字元），"
            "請到 gadgets.muse.ai/settings/sdk-tokens 重新複製")
    return token


def sdk_token_hint(token: str | None) -> str:
    return token[:12] if token else "none"


def sdk_token_fingerprint(token: str | None) -> str:
    if not token:
        return "none"
    return f"{len(token)} chars, sha256 {hashlib.sha256(token.encode()).hexdigest()[:8]}"


def build_record(credentials: Credentials, node_id: str,
                 sdk_token: str | None) -> dict:
    record = {
        "access_token": credentials.access_token,
        "refresh_token": credentials.refresh_token,
        "token_type": "device",
        "username": credentials.username,
        "api_url": credentials.api_url if credentials.api_url.startswith("https://") else "",
        "api_url_v2": credentials.api_url_v2 if credentials.api_url_v2.startswith("https://") else "",
        "noise_host": credentials.noise_host,
        "access_token_saved_at": int(time.time()),
        "sdk_token_hint": sdk_token_hint(sdk_token),
        # The id device_info offered, which the tokens were issued for.
        # Never rename it; it stays bound to these tokens.
        "node_id": node_id,
        "pairing_id": secrets.token_hex(16),
    }
    if credentials.preferred_vm_id:
        record["preferred_vm_id"] = credentials.preferred_vm_id
    return record


def save_pairing(output_dir: Path, credentials: Credentials, node_id: str,
                 sdk_token: str | None) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    record = build_record(credentials, node_id, sdk_token)
    path = output_dir / "pairing.json"
    tmp = output_dir / "pairing.json.tmp"
    tmp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def make_provision(output_dir: Path, node_id: str, sdk_token: str | None):
    def provision(credentials: Credentials, commit) -> None:
        def save() -> bool:
            save_pairing(output_dir, credentials, node_id, sdk_token)
            return True
        try:
            ok = commit(save)
        except OSError:
            raise ProvisionFailed("error_storage") from None
        if not ok:
            raise ProvisionFailed("error_storage")
    return provision
