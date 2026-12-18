#!/usr/bin/env python3
"""替 PS Vita Muse Gadget 做一次性 BLE 配對（Windows 11）。

在 PC 上以 Vita 的身分廣播 Muse Link setup service，用手機 Muse App
配對，產生 output/identity.json + output/pairing.json，再複製到 Vita 的
ux0:/data/muse/。詳見 README.md。Log 寫到 pairing.log（不含 token/憑證）。
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import threading
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOL_DIR))

from muse_pairing.identity import load_or_create
from muse_pairing.pairing_session import PairingSession
from muse_pairing.setup_controller import SetupController
from muse_pairing.store import load_sdk_token, make_provision, sdk_token_fingerprint

VERSION = "0.1.0"  # firmware_version offered to the app, as the Linux client
SETUP_WINDOW_S = 600
SHUTDOWN_DELAY_S = 1.5

log = logging.getLogger("pair_vita")


def setup_logging() -> None:
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    root.addHandler(console)
    file_handler = logging.FileHandler(TOOL_DIR / "pairing.log", encoding="utf-8")
    file_handler.setFormatter(fmt)
    root.addHandler(file_handler)


async def run(args: argparse.Namespace) -> int:
    from muse_pairing.winrt_transport import BluetoothUnavailable, WinRtTransport

    output_dir = TOOL_DIR / "output"
    identity = load_or_create(output_dir)
    if (output_dir / "pairing.json").exists() and not args.force:
        print("output/pairing.json 已存在。重新配對會換掉它（舊 token 失效），"
              "確定要重配請加 --force。")
        return 2
    try:
        sdk_token = load_sdk_token(TOOL_DIR, interactive=not args.no_prompt)
    except ValueError as exc:
        print(f"錯誤：{exc}")
        return 2
    if sdk_token is None:
        print("警告：沒有 SDK token。App 可能拒絕配對，或配對後功能受限。"
              "建議先到 gadgets.muse.ai/settings/sdk-tokens 建立，"
              "存成同目錄 sdk_token.txt 再執行。")
    log.info("identity node_id=%s ble_name=%s sdk_token=%s",
             identity.node_id, identity.ble_name,
             sdk_token_fingerprint(sdk_token))

    pairing = PairingSession(
        node_id=identity.node_id, device_id=identity.device_id,
        mac=identity.mac, firmware_version=VERSION, sdk_token=sdk_token)
    completed = threading.Event()
    controller: SetupController | None = None
    transport = WinRtTransport(
        on_write=lambda packet: controller.on_write(packet),
        on_disconnect=lambda: controller.on_disconnect())
    controller = SetupController(
        pairing=pairing, identity=identity, version=VERSION,
        transport=transport,
        provision=make_provision(output_dir, identity.node_id, sdk_token),
        on_complete=completed.set)

    try:
        await transport.start()
    except BluetoothUnavailable as exc:
        print(f"藍牙無法使用：{exc}")
        return 1
    except ImportError as exc:
        print(f"缺少 WinRT 套件：{exc}\n請先執行 pip install -r requirements.txt")
        return 1

    print(f"\n正在廣播配對服務（身分 {identity.ble_name} / {identity.node_id}）。")
    print("注意：Windows 廣播的名稱是電腦名稱，不是 MuseGadget 開頭；"
          "App 若以 service UUID 搜尋仍應找得到。")
    print("請打開手機 Muse App 新增裝置並完成配對（視窗 10 分鐘，Ctrl+C 取消）。")
    controller.start()
    try:
        deadline = asyncio.get_running_loop().time() + SETUP_WINDOW_S
        while not completed.is_set():
            if asyncio.get_running_loop().time() > deadline:
                print("\n配對視窗逾時（10 分鐘）。請重新執行再試，"
                      "並把 pairing.log 貼回來除錯。")
                return 1
            await asyncio.sleep(0.2)
    except KeyboardInterrupt:
        print("\n已取消。")
        return 130
    finally:
        controller.stop()
        await asyncio.sleep(SHUTDOWN_DELAY_S)
        transport.stop()

    print("\n配對成功！已產生：")
    print(f"  {output_dir / 'identity.json'}")
    print(f"  {output_dir / 'pairing.json'}")
    print("\n下一步：把這兩個檔案複製到 Vita 的 ux0:/data/muse/（資料夾不存在就建立）")
    print("  USB：VitaShell 按 SELECT 開 USB，電腦上把檔案放進 ux0:/data/muse/")
    print("  FTP：VitaShell 按 SELECT 開 FTP，用 FileZilla/WinSCP 連 Vita IP:1337")
    print("放好後在 Vita 開 Muse Gadget app，應從 unpaired 進到連線狀態。")
    print("pairing.json 含裝置 token，不要貼到聊天或上傳 GitHub。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true",
                        help="output/pairing.json 已存在時仍重新配對")
    parser.add_argument("--no-prompt", action="store_true",
                        help="不互動詢問 SDK token（只讀 sdk_token.txt）")
    args = parser.parse_args()
    setup_logging()
    if sys.platform != "win32":
        print("這個工具只能在 Windows 11 執行（WinRT BLE peripheral）。")
        return 2
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
