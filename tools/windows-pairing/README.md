# Windows BLE 配對工具（PS Vita Muse Gadget）

在 Windows 11 PC 上替 PS Vita 做一次性 BLE 配對：PC 以 Vita 的身分廣播
Muse Link setup service，手機 Muse App 配對後產生
`output/identity.json` + `output/pairing.json`，再複製到 Vita 的
`ux0:/data/muse/`。之後 Vita 只用 Wi-Fi，不再需要 PC 或 BLE。

> ⚠️ **未驗證警告**：協議層（pairing v5 握手、加密、provision_v2、
> 檔案格式）已用假 App 在 Linux host 完整測試（12 項全過），但 WinRT
> BLE peripheral 部分**尚未在真實 Windows + 手機上驗證**，可能需要
> 除錯迭代。失敗時把 `pairing.log` 貼回來（不含 token/憑證）。

## 原理（與官方 Linux client 相同）

- 身分：隨機 locally-administered MAC 形狀值，衍生
  `node_id = gadget-<後6碼>`、BLE 名 `MuseGadget<後6碼大寫>`、
  `device_id = hatch-link:<mac>`。身分存在 `output/identity.json`，
  重試會沿用同一個，不要刪（刪了等於換一台裝置）。
- GATT：service `7fdd3d1c-38ea-46cf-8b46-314ecf5f240c`，
  RX `4d593029-...`（write）、TX `d75dc4ca-...`（read/notify），
  訊息以 `0xFE + index + total` chunk framing 傳輸。
- 配對：community mode（`pairing_auth=none`、`confirm_app`），
  P-256 ECDH + HKDF-SHA256 + AES-256-GCM 加密通道；SDK token 在
  `pairing_confirmed` 加密訊息裡交給 App。
- App 下發 `provision_v2`（device token pair + api/noise host）。
  App 流程會要求選 Wi-Fi：工具回報一個合成的開放網路並**丟棄**
  ssid/password（Vita 用自己的 Wi-Fi 設定），照官方 Linux client 做法。
- 與官方的差異：工具不連 Muse API 驗證 token 就回 `auth_ok`
  （Vita 第一次連線時會驗證）；`pairing.json` 欄位與官方相同，
  含綁定 token 的 `node_id`（不可改名）。

## 步驟

1. **裝 Python**：到 python.org 裝 Python 3.11+（64-bit），安裝時勾
   「Add python.exe to PATH」。
2. **解壓縮**這個 zip 到一個資料夾（例如桌面 `windows-pairing`），
   在該資料夾開 PowerShell / 終端機：
   ```
   pip install -r requirements.txt
   ```
3. **SDK token**：到 https://gadgets.muse.ai/settings/sdk-tokens
   建立 token（`mgst_` 開頭），存成同目錄 `sdk_token.txt`（一行）。
   不要把 token 貼到聊天或上傳任何地方。沒放的話執行時會互動詢問
   （輸入不顯示）；沒有 token App 可能拒絕配對。
4. **執行**（藍牙先打開，手機在 PC 旁邊）：
   ```
   python pair_vita.py
   ```
   看到「正在廣播配對服務」後，打開手機 Muse App 新增裝置，
   依 App 流程完成配對（選 Wi-Fi 時隨便選工具回報的那個即可，
   密碼不會被使用）。配對視窗 10 分鐘。
5. **複製到 Vita**：成功後把 `output/identity.json` 和
   `output/pairing.json` 放到 Vita 的 `ux0:/data/muse/`
   （資料夾不存在就建立）：
   - USB：VitaShell 按 SELECT 開 USB，電腦上把檔案放進 `ux0:/data/muse/`
   - FTP：VitaShell 按 SELECT 開 FTP，用 FileZilla/WinSCP 連 Vita IP:1337
6. 在 Vita 開 Muse Gadget app，應從 `unpaired` 進到連線狀態。
   `pairing.json` 含裝置 token，不要貼到聊天或上傳 GitHub；
   複製完可刪掉 PC 上的 `output/` 和 `sdk_token.txt`。

重新配對（換帳號等）：`python pair_vita.py --force`
（會換掉 pairing.json，舊 token 失效；identity 沿用）。

## 常見錯誤排查

- **App 找不到裝置**（最可能的問題）：Windows 不允許自訂 BLE 廣播
  名稱，廣播的是**電腦名稱**而非 `MuseGadgetXXXXXX`；工具另外廣播了
  service UUID 和 manufacturer data（0xFFFF）。先照原電腦名稱試一次，
  App 若認 service UUID 就不用改名。若找不到，而 App 只認
  `MuseGadget` 名稱前綴（官方 SDK 說法），把電腦改名為剛好
  `MuseGadget`（設定 → 系統 → 關於 → 重新命名這部電腦）後重開機再試：
  不要試圖改成完整的 `MuseGadgetXXXXXX`，那是 16 字元，超過 Windows
  電腦名稱 15 字元上限。重試時保留 `output/` 不要刪，工具會沿用同一個
  identity。或等 Pi 開機用官方 Linux client 配對（已驗證路徑）。
  先確認 log 有 `advertising setup service` 和
  `advertisement status: ...STARTED`。
- **「不支援 peripheral 角色」**：藍牙介面卡不支援被連線。換一張
  支援 BLE peripheral 的藍牙（多數 Intel 藍牙可以），更新驅動再試。
- **建立 GATT service 失敗**：藍牙關閉、飛航模式、藍牙被其他程式
  占用，或公司原則禁止。關掉其他 BLE 工具、重開藍牙再試。
- **App 找到但配對中斷/逾時**：把手機放近一點；確認 log 裡的
  `RX action:` 走到哪一步（`pairing_client_hello` →
  `pairing_client_finished` → `provision_v2`），把 `pairing.log` 貼回來。
- **防火牆**：本工具只用 BLE，不開網路連接埠，不需要防火牆例外；
  pip install 需要網路下載套件。
- **`pip install` 失敗**：確認 Python 是 64-bit 3.11+；
  WinRT 套件只有 Windows wheel，在其他系統裝會失敗（正常）。

## 檔案

- `pair_vita.py`：主程式
- `muse_pairing/`：協議層（framing/identity/pairing_session/
  setup_controller/store）與 WinRT 傳輸（winrt_transport）
- `tests/test_protocol.py`：host 測試（假 App 完整配對交換）
- `pairing.log`：執行 log（不含 token/憑證內容）
- `output/`：產出的 identity.json + pairing.json

協議邏輯依官方 muse-gadget-sdk（Apache-2.0）Linux client 重新實作。
