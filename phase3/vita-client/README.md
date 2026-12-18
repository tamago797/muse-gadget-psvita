# Phase 3 里程碑 1：Vita 端 C 協議核心 + self-test VPK

狀態：完成（2026-12-18）。C 協議核心與 Python Spike
（`../spike/`）行為 byte-for-byte 一致，host 測試 37/37 通過，
self-test VPK 已編出（Title ID `MUSEV0002`，App 名「Muse Gadget」），
待實機安裝驗證。本里程碑**不連網路、不用真實憑證**。

## 架構與模組

```
src/
├── muse_crypto.h/.c  原語：SHA-256、HMAC、HKDF、AES-256-GCM、X25519
├── muse_proto.h/.c   協議：Noise XX、chunk framing、service envelope、
│                     control codec、link.register 組裝、token proof
└── main.c            libvita2d self-test 畫面（開機自動跑，START 退出）
tests/test_proto.c    host 測試（系統 gcc，與 Vita 同一份協議碼）
tools/gen_icons.py    LiveArea 圖示產生（8-bit indexed PNG，見下）
```

協議邏輯與平台無關：不碰 socket、不碰檔案，隨機私鑰與 buffer
由呼叫端供應。之後里程碑的模組切分（依 `../README.md` 2.3）：
`ws_client`（wslay + mbedtls TLS）、`muse_api`（fetch_vms/refresh）、
`link`（control stream）、`chat`（NDJSON）、`store`
（identity/pairing 讀寫）會接在 `muse_proto` 之上，`main.c`
屆時換成正式 UI。

## 加密原語選型

自帶可攜 C 實作，理由：

1. Host 測試環境有 `libmbedcrypto.so` 但**沒有 mbedtls headers**，
   無法在 host 直接用 mbedtls；里程碑 1 的目標是 host 與 Vita
   跑同一份協議邏輯碼對照 Spike 向量。
2. Noise 需要的原語集合小（SHA-256/HMAC/HKDF/AES-256-GCM/X25519），
   自帶實作約 600 行，全部以 RFC 7748、NIST GCM、官方
   token-proof 向量與 Spike 固定向量驗證。
3. TLS 里程碑會引入 vdpm `mbedtls` 做傳輸層；屆時 Noise 原語
   可評估遷移到 mbedtls（`mbedtls_gcm`、curve25519 ECDH）。

注意：自帶 AES 為 table-based、**非 constant-time、未經審計**，
僅供本專案協議使用，不要挪作他用。X25519 用 16-limb radix-2^16
field arithmetic（ARMv7 無 `__int128`，5x51 limb 版在 Vita
工具鏈編不過，這是實作時踩到的坑）。

## Host 測試

```sh
phase3/vita-client/tests/run.sh
# 37 passed, 0 failed
```

涵蓋：RFC 7748 向量、低階點拒絕、NIST AES-GCM、Noise XX
固定金鑰三段訊息與 transport 與 Spike 產生的向量 byte-for-byte、
framing（含多 chunk 重組）、envelope 與 Spike/SDK 相同 bytes、
control codec、link.register JSON、官方 token-proof 向量、
全棧本機 control request。

## 編譯 VPK

```sh
export VITASDK="$HOME/vitasdk"
export PATH="$VITASDK/bin:$PATH"
cmake -S phase3/vita-client -B build-vita
cmake --build build-vita
# 產物：build-vita/muse_gadget.vpk
```

`sce_sys/` PNG 必須是 **8-bit indexed**，24-bit truecolour 會讓
安裝在約 99% 以 `0x8010113D` 失敗（Phase 2 教訓）；
`tools/gen_icons.py` 已輸出 indexed PNG，不要改回 RGB。

## Self-test 驗收（實機）

1. 依 `../../phase2/README.md` 的 Windows 11 USB/FTP 步驟傳
   `muse_gadget.vpk` 到 `ux0:/` 並安裝（與 hello-world 是不同
   Title ID，可並存）。
2. 啟動「Muse Gadget」泡泡，畫面應顯示 `8/8 passed` 與逐項 PASS：
   x25519、aes256-gcm、noise xx handshake、noise transport、
   envelope、chunk framing、control + link.register、token-proof。
3. 畫面另顯示 `pairing.json: not found (expected)`
   （只檢查 `ux0:/data/muse/pairing.json` 存在與否，不讀內容；
   配對移轉完成後應變為 found）。
4. START 退出。

## 已知限制

- 無網路：WSS/TLS、fetch_vms、refresh、真實 link.register
  都還沒接（下一里程碑）。
- `platform` 欄位沿用 Spike 的 `"linux"`（未解問題，見
  `../README.md` 第 3 節），真實連線時需實測。
- JSON 組裝用 snprintf 模板，呼叫端需保證欄位不含 `"`/`\`
  （node_id/display_name 來源受控）；JSON 解析尚未實作，
  control 回覆與 chat NDJSON 解析在後續里程碑（預計 jansson）。
- 隨機數來源未接：協議核心由呼叫端供應私鑰，Vita 端需接
  `sceKernelGetRandomNumber` 或 mbedtls CTR-DRBG。
- 自帶加密原語非 constant-time（見選型說明）。

## 下一步

1. 配對移轉：在 Pi/Linux 用官方 client 配對，identity.json +
   pairing.json 傳到 Vita `ux0:/data/muse/`（Pi 端 client 停用）。
2. 里程碑 2：mbedtls TLS + wslay WSS + Noise 握手上實機，
   完成 link.register 並收到回覆。
3. 里程碑 3：chat NDJSON 串流 + 最小聊天 UI。
