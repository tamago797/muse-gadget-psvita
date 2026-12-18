# Phase 3：Muse 協議 client — PC Spike 結果與協議地圖

狀態：PC Spike 完成（2026-12-18）。協議核心已用純 Python 實作並與
官方 SDK 互通驗證（見 `spike/`，30 passed / 0 failed）。
尚未連真實伺服器、未用真實憑證、未上實機。

資料來源標記：= SDK 文件明載；= 官方 SDK Linux
client 實作（`linux/src/musegadget/`）；= 從
wobsoriano/muse-gadget-psp 的 `link/` crate 結構推斷；
= 本次實作驗證。

## 1. 連線全流程

```
配對（一次性，BLE，在 Pi/Linux 上做，Vita 不參與）
└─ 取得 identity.json + pairing.json，傳到 Vita ux0:/data/muse/
每次連線（Vita，Wi-Fi）:
1. (需要時) POST {api}/device_token/refresh 輪換 token pair
2. GET {api}/fetch_vms 取得 VM 清單 + per-VM bearer
3. (需要時) POST {api}/vm/wake 喚醒休眠 VM
4. WSS wss://{noise_host}/v1/noise?vm_id=... Authorization: Bearer <per-VM>
5. Noise XX 握手（3 段 binary WS frame）
6. Noise transport 內開 stream: POST /api/gadget/control (service=gadget)
└─ 送 link.register，收回覆；之後收 link.invoke / 事件，回 link.result
7. 聊天: 同一 Noise session 內另開 stream POST /chat/stream (service=daemon)
└─ 回覆為 NDJSON 串流
```

### 1.1 配對與身分檔案

Vita 無 BLE，配對在有 BLE 的 Linux/Pi 上用官方 Linux client 完成，
再把兩個檔案移轉到 Vita（Phase 0 分析結論不變）。

- `identity.json`：只有 `{"mac": "xx:xx:xx:xx:xx:xx"}`。隨機產生的
locally-administered MAC 形狀值，跨升級/解除配對保留。
由它衍生：`node_id = "gadget-" + mac 後 6 碼 hex`（小寫）、
BLE 名 `MuseGadgetXXXXXX`、`device_id = "hatch-link:" + mac`。
- `pairing.json`：`provision_v2` 下發並儲存的欄位
`access_token`、`refresh_token`（token_type 必須為 `"device"`）、
`username`、`api_url`、`api_url_v2`、`noise_host`、
`preferred_vm_id`（可選），外加 client 自己記的 `node_id`、
`pairing_id`、`access_token_saved_at`。
**node_id 必須與 token 一起存、永不改名**；沒有 node_id 的舊
pairing 不可用，必須重新配對。
- SDK token（`mgst_...`）是另一個檔案，由使用者在
gadgets.muse.ai 申請、裝置端持有，`pairing_confirmed` 時
回報給 app；refresh 時也放在 body 裡。
沒有 SDK token 配對會被 app 擋下（T-Watch 已驗證）。
- 一個身分同時只能在一台裝置上活著；移轉後 Pi 端 client 必須停用。
Token 輪換會使舊副本失效。

### 1.2 Token refresh

- `POST {api_root}/device_token/refresh`，`api_root` 預設
`https://api.muse.ai`，或 pairing 裡的 `api_url_v2`
（需通過 server_hosts 白名單檢查，否則退回預設）。
- Header：`Authorization: Bearer hatch_refresh:<refresh_token>`
（refresh token 本身可能已帶 `hatch_refresh:` 前綴，取最後一段）、
`X-API-Version: 1.0.0`、User-Agent。
- Body：JSON，含 device_id（node_id），有 SDK token 時含 `sdk_token`。
- 回覆含新的 `access_token` + `refresh_token`，整組原子替換存回
pairing.json，更新 `access_token_saved_at`。
- Linux client 策略：access token 超過 3 小時就 refresh，
失敗至少間隔 300 秒重試；401 = pairing 已被撤銷，清除並要求
重新配對；暫時性失敗繼續用舊 token。

### 1.3 fetch_vms 與 VM 選擇

- `GET {api_root}/fetch_vms`，`Authorization: Bearer <access_token>`。
- 回覆 `vm_list[]`，每筆含 `vm_ws_url`/`vm_url`、per-VM bearer
token、`vm_name`、`vm_id`、`default`。
- 選 VM 順序：device key 綁定的 > `device.set_vm` 選的 >
`preferred_vm_id`（仍在清單中）> default > 第一台。
Vita 無 device key，適用後兩條（與 Linux client 相同）。
- `POST {api_root}/vm/wake` body `{"vm_id":...}` 喚醒休眠 VM。

### 1.4 WSS + Noise XX 握手

- URL：`wss://{noise_host}/v1/noise?vm_id=<url-encoded>`
（可選 `&app_id=`，語音 app 身分，Vita 第一版不用）。
`noise_host` 來自 pairing.json（配對時下發，非寫死）。
- WS upgrade header：`Authorization: Bearer <per-VM token>`。
**身分驗證在 upgrade 這一步完成**，Noise 握手本身不帶憑證。
- Noise 協議名：`Noise_XX_25519_AESGCM_SHA256`
（X25519 DH + AES-256-GCM + SHA-256，空 prologue）。
- 裝置是 initiator，**static keypair 每次連線新產生**，不持久化
（Linux client `NoiseXXInitiator()` 無參數）。所以 Vita 端
不需要保存 Noise 私鑰，也沒有伺服器 static key pinning。
- 三段訊息（皆空 payload，binary WS frame）：
- msg1（32 B）：`e`
- msg2（96 B）：`e, ee, s, es`（s 為加密的 responder static pub）
- msg3（64 B）：`s, se`（加密的 initiator static pub）
- AEAD nonce：`0x00000000 || uint64 BE counter`，counter 從 0 起，
每方向獨立（split 後兩把 key）。AD：握手時為 handshake hash h，
transport 時為空。
- HKDF 為 Noise 規格的 HMAC-SHA256 版（非 RFC 5869 salt/info 形式）。

### 1.5 Noise transport 分層

握手後每個 WS binary frame 是一個 AEAD 加密的 chunk，解密後是
protobuf `NoiseTransportFrame`，重組後是 `ServiceRequest`，
其 payload 是 `ServiceFrame`（一條 HTTP-like stream）：

```
WS binary frame
└─ AES-256-GCM decrypt (AD = 空)
└─ NoiseTransportFrame {1: chunk_id int64, 2: chunk_index,
│ 3: total_chunks, 4: payload}
│ chunk payload 上限 65489 B；chunk_id 為隨機 int64，
│ 同一訊息的 chunks 共用；重組上限 16 MiB / 256 chunks / 60s
└─ ServiceRequest {1: service varint, 2: payload}
service: 0=daemon, 1=sentinel, 2=vault, 3=authd, 6=gadget
└─ ServiceFrame {1: stream_id int64, oneof:
2: ApplicationRequest {1: verb, 2: path, 3: headers[],
4: body, 5: end_body}
3: ApplicationResponse {1: status, 2: headers[],
3: body, 4: end_body}
4: BodyChunk {1: data, 2: end_body}
5: Reset {1: code, 2: reason}}
```

回程是 `ServiceResponse {1: payload}` 包 `ServiceFrame`。
stream_id 由裝置端從 1 遞增分配。proto3 風格：零值/空欄位省略。
Spike 的 envelope/framing 編碼與 SDK byte-for-byte 相同。

### 1.6 Control stream 與 link.register

- 開 stream：`POST /api/gadget/control`，service=`gadget`(6)，
`end_body=false`（長連線）。這是第一條 stream（stream_id=1）。
- 之後雙向都是 body chunk，內容為 **u32 little-endian 長度前綴的
compact JSON**；長度 0 為 keepalive。訊息可跨 chunk。
- 裝置先送：
```json
{"type":"req","id":"<uuid>","method":"link.register","params":{
"node_id":"gadget-xxxxxx","display_name":"...","platform":"linux",
"version":"...","device_family":"gadget","model_id":"...",
"metadata":{"model_name":"..."},"is_wakeup_supported":false,
"commands_v2":{...}}}
```
`device_family` 固定 `"gadget"`；
`model_id` 為 `[a-z0-9-]{1,64}`；`model_name` ≤128 B printable
ASCII（不含 `"` 與 `\`）。`platform` 在 Linux client 寫死
`"linux"`，Vita 該填什麼文件未明載（見未解問題）。
- VM 回覆 register 結果；之後 VM 送 `link.invoke` 請求與事件
（如 `link.unpaired`），裝置以 `link.result` 回覆每個 invoke。
- commands_v2 的每個 command 是 skill schema
（name/description/required/optional/timeout_ms），
Muse 會直接呼叫；只註冊安全的能力。

### 1.7 Chat streaming

- 同一 Noise session 內另開 stream（service=`daemon`）：
`POST /chat/stream`，header `Content-Type: application/json`、
`Accept: application/x-ndjson`、`x-request-id: <uuid>`、`x-app-id`。
- Body：`{"message": "...", "output_modality": "text",
"device_id": "<node_id>"}`；可選 `session_id` 指定 side chat
（新 id 即開新對話），不給就是主對話。
- 回覆：ApplicationResponse（status/headers）後接 BodyChunk 串流，
內容為 NDJSON（一行一個 JSON 事件）。事件型別細節文件未明載，
需實測（見未解問題）。
- 語音/圖片走同一 endpoint，`items` 陣列帶 base64 檔案
（上限 2 MiB）；`output_modality: "voice"` 取得可 TTS 的回覆。
Vita 第一版只做文字。

### 1.8 Token proof（BLE 側，Vita 不需要）

mgcommands 的 token proof 是手機 app 與 BLE gadget 之間的驗證：
`K = HKDF-SHA256(salt="mg token proof v1", access_token, node_id, 32)`，
雙方以 HMAC-SHA256 互證。Vita 走 Wi-Fi 直連 VM，不經手機，
不需要實作；但官方 test vectors 可驗證 HKDF/HMAC 理解，
Spike 已跑 5/5 通過。

## 2. Vita 移植評估

### 2.1 加密與網路原語在 vdpm 的現況（2026-12-18 實查）

| 需求 | vdpm 套件 | 備註 |
|---|---|---|
| TLS client + 憑證驗證 | `mbedtls` 3.6.5 | 自帶 CA bundle 驗證；不需 iTLS-Enso |
| HTTPS（fetch_vms/refresh） | `curl-mbedtls` 8.24 | 或直接用 mbedtls 手寫簡單 HTTP |
| X25519 | mbedtls（curve25519 ECDH） | 或 libsodium `crypto_scalarmult` |
| AES-256-GCM | mbedtls（`mbedtls_gcm`） | nonce 格式照 1.4 |
| SHA-256 / HMAC / HKDF | mbedtls | Noise HKDF 是 HMAC 拼裝，自己寫 20 行 |
| 替代加密庫 | `libsodium` 1.0.22 | 有 X25519/AES-GCM（需確認 AES-GCM 在 Vita 上可用，libsodium 的 AES-GCM 依賴硬體 AES） |
| WebSocket client | `wslay` 1.1.1 | 純 framing 庫，需自己接 mbedtls socket；`websocketpp` 是 C++ header-only，依賴較重 |
| JSON | `jansson` 2.15.1 | 或手寫最小 parser；register/chat 都需要 |
| protobuf wire | 無現成需求 | Spike 證明手寫 varint/length-delimited 即可，約 100 行 C |

結論：**C 路線所有原語都有現成套件**，不需要自己實作加密。
Noise XX 本體（SymmetricState + 三段握手）在 C 約 300–400 行。

### 2.2 語言建議：C（明確建議）

建議 Phase 3 用 **C + VitaSDK + mbedtls + wslay + jansson**，理由：

1. Phase 2 已驗證 C 工具鏈與 CI 全通；vdpm 套件齊全（上表）。
2. Rust `cargo-vita` 是 Tier 3 target、需 nightly build-std，
工具鏈脆弱性在 Phase 0 已記錄；PSP 版 `link/` crate 雖可參考，
但它自帶整套 TLS（rustls-rustcrypto alpha）、WS、HTTP、DNS、
entropy 與 socket 抽象，是為 PSP 無可用 TLS 庫而寫的；
Vita 有 mbedtls，搬 Rust 等於把這些 alpha 依賴一起搬進來，
重用價值只剩 Noise/proto 邏輯（約數百行），與照 Spike 規格
用 C 重寫的成本相近，風險卻高得多。
3. libvita2d UI、IME、麥克風 sample 都是 C，Phase 4 整合順。
4. Spike 已把協議規格驗證到 byte-level，C 實作有明確對照物，
可把 `spike/test_spike.py` 的向量搬成 C 單元測試。

Rust 保留為備案：若 mbedtls 在實機出問題（效能/相容性），
再評估 cargo-vita + PSP link crate 移植。

### 2.3 建議的 Vita 端模組切分

```
src/
noise.c/h Noise XX + CipherState（mbedtls 原語）
framing.c/h chunk framing + envelope protobuf（手寫 wire）
ws_client.c/h wslay + mbedtls TLS socket，CA bundle 內嵌
muse_api.c/h fetch_vms / refresh / wake（curl-mbedtls 或手寫）
link.c/h control stream、link.register、invoke/result
chat.c/h /chat/stream NDJSON 解析
store.c/h identity.json / pairing.json 讀寫（ux0:/data/muse/）
main.c libvita2d UI（Phase 4）
```

## 3. 風險與未解問題

需要真實配對/連線才能驗證（文件與 SDK 碼未明載或無法離線確認）：

1. **`platform` 欄位**：Linux client 寫死 `"linux"`。Vita 填
`"linux"` 冒充、還是新值（如 `"vita"`）會不會被 VM 拒絕？
影響 app 端裝置列表顯示與能力判斷。需實測或問 SDK 社群。
2. **chat NDJSON 事件型別**：串流回覆每一行的 schema
（delta/完成/錯誤/工具呼叫事件）文件未明載，需抓一次真實
回覆（用 Pi Linux client）記錄後再寫 parser。
3. **commands_v2 最小集合**：不註冊任何 command 能否只聊天？
`device.status` 等 base skill 由 app 補，裝置端至少要什麼？
4. **fetch_vms 回覆細節**：per-VM bearer 的有效期、vm_ws_url
與 noise_host 的關係（連線用 pairing 的 noise_host +
vm_id query，vm_url 似乎只用來衍生 vm_id）。
5. **SDK token 在 refresh/fetch 的必要性**：refresh body 可選帶；
不帶或帶錯的後果未明載。Vita 端 SDK token 存放方式
（明文 ux0:）需在 README 揭露。
6. **憑證儲存**：identity/pairing 在 `ux0:` 是明文，其他
homebrew 可讀。無法避免，只能揭露 + 提醒使用者不要分享。
7. **系統時鐘**：TLS 憑證驗證與 token 過期判斷依賴 Vita 時鐘；
時鐘錯誤時的行為與校時方式（NTP？）待實機驗證。
8. **Suspend/resume**：Vita 睡眠後 TCP/Noise session 必斷；
重連策略（退避、重新 fetch_vms、register）與 nonce 不重用
（每次重連新握手即可）需實機測。
9. **wslay + mbedtls 整合**：wslay 的 callback I/O 與非阻塞
socket、ping/pong 回應、fragmentation 行為待實作驗證；
備案是手寫最小 WS client（client frame masking 不難）。
10. **mbedtls AES-GCM/X25519 在 Vita 的效能**：握手只有 3 次 DH，
傳輸量小，預期無問題，但未實測。
11. **CA bundle 更新**：內嵌 Mozilla CA bundle 的體積（約 200KB）
與更新策略；api.muse.ai 與 noise_host 的憑證鏈需確認
在 bundle 涵蓋內。
12. **Gadget SDK Terms**：公開散佈 VPK 前需確認條款，
尤其 SDK token 由使用者自備、不得內嵌任何人的 token。

## 4. Spike 產出

- `spike/muse_noise.py` — 純 stdlib 協議核心實作
- `spike/test_spike.py` — 30 項測試（SDK interop 全開時）
全數通過；無 `cryptography` 時 24 passed / 1 skipped
- `spike/README.md` — 如何重跑
