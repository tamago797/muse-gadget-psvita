# Phase 3：Vita 端 Muse Gadget client

狀態：里程碑 2 完成（2026-12-18）。里程碑 1 的 C 協議核心
（self-test 實機 8/8 PASS）之上，新增網路棧與連線狀態機：
refresh → fetch_vms →（wake）→ WSS → Noise XX → link.register →
idle。Host mock 測試 37 + 29 項全過；新 VPK（Title ID
`MUSEV0002`，版本 00.21）已編出待實機驗證。本里程碑**未連真實
Muse 伺服器、未用真實憑證**，所有連線行為以假 transport 驗證。

## 架構與模組

```
src/
├── muse_crypto.h/.c    原語：SHA-256、HMAC、HKDF、AES-256-GCM、X25519
├── muse_proto.h/.c     協議：Noise XX、chunk framing、service envelope、
│                       control codec、link.register、token proof
├── muse_platform.h/.c  RNG 注入、時鐘、檔案 I/O（Vita sceIo / host stdio）
├── muse_store.h/.c     identity/pairing/sdk_token 解析與 token 原子更新
├── muse_transport.h/.c 位元組流傳輸 vtable（工廠注入，host 可換假傳輸）
├── muse_tls_vita.c     Vita 專用：mbedtls TLS over BSD socket
├── muse_http.h/.c      最小 HTTP/1.1 client（redirect 政策見下）
├── muse_ws.h/.c        最小 RFC 6455 WebSocket client
├── muse_api.h/.c       token refresh / fetch_vms / wake
├── muse_link.h/.c      連線狀態機（step 驅動，狀態回報 UI）
└── main.c              self-test + 狀態畫面（狀態機跑 worker thread）
tests/
├── test_proto.c        協議核心 host 測試（37 項，里程碑 1）
├── test_link.c         假伺服器 mock 測試（29 項，里程碑 2）
└── run.sh              兩套一起跑
third_party/jansson/    vendored jansson 2.15.1（MIT，含 LICENSE）
cacert.pem              Mozilla CA bundle（打包進 VPK，見下）
tools/gen_icons.py      LiveArea 圖示（8-bit indexed PNG）
```

分層原則：協議核心與狀態機不碰 socket/檔案系統 API，傳輸與
時鐘、RNG 全部注入；host 測試與 Vita 跑同一份邏輯碼。

## 選型

| 需求 | 選擇 | 理由 |
|---|---|---|
| TLS | vdpm `mbedtls` 3.6.5 直接使用 | 只需要一條 TLS 棧同時服務 HTTPS 與 WSS；`curl-mbedtls` 多一層依賴與 glue，本專案的 HTTP 需求（3 個 endpoint）用最小 client 即可，且最小 client 能在 host 以假傳輸完整測試 |
| JSON | jansson 2.15.1，**vendored 原始碼** | vdpm 的 `libjansson.a` 是 PIC 編譯，`vita-elf-create` 拒絕其 GOT relocation（`Invalid relocation type 25`，實測）；vendored 後 host 與 Vita 同一份碼。`jansson_private_config.h` 為 host configure 產物，已手動關閉 Vita newlib 缺少的 `HAVE_DLFCN_H`/`HAVE_ENDIAN_H` |
| WebSocket | **自寫最小 client**（約 400 行） | 只需 binary frame、ping/pong、close、fragment 重組；wslay 1.1.1 已安裝評估，但其 callback 模型與 mbedtls BIO 整合仍需自寫 glue，且無法在 host 以同一份碼測試。自寫版含 SHA-1/base64 驗證 `Sec-WebSocket-Accept`、client frame masking、拒絕 masked server frame |
| Noise 原語 | 沿用里程碑 1 自帶實作 | host 無 mbedtls headers；同一份碼對照 Spike 向量。AES table-based、非 constant-time、未審計（見限制） |
| RNG | Vita `sceKernelGetRandomNumber`；TLS 用其播種 CTR-DRBG | host 測試注入固定 RNG |
| pthread | 連結 vdpm `pthread` | mbedcrypto threading 需要；其本身無 GOT relocation |

## CA bundle

- 來源：Mozilla 根憑證（經 curl 專案發行），
  `https://curl.se/ca/cacert.pem`，資料日期 2026-12-03，
  113 張憑證、189,475 bytes，repo 內 `cacert.pem`。
- 打包：VPK 內 `app0:/cacert.pem`；執行時優先讀
  `ux0:/data/muse/cacert.pem`（使用者可自行更新覆蓋），
  其次 `app0:/cacert.pem`。
- 驗證永遠開啟：`MBEDTLS_SSL_VERIFY_REQUIRED` + SNI/hostname
  檢查 + verify result 檢查；CA 載入失敗直接連線失敗
  （fail closed），沒有不安全 fallback。iTLS-Enso 只 patch
  系統 SceHttp/SceSsl，對本 app 的 mbedtls 無效也不需要。
- 更新方式：下載新版 cacert.pem 放到 `ux0:/data/muse/`，
  或更新 repo 內檔案重編 VPK。

## 連線狀態機

```
unpaired ──(pairing.json 出現)──► refresh ─► fetch_vms ─► connect_ws
invalid pairing ──┘                  │            │           │
                                     │            │      5xx ─► wake + backoff
                              401 ─► auth rejected        401/403 ─► 重新 fetch
connect_ws ─► noise ─► register ─► idle（control stream 長連線）
idle ── link.unpaired 事件 ─► unpaired by Muse
任何階段失敗 ─► backoff（2s 指數退避，上限 60s；auth 類下限 15s）
```

政策（對照官方 SDK Linux client）：

- 無 `pairing.json`：停在 `unpaired`，**完全不碰網路**，
  每 2 秒重查檔案，配對移轉後自動開始。
- pairing 檔存在但欄位不合法（缺 token、node_id 格式不符等）：
  `invalid pairing`，同樣不連線。
- access token 超過 3 小時才 refresh；refresh 間隔下限 300 秒；
  refresh 401 → `auth rejected`（配對被撤銷，需重新配對）；
  暫時性失敗沿用舊 token 繼續。auth rejected / unpaired by
  Muse 每 60 秒才重查配對檔，不打伺服器。
- `api_url_v2` / `noise_host` 只接受 allowlist
  （`api.muse.ai`、`hatch-api.meta.ai`、`hatch.metaaivm.com`），
  其餘一律退回預設值，避免配對檔被竄改導向假伺服器。
- VM 選擇：`preferred_vm_id` > default > 第一台。
- WSS upgrade 5xx 視為 VM 休眠：呼叫 wake（間隔下限 30 秒）
  後退避重連；401/403 重新 fetch_vms 拿新憑證。
- `link.register` 以空 `commands_v2` 註冊；收到 `link.invoke`
  一律回 `ok:false`（尚無指令實作）。chat 串流尚未實作。
- HTTP redirect：最多 5 次、僅同源、POST 僅 307/308
  （token 不外洩到跨源）。
- token 值永遠不出現在畫面或 log；UI 只顯示狀態、detail
  （錯誤碼/階段）與 node_id。

## Host 測試

```sh
phase3/vita-client/tests/run.sh
# 37 passed, 0 failed   (test_proto)
# 32 passed, 0 failed   (test_link)
```

`test_link` 以腳本化假 transport 模擬伺服器：pairing/identity
解析（含壞檔、惡意 host 退回預設）、token 更新保留其他欄位、
URL 解析、redirect 同源/跨源、chunked body、完整狀態機
refresh → fetch_vms → WSS upgrade（驗 bearer 與 preferred VM）
→ Noise responder 握手 → 解密驗證 link.register → 回覆 →
idle、link.invoke 回 link.result、無配對不連線、invalid
pairing、refresh 401 → auth rejected、WSS 502 → wake + backoff、
link.unpaired 事件。

## 編譯 VPK

```sh
export VITASDK="$HOME/vitasdk"
export PATH="$VITASDK/bin:$PATH"
yes | vdpm install mbedtls   # libvita2d 已裝；jansson 已 vendored
cmake -S phase3/vita-client -B build-vita
cmake --build build-vita
# 產物：build-vita/muse_gadget.vpk
```

`sce_sys/` PNG 必須是 **8-bit indexed**，24-bit truecolour 會讓
安裝以 `0x8010113D` 失敗（Phase 2 教訓）。

## 驗收（實機）

1. 傳 `muse_gadget_phase3.vpk` 到 `ux0:/` 安裝（同 Title ID
   `MUSEV0002`，覆蓋里程碑 1 版本）。
2. 無配對檔時啟動：畫面應顯示 `self-test: 8/8 passed`、
   `state: unpaired` 與提示把 pairing.json 放到
   `ux0:/data/muse/`；此狀態不應有任何網路連線嘗試。
3. （配對移轉後）放好 pairing.json 再啟動：狀態應依序經過
   refresh / fetch_vms / connect_ws / noise / register 到
   `idle`；失敗時顯示階段與錯誤碼，不顯示 token。
4. START 退出。

## 除錯：detail 與 link.log

連線失敗時，畫面 state 下一行的 detail 會直接顯示傳輸層
錯誤（不再只有 `HTTP 0`），例如：

- `fetch_vms: Wi-Fi not connected (netctl rc=0x0 state=0)`
  → Vita Wi-Fi 未連上（state 3 才是已連線含 DHCP）。
- `fetch_vms: DNS failed for api.muse.ai (resolver=0x... gai=-2)`
  → 原生 resolver 與 getaddrinfo 都解析失敗（DNS/網路問題）。
- `fetch_vms: connect failed (api.muse.ai:443 errno=...)`
  → 解析成功但 TCP 連不上（防火牆/路由/伺服器拒絕）。
- `fetch_vms: CA load failed (app0:/cacert.pem unreadable)`
  → CA bundle 讀不到或解析失敗（括號內是最後嘗試的路徑與原因）。
- `fetch_vms: cert verify failed (-0x7780 verify=0x8 ...)`
  → 憑證驗證失敗；verify bitmask 見 mbedtls x509.h
  （0x8 = BADCERT_NOT_TRUSTED、0x1 = EXPIRED，先檢查 Vita
  日期時間是否正確）。
- `fetch_vms: TLS handshake failed (-0x.... ...)`
  → TLS 握手失敗，錯誤碼查 mbedtls ssl.h。
- `WSS: ...` / `token refresh: ...` 同理，分別是 WSS upgrade
  與 token refresh 的傳輸錯誤。

同時每次 state 變化都會 append 一行到
`ux0:/data/muse/link.log`（unix 時間、state、detail；含目標
host 與錯誤字串，**不含** token/Authorization）。實機除錯時
把畫面 detail 或 link.log 最後幾行貼回即可；log 寫入失敗
不會影響連線流程。DNS 解析優先用原生
`sceNetResolverStartNtoa`，getaddrinfo 為 fallback 且逐一
嘗試所有結果。

## 已知限制與未解問題

- **未連真實伺服器驗證**：refresh/fetch_vms/wake/WSS/register
  的欄位與流程依 `../README.md` 協議地圖與官方 SDK Linux
  client 對照實作，假伺服器測試通過，但真實回應格式
  （尤其 chat NDJSON）尚未實測。
- `link.register` 的 `platform` 沿用 `"linux"`（`muse_proto.c`
  寫死）：Vita 應填什麼未明載，真實連線時需實測；
  `model_id` 為 `muse-gadget-vita`、`display_name` 為
  `PS Vita`，同屬推斷。
- 空 `commands_v2` 是否可註冊/聊天未明載，待實測。
- per-VM bearer 有效期、`vm_ws_url` 與 `noise_host` 的確切
  關係未明載；本實作依 Linux client 用 `noise_host` +
  `vm_id` 組 WSS URL，bearer 失效靠 401 重新 fetch。
- SDK token（`ux0:/data/muse/sdk_token`）為可選，存在時
  refresh 會帶上；是否必要未明載。
- 憑證在 `ux0:` 為明文，其他 homebrew 可讀（公開發行前需
  揭露；VPK 絕不內含任何人的 token）。
- Vita 時鐘正確性影響 TLS 驗證與 token 年齡判斷；
  `muse_now_unix` 以本地時間欄位近似（token 年齡用途），
  TLS 由 mbedtls 自行取時。時區偏移可能讓 refresh 提早/
  延後，最壞情況多一次 refresh 或 401 後強制 refresh。
- 自帶 AES 非 constant-time；Noise 靜態金鑰每連線新產生、
  不 pin 伺服器金鑰（與官方 client 相同）。
- 重組緩衝上限 1 MiB、control 訊息 256 KiB、WS 訊息
  128 KiB；多 chunk 假設依序到達、同時只重組一則。
- suspend/resume 後的連線恢復未實測（預期 socket 錯誤 →
  backoff 重連）。
- UI 與 worker thread 共享 detail 字串未加鎖（顯示用途，
  最壞情況一幀亂碼）。

## 下一步

1. 配對移轉：Pi/Linux 官方 client 配對後，把 identity.json +
   pairing.json（+ 選用 sdk_token）傳到 Vita
   `ux0:/data/muse/`，Pi 端 client 停用（同一身分只能一台
   在線），實機驗證狀態機走到 idle。
2. 里程碑 3：chat NDJSON 串流 + 最小聊天 UI（IME 輸入）。

> Note (2026-12-18): `cacert.pem` and `third_party/jansson/src/dtoa.c` exceed the Contents-API push size used while the Pi is offline; they are present in the local tree/VPK and will be pushed from the Pi on 2026-12-21. Until then a fresh clone cannot build vita-client.


WSS upgrade 非 101 時（00.24+），detail/link.log 會帶 status line、www-authenticate/retry-after/x-* headers 與 body 前 200 字元（sanitized、不含 token）；link.log 另記 vm_count、選到的 vm_id/vm_name、token 長度與 noise_host。

00.25+：link.log 在 fetch_vms/WSS/noise/register/idle 每步前寫 `crumb:` 行；若 app crash（C2-12828-1），貼 link.log 最後幾行即可定位死在哪一步。

00.28+：Noise handshake 每步寫 `Noise diag ...` 到 link.log（msg1 len/send rc、recv rn/text/opcode/close/前 16 bytes hex、read_msg2 rc、msg3 len/send rc）；失敗 detail 寫明哪步（如 `Noise: recv rn=-3 text=0 opcode=8 close=1011 head=`）。msg2 接受 ≥96 bytes（官方允許帶 payload）。

## Phase 4: chat UI (00.30)

After `connected`, the app is a chat client (main chat):

- **○** (or tap the bottom bar): Vita IME input (Traditional/Simplified
  Chinese, English, Japanese), Enter sends.
- **△**: quick-send 「今日摘要」 for a fast smoke test.
- **↑/↓ or touch drag**: scroll history. **START**: exit.

Protocol (mirrors the official Linux client's `send_and_wait`):
the worker first opens `POST /chat/subscribe` (service=daemon,
`Accept: application/x-ndjson`, body `{}`), then posts
`POST /chat/stream` with
`{"message":...,"output_modality":"text","device_id":<node_id>}`.
Reply text arrives on the subscription as NDJSON events
(`delta.text_append` fragments, `delta.message_done` /
`message.assistant` final `display_text`, `agent.status` /
`task.status` for activity/completion); events that arrive before
the `/chat/stream` acknowledgement are buffered and replayed, and
replies whose parent is another request are dropped. Deltas append
to the UI live; errors show in the bottom bar without crashing.
Chat content is never written to `link.log`.

UI: libvita2d 960×544 dark theme, status bar (state + node id +
self-test count), user/Muse bubbles with UTF-8 wrapping and
auto-scroll. Font: Vita system PGF via `vita2d_load_system_pgf`
(Chinese + Latin groups; falls back to the default PGF), so no
font file is bundled. UI/worker exchange goes through mutex-guarded
queues (`muse_link_send_chat` / `muse_link_chat_poll` /
`muse_link_snapshot`).

Build note: `-Os` is required — at `-O2` the text segment crosses a
boundary where `vita-elf-create` fails with "segment 1 overlaps".

IME note (00.36): `vita2d_common_dialog_update()` runs every frame
after `vita2d_end_drawing()` and before `vita2d_swap_buffers()`.
Calling it inside the vita2d/GXM drawing scene froze the IME on
00.35. IME lifecycle breadcrumbs (`ime diag ...`: init rc, status
changes, periodic common-dialog update rc, finished/button, term rc)
are appended to `ux0:/data/muse/link.log`; typed text is never logged.

## 00.40：快捷鍵 + 語音（2026-12-19）

快捷鍵：△ 今日摘要、□ 待辦提醒、× 天氣、L 股價（prompt 寫明
先顯示 0050 元大台灣50）、R 清除對話、○ IME、START 退出。
回合進行中送出會被拒（防連發）。

語音走官方 SDK 原生通道，不需第三方 STT/TTS 或額外 key：
按住 SELECT 以內建麥克風錄音（16 kHz S16 mono，上限 30 秒），
放開後以 WAV voice note 送出（`items` base64 file +
`output_modality:"voice"`，同官方 `send_voice`）；回覆文字照常
串流顯示，done 後抓 TTS MP3（`GET /api/voice/tts-stream`，
404 時 legacy `/voice/tts-stream`，同官方 `stream_tts`），
minimp3（CC0，vendored 自官方 SDK esp32 component）解碼後
sceAudioOut 播放。錄音只送 Muse，不上傳第三方；本機保留一份
`ux0:/data/muse/voice.wav` 供驗證。診斷：link.log 的
`voice diag` / `chat diag tts` 行（不記內容）。

## UI 改版（00.50）

比照 wobsoriano PSP 版風格：近白到淺藍漸層、大量留白、左上
狀態小字 + 彩色方塊（Joining Wi-Fi/Connecting 藍、Connected
綠）、中央偏右大尺寸 Muse 角色、淡星芒閃爍；聆聽時角色靠左
縮小、右側 Listening + 珊瑚粉波形條（麥克風即時音量）；回答
時角色靠左、右側 Muse 標題 + 深灰文字串流（最近一問一答，
↑↓/觸控拖曳捲動）。角色輕微浮動/呼吸，模式切換平滑移動。
功能不變：△□×L 快捷、R 清除、○ IME、SELECT push-to-talk、
START 退出。

角色圖與 LiveArea icon 由 `tools/gen_assets.py` 從
`assets/hatch.jpg`（Muse 大頭照）產生（需 Pillow）：白底
flood-fill 去背成透明 RGBA `avatar.png`（打包為
`app0:/avatar.png`）；icon0/bg/startup 為大頭照構圖，量化為
8-bit indexed PNG（color type 3，sce_sys 必要條件）。

## 按鍵改版（00.51）

比照 PSP 版 Hold R to talk：**按住 R 語音**（放開送出）、
**□ 清除對話**、待辦提醒移到 **SELECT 短按**。其他不變：
△ 今日摘要、× 天氣、L 股價（0050 優先）、○ IME、START 退出。
