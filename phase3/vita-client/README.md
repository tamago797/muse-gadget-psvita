# Muse Gadget for PS Vita — vita-client（00.56）

狀態：**00.56**（00.54 全功能實機驗證；00.55 待授權通知、00.56 GPU crash 防禦待實機確認）（2026-12-19，PCH-2000 / 3.65
Ensō，Title ID `MUSEV0002`）。原生 C client：token refresh →
fetch_vms → WSS → Noise XX → link.register → 聊天串流（文字 +
語音 + TTS），PSP 版風格 UI，官方 SDK avatar mood clips，
設定選單（avatar 樣式/濾鏡/大小/語音/主題/待授權通知）。
00.56 GPU crash 防禦：回覆文字進 UI 前先 sanitize（移除 emoji/符號/無效 UTF-8、截斷不切字元）、回覆換行改快取（不再每幀逐字量寬）、TTS/beep 音訊 port 序列化、MP3 大小/格式上限與 thread stack 加大，log 補 render/tts breadcrumb。
00.55 新增待授權通知（approvals.snapshot 橫幅 + 提示音，
idle 也能收到；授權仍需手機 app）。Host 測試 37 + 47 項全過。
使用者操作手冊見 repo 根目錄 README「使用手冊（00.55）」；本檔是 vita-client 的架構、建置與
開發筆記。

## 使用手冊摘要（00.55）

- **安裝**：VitaShell（USB/FTP）傳 `muse_gadget_phase3.vpk`
  到 Vita 後安裝；新版覆蓋安裝，配對檔與設定不受影響。
- **配對**：Vita 無 BLE，先用 `tools/windows-pairing/` 在
  Windows PC 與 Muse app 配對，再把 `identity.json` +
  `pairing.json` + `sdk_token` 放到 `ux0:/data/muse/`。
  這三個憑證檔**不可刪**；`link.log`、`voice.wav` 可刪。
- **按鍵**：△ 今日摘要、SELECT 短按待辦、SELECT 長按設定、
  × 天氣、L 股價（0050 優先）、□ 清除、按住 R 說話放開
  送出、○ IME 輸入、↑↓ 捲動、START 退出；觸控點底部開
  IME、點右上角開設定、拖曳捲動。
- **設定選單**：avatar 樣式（官方像素 / 毛絨大頭照 /
  自訂圖片 `ux0:/data/muse/avatar.png` / 無角色）、像素濾鏡
  （銳利/平滑）、角色大小、語音回覆開關、淺深主題、
  待授權通知開關；存 `ux0:/data/muse/settings.json`。
- **待授權通知（00.55）**：有待授權時頂部琥珀色脈動橫幅
  + 提示音，idle 也能收到，授權完自動消失；授權本身
  仍需在手機 app 按（SDK 無授權 API）。
- **別人 build**：clone 本 repo + 官方 SDK，
  `MUSE_GADGET_SDK=...` 建置自動產 avatar sheets；無 SDK
  也能 build 並 fallback。官方 avatar 不可入 repo/Release
  （授權見文末）。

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
├── test_link.c         假伺服器 mock 測試（47 項：連線/聊天/語音/待授權）
└── run.sh              兩套一起跑
third_party/jansson/    vendored jansson 2.15.1（MIT，含 LICENSE）
third_party/minimp3/    minimp3（CC0，TTS MP3 解碼）
cacert.pem              Mozilla CA bundle（打包進 VPK，見下）
tools/gen_icons.py      LiveArea 圖示（8-bit indexed PNG）
tools/gen_assets.py     毛絨角色/ICON 產圖（assets/hatch.jpg → avatar.png）
tools/gen_avatar.py     官方 avatar mood clips 產圖（需自己的 SDK）
assets/hatch.jpg        毛絨大頭照原圖（gen_assets.py 產圖來源）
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
# 47 passed, 0 failed   (test_link)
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
# 官方 avatar clips（選用）：export MUSE_GADGET_SDK=/path/to/muse-gadget-sdk
# 產圖需要 Pillow；無 SDK 時自動 fallback，不擋 build
cmake -S phase3/vita-client -B build-vita
cmake --build build-vita
# 產物：build-vita/muse_gadget.vpk
```

`sce_sys/` PNG 必須是 **8-bit indexed**，24-bit truecolour 會讓
安裝以 `0x8010113D` 失敗（Phase 2 教訓）。

## 驗收（實機）

1. 傳 VPK 到 `ux0:/` 用 VitaShell 安裝（覆蓋舊版即可）。
2. 無配對檔時啟動：停在 `unpaired`、不碰網路；放好
   `identity.json` + `pairing.json` + `sdk_token` 到
   `ux0:/data/muse/` 後自動連到 `connected`。
3. △ 快捷、○ IME 輸入、按住 R 說話，確認回覆串流與
   TTS 播放；長按 SELECT 開設定切換 avatar/主題。
4. START 乾淨退出。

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

- 真實連線、聊天串流、語音/TTS 已實機驗證（00.40 起）；
  協議欄位依官方 SDK Linux client 對照實作。
- `link.register` 的 `platform` 沿用 `"linux"`（`muse_proto.c`
  寫死）：Vita 應填什麼未明載，真實連線時需實測；
  `model_id` 為 `muse-gadget-vita`、`display_name` 為
  `PS Vita`，同屬推斷。
- 空 `commands_v2` 註冊與聊天已實機驗證可用。
- per-VM bearer 有效期、`vm_ws_url` 與 `noise_host` 的確切
  關係未明載；本實作依 Linux client 用 `noise_host` +
  `vm_id` 組 WSS URL，bearer 失效靠 401 重新 fetch。
- SDK token（`ux0:/data/muse/sdk_token`）refresh 時需要，
  與 identity/pairing 一起放 `ux0:/data/muse/`，不可刪。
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
- UI/worker 交換已走 mutex 佇列（00.30 起）。

## 下一步

- cacert.pem / dtoa.c / hatch.jpg / workflow 已於 2026-12-21 從 Pi 補推，fresh clone 可直接 build、CI 產雙 app artifact（已驗證綠燈）。
- GitHub Release（手動建立，附不含官方 avatar sheets 的
  VPK 或說明自產方式）。

> Note (2026-12-21): `cacert.pem`, `third_party/jansson/src/dtoa.c`, `assets/hatch.jpg` and the dual-app CI workflow have been pushed from the Pi; a fresh clone builds vita-client directly and CI is green.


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

## 角色動畫加強（00.52）

程序動畫（libvita2d texture transform，不需新圖）：進場彈跳 +
揮手感 tilt、idle 呼吸/漂移/搖擺/偶爾小跳（squash & stretch
落地壓扁）/眨眼擠壓、聆聽隨音量律動 + 波形條彈跳物理、思考
搖頭 + 思考泡泡、說話節奏 bob + 光球輝光（藍紫↔粉紫）+ 環繞
星芒、星芒漂移閃爍 + 偶爾大閃光、上升泡泡、地面影子、模式
切換彈簧 overshoot。眨眼用快速 scale_y 擠壓模擬（真眼皮需要
分開的眼部圖層）。

## 官方 avatar（00.53）

角色改用 Muse Gadget SDK 自帶的官方 avatar（手捧發光球那隻），
取代 00.50–00.52 的大頭照程序動畫。SDK 的 renderer
（`esp32/avatar/muse_pixel.c`，64×64 程序像素繪製）每種 mood 一段
clip：boot / idle / listening（藍）/ thinking（粉紫）/ speaking
（綠）/ happy / error / off，25 fps。`tools/gen_avatar.py` 在建置
時編譯 renderer 產出 PNG sprite sheet 打包進 VPK
（`app0:/avatar/<mood>.png`），main.c 依狀態播放。

**授權**：avatar 是 Meta 的角色，SDK 的 Apache licence 不涵蓋。
產出的 clip 只能從自己的 SDK copy 產生、自己裝置使用，
**不可放進 repo 或 Release**（已 gitignore）。建置需要 SDK：
`MUSE_GADGET_SDK=/path/to/muse-gadget-sdk`（預設
`~/workspace/twatch-muse-gadget/muse-gadget-sdk`），或手動跑
`python3 tools/gen_avatar.py <sdk> <out-dir>`。比照
wobsoriano/muse-gadget-psp 的做法。LiveArea ICON 仍用大頭照。

## 待授權通知（00.55）

SDK 沒有授權 API，權限卡片只能在手機 app 按。app 會解析聊天
串流的 `approvals.snapshot` 事件（連線後即主動開啟 subscribe
串流，沒聊天也會收到）：有待授權時畫面頂部跳脈動橫幅
「⚠ 有 N 個待授權，請在手機 app 確認」+ 第一則標題，並發
短提示音（TTS 播放中不打擾）；在手機授權完、pending 歸零後
橫幅自動消失。設定選單「待授權通知」可關閉（預設開）。
真實事件 schema 未公開，解析採防禦式多形狀（pending 陣列 /
pending_count / snapshot 包裝等），log 只記 count 與欄位名。

## 設定選單（00.54）

長按 **SELECT**（短按仍是待辦提醒）或點右上角齒輪開啟設定，
↑↓ 選擇、○ 切換、× 關閉（也可點選單列切換、點選單外關閉）。
設定存 `ux0:/data/muse/settings.json`，下次啟動自動載入：

| 項目 | 選項 |
|---|---|
| Avatar 樣式 | 官方像素（mood clips）/ 毛絨大頭照 / 絨毛兔子（個人版）/ 自訂圖片 / 點陣聖誕樹 / 無角色（純文字） |
| 像素濾鏡 | 銳利像素（point）/ 平滑（linear） |
| 角色大小 | 大 / 中 / 小 |
| 語音回覆 | 開 / 關（關閉時不播放 TTS，文字照常） |
| 主題 | 淺色 / 深色 |
| 待授權通知 | 開 / 關（見上「待授權通知（00.55）」） |

官方只有一種像素角色樣式（mood clips 換表情/顏色，不是換
角色）；SDK 的 avatar 工具是把任意圖片轉成像素 pack。VPK 內
可並存多種樣式直接切換（個人使用）：官方像素 sheets、毛絨
大頭照都打包在同一 VPK。自訂圖片由使用者自己放一張 PNG 到
`ux0:/data/muse/avatar.png`（建議去背透明、直式），選
「自訂圖片」即顯示，不需重編 VPK。所選樣式的圖檔若不存在
（例如沒用 SDK 建置、沒有像素 clips，或還沒放自訂圖），app
會自動 fallback 到可用的樣式，不會 crash。官方 sheets 仍不
可入 repo/Release（授權見下）。

## 別人如何用（從 GitHub 建自己的版本）

官方 avatar 是 Meta 的角色，SDK 的 Apache licence 不涵蓋，
所以產出的 clip **不能放進本 repo 或 Release**；每個人從
自己的 SDK copy 在本機產生、自己裝置使用（比照
wobsoriano/muse-gadget-psp）。流程：

```sh
# 1. clone 本 repo
git clone https://github.com/tamago797/muse-gadget-psvita
cd muse-gadget-psvita

# 2. clone 官方 SDK（只用來產生 avatar clips，不入 repo）
git clone https://github.com/facebookincubator/muse-gadget-sdk \
    ~/muse-gadget-sdk

# 3. 建置（需要 VitaSDK + Pillow；gen_avatar 會自動產 sheets）
export VITASDK="$HOME/vitasdk"
export PATH="$VITASDK/bin:$PATH"
export MUSE_GADGET_SDK="$HOME/muse-gadget-sdk"
cmake -S phase3/vita-client -B build-vita
cmake --build build-vita
# 產物：build-vita/muse_gadget.vpk
```

沒有 SDK 也能 build：不設 `MUSE_GADGET_SDK`（或路徑不存在）
時 CMake 只警告、不產像素 clips，VPK 照常產出，app 執行時
自動 fallback 毛絨大頭照或無角色。毛絨大頭照原圖
`assets/hatch.jpg` 若不在 repo 內，建置會改用 stdlib 產生的
星芒 icon、略過毛絨 texture，同樣不擋 build。

配對（Vita 無 BLE，需先在有 BLE 的裝置配對再移轉憑證）：
見 repo 內 `tools/windows-pairing/`（Windows 11 BLE 配對工具）
的 README；配對產生的 `identity.json` + `pairing.json`
（+ `sdk_token`）放到 Vita 的 `ux0:/data/muse/` 後開 app
即可連線。憑證是個人的，絕不可 commit 或附在 Release。

## 00.58 GPU crash hardening (delta streaming)

Real-device crash mid-stream at reply len ~161. Root-cause
candidates fixed: wrap measured the whole growing line per
character (O(n^2) PGF glyph lookups) and re-ran on every delta
with a file-append log each time; background drew ~200 primitives
per frame from the default vita2d temp pool. Fixes: per-codepoint
width cache, rewrap throttled to ~5 Hz while streaming, no
per-delta file I/O, fewer background draws, 4 MB vita2d pool,
texture guards, and a 1 Hz `ux0:/data/muse/frame_phase.txt`
breadcrumb (overwrite) for post-crash localization.

## 00.59 avatar styles: dot tree + plush rabbit

Dot-matrix Christmas tree (settings value 4): procedural white
dot cone rotating about the Y axis on a black panel, depth-based
dot size/brightness, ~10%-height dotted trunk, falling snow;
decorations fixed on the surface rotate with it (small white
snowflake, medium real-time clock with red second hand, large
white snowflake, "Merry Christmas" lettering wrapped
left-to-right fading at the back) and a blue Star of Bethlehem
on top rotates in sync (squashes edge-on). <=700 points total
in two depth passes. Generic graphics, included in the clean
release. Rotation speed/brightness vary by state
(listening/thinking faster, speaking pulses, error/off dim).

Plush rabbit secretary (settings value 5, personal build only):
cream plush rabbit with headset at a laptop, cut out from a
locally supplied assets/rabbit.webp by tools/gen_rabbit.py and
packaged as app0:/rabbit.png (+ rabbit_paw.png/
rabbit_paw_r.png paw sprites; base paw erased) with breathing
and alternating typing-paw animation (faster while thinking).
Four Dutch-rabbit fur colourways (black/grey/orange/brown-white,
default orange-white) are recoloured programmatically keeping
the white blaze/belly; Settings > Rabbit fur, persisted as
rabbit_color in settings.json.
Derived from the official style: gitignored, never committed,
excluded from MUSE_CLEAN_RELEASE.

00.66: rabbit switched to the corrected avatar-option-2 grey-white artwork (white ventral/forepaws, small grey waist patch matching the head); white areas stay white in all four colourways, grey areas take the fur colour, grey-white default.
00.65: avatar presence follows server work state - idle /chat/subscribe agent.status activity_code / task.status (phone and scheduled work included, thread events ignored) drives every avatar style: working = fast typing + thought bubble + badge, done = floating hearts ~3 s, pending approval = amber badge (banner kept), error/backoff/unpaired = grey tint + badge, listening = headset glow, speaking = bigger bob, idle = slow breathing. Priority: approval > error > listening/speaking > working > hearts > idle.
00.64: rabbit secretary now uses the grey-white fur artwork (headset + laptop, pink blush, same image as the new Muse avatar); four fur colours recoloured from the grey base, grey-white default; no longer washed out on the dark theme.
00.63: verified rabbit textures have no forehead colour artefact (brown mask checked pixel-wise and visually); version bump rebuild.
00.62: rabbit fur is now a Dutch-rabbit mask - colour around the eyes, cheeks, ears and crown, keeping only a narrow white nose blaze, muzzle and belly (all four colourways).
00.61: rabbit paw fix - fur-masked paw sprites (no boxy desk/laptop ghost), right paw moved from the laptop lid to the keyboard edge, smaller typing amplitude.
00.60: rabbit textures load lazily (selected fur colour only, 3 textures instead of 12 at startup; smaller 384px textures) after an on-device launch error 0xFFFFFE with 00.59.
