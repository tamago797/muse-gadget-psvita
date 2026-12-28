# Muse Gadget for PS Vita

**中文版** | [English](README.en.md)

> 將 **PlayStation Vita (PS Vita)** 打造成支援 **Meta Muse AI / Muse Gadgets** 生態系的原生自製裝置（Homebrew Client），並透過 **GitHub** 進行版本管理、自動化編譯（`.vpk`）與 Release 部署的專案藍圖與實作指南。

> **狀態：00.58（00.54 全功能實機驗證；00.55 待授權通知、00.56–00.58 GPU crash 防禦待實機確認）（2026-12-19，PCH-2000 / 3.65 Ensō）。** Vita 原生 C client（`phase3/vita-client/`）已實機打通 token refresh → fetch_vms → WSS → Noise XX → link.register → 聊天串流。UI 為 PSP 版風格：淺藍白漸層（可切深色）、大尺寸 Muse 角色、星芒閃爍、聆聽波形、LiveArea ICON 用 Muse 大頭照。功能：Vita IME 中文輸入、快捷鍵（△ 今日摘要 / SELECT 短按待辦提醒 / SELECT 長按設定 / × 天氣 / L 股價（0050 優先）/ □ 清除對話 / ○ IME）、按住 R push-to-talk 語音輸入（比照 PSP 版 Hold R to talk）、回覆 TTS 語音播放（全走 Muse 原生語音通道，無第三方 STT/TTS、無需自備 key）、START 乾淨退出。00.53 起角色可用官方 SDK avatar（手捧發光球，mood clips：boot/idle/聆聽藍/思考粉紫/說話綠）；00.54 設定選單可切 avatar 樣式（官方像素 / 毛絨大頭照 / 自訂圖片 / 無角色）、像素濾鏡、角色大小、語音開關與淺深主題；00.55 新增待授權通知：有待授權時頂部琥珀色脈動橫幅 + 提示音（idle 沒聊天也能收到，設定可開關），但授權本身仍需在手機 app 按（SDK 無授權 API）。Host 測試 37 + 47 項全過。配對用 `tools/windows-pairing/`（Windows 11 BLE 配對工具）在 PC 上配對後把 `identity.json` + `pairing.json` + `sdk_token` 放到 Vita `ux0:/data/muse/`（Vita 無 BLE，無法直接與 Muse app 配對；憑證明文存放於記憶卡，請自行保管）。完整操作見下方[使用手冊（00.58）](#使用手冊0058)。
>
> **已知限制**：官方 avatar clip 是 Meta 的角色、SDK licence 不涵蓋，不可入 repo/Release，每個人從自己的 SDK copy 產生（見使用手冊「別人如何 build」）；沒有 SDK 也能 build，app 自動 fallback 毛絨大頭照或無角色。cacert.pem / jansson dtoa.c / hatch.jpg / CI workflow 已於 2026-12-21 補推，fresh clone 可直接 build，CI 產出雙 app VPK artifact。
> Repository：https://github.com/tamago797/muse-gadget-psvita

---


### Release 版（乾淨版）VPK

公開 Release 附的是**乾淨版** VPK（`-DMUSE_CLEAN_RELEASE=ON`，CI 推 `v*` tag 自動產生）：不含官方像素 avatar sheets、也不含毛絨大頭照（官方角色不在 SDK 授權內），ICON/LiveArea 為通用星芒圖。功能與個人版相同，差別只在角色：預設「自訂圖片」樣式，把你自己的 PNG 放到 `ux0:/data/muse/avatar.png`（建議透明背景直式圖）就會顯示；沒放圖時顯示通用星芒光球，也可在設定選單切「點陣聖誕樹」或「無角色」。想用官方角色請照「別人如何 build」從自己的 SDK 本機 build，不要把產出再散布。

## 使用手冊（00.58）

### 功能總覽

- **聊天**：文字訊息（Vita IME 中文/英文輸入）與語音訊息（按住 R 說話）送到你的 Muse，回覆串流顯示，最近一問一答呈現在角色旁；回覆可 TTS 語音播放。
- **快捷鍵**：一鍵送出常用問題（今日摘要、待辦、天氣、股價）。
- **角色**：官方像素 avatar mood 動畫（boot/idle/聆聽/思考/說話）、毛絨大頭照、自訂圖片或無角色，設定選單即時切換。
- **連線**：Wi-Fi 直連 Muse 雲端（TLS 憑證驗證永遠開啟、Noise XX 加密會話），不需電腦或樹莓派中繼；斷線自動退避重連。
- **待授權通知（00.55）**：有權限卡片等待授權時，畫面頂部跳琥珀色脈動橫幅「⚠ 有 N 個待授權，請在手機 app 確認」+ 第一則標題並發提示音，idle 沒聊天也能收到，授權完自動消失；授權本身仍需在手機 app 按（SDK 無授權 API，Vita 不能直接授權）。設定選單可開關（預設開）。

### 安裝（VPK）

前提：PS Vita 已改機（3.65 Ensō 建議）、裝有 VitaShell、連上 2.4 GHz Wi-Fi。

1. 取得 `muse_gadget_phase3.vpk`（GitHub Release 附件，或自己 build，見下方）。
2. 用 VitaShell 的 USB 或 FTP 把 VPK 傳到 Vita（例如 `ux0:/`）。
3. 在 VitaShell 選取 VPK 安裝（Title ID `MUSEV0002`；新版直接覆蓋安裝即可，配對檔與設定不受影響）。
4. 完成下方配對後，從 LiveArea 開啟 Muse Gadget。

### 配對（一次性）

Vita 沒有 BLE，無法直接與 Muse app 配對；先在有 BLE 的裝置配對，再移轉憑證：

1. 在 Windows 11 PC 用 repo 內 `tools/windows-pairing/` 配對工具與 Muse app 配對（步驟見該資料夾 README；注意 Windows 電腦名稱需改為 `MuseGadget` 才能被 app 找到，配對後可改回）。
2. 把產生的 `identity.json`、`pairing.json` 與 `sdk_token` 三個檔案放到 Vita 的 `ux0:/data/muse/`（VitaShell USB/FTP；資料夾不存在就新建）。
3. 開啟 app，狀態依序經過 refresh → fetch_vms → WSS → Noise → register 到 `connected` 即成功。沒有配對檔時 app 停在 `unpaired` 且不碰網路，放好檔案會自動開始連線。
4. 配對成功後，刪除 PC 上的配對輸出與 `sdk_token.txt` 副本；一個 identity 一次只能給一台裝置用，不要同時在 PC/Pi 上跑同一身分。

`ux0:/data/muse/` 檔案說明：

| 檔案 | 用途 | 可否刪除 |
|---|---|---|
| `identity.json` | 裝置身分 | **不可刪**（刪了要重新配對） |
| `pairing.json` | 配對憑證（token 等） | **不可刪** |
| `sdk_token` | SDK token（refresh 用） | **不可刪** |
| `settings.json` | 設定選單存檔 | 可刪（回復預設） |
| `avatar.png` | 自訂角色圖（自己放的） | 可刪（改用其他樣式） |
| `link.log` | 診斷 log（不含 token/聊天內容） | 可刪 |
| `voice.wav` | 最近一次錄音（驗證用） | 可刪 |
| `cacert.pem` | 自行更新的 CA bundle（選用，覆蓋 VPK 內建） | 可刪（改用內建） |

憑證在記憶卡上是明文，任何 homebrew 都讀得到，請自行保管，不要分享或 commit。

### 按鍵對照

| 按鍵 | 動作 |
|---|---|
| △ | 今日摘要 |
| SELECT 短按 | 待辦提醒 |
| SELECT 長按（≥0.5 秒） | 開啟設定選單 |
| × | 天氣如何？ |
| L | 股價（先顯示 0050 元大台灣50） |
| □ | 清除對話 |
| 按住 R | 語音錄音，放開送出（上限 30 秒，太短自動取消） |
| ○ | IME 輸入（中文/英文，Enter 送出） |
| ↑ / ↓ | 捲動回答文字 |
| START | 退出（IME/設定開啟時先關閉它們） |
| 觸控 | 點底部列開 IME、點右上角「設定」開選單、拖曳捲動文字、點選單列切換設定 |

回合進行中（等待/串流回覆）送出會被拒，避免連發。

### 設定選單

長按 SELECT 或點右上角「設定」開啟；↑↓ 選擇、○ 或 ←/→ 切換、× 關閉（也可點選單列切換、點選單外關閉）。設定存 `ux0:/data/muse/settings.json`，每次切換即寫入，下次啟動自動載入；刪掉該檔回復預設。

| 項目 | 選項 |
|---|---|
| 兔子毛色 | 黑白 / 灰白 / 橘白（預設）/ 棕白（絨毛兔子樣式用） |
| Avatar 樣式 | 官方像素（mood clips）/ 毛絨大頭照 / 絨毛兔子（個人版）/ 自訂圖片 / 點陣聖誕樹 / 無角色（純文字） |
| 像素濾鏡 | 銳利像素（point）/ 平滑（linear） |
| 角色大小 | 大 / 中 / 小 |
| 語音回覆 | 開 / 關（關閉時不播放 TTS，文字照常） |
| 主題 | 淺色 / 深色 |
| 待授權通知 | 開 / 關（預設開；有待授權時橫幅 + 提示音） |

自訂圖片：放一張 PNG 到 `ux0:/data/muse/avatar.png`（建議去背透明、直式），選「自訂圖片」即顯示，不需重編 VPK。所選樣式的圖檔若不存在（例如沒用 SDK 建置、沒有官方 clips，或還沒放自訂圖），app 自動 fallback 到可用樣式，不會 crash。官方只有一種像素角色（mood clips 換表情/顏色）；SDK 的 avatar 工具是把任意圖片轉成像素 pack。

### 別人如何 build（從 GitHub 建自己的版本）

官方 avatar 是 Meta 的角色，SDK 的 Apache licence 不涵蓋，產出的 clip 不能放進本 repo 或 Release；每個人從自己的 SDK copy 在本機產生、自己裝置使用（比照 wobsoriano/muse-gadget-psp）。

```sh
# 1. clone 本 repo
git clone https://github.com/tamago797/muse-gadget-psvita
cd muse-gadget-psvita

# 2. clone 官方 SDK（只用來產生 avatar clips，不入 repo）
git clone https://github.com/facebookincubator/muse-gadget-sdk ~/muse-gadget-sdk

# 3. 建置（需要 VitaSDK + Pillow；gen_avatar 會自動產 sheets）
export VITASDK="$HOME/vitasdk"
export PATH="$VITASDK/bin:$PATH"
export MUSE_GADGET_SDK="$HOME/muse-gadget-sdk"
cmake -S phase3/vita-client -B build-vita
cmake --build build-vita
# 產物：build-vita/muse_gadget.vpk
```

沒有 SDK 也能 build：不設 `MUSE_GADGET_SDK`（或路徑不存在）時 CMake 只警告、不產像素 clips，VPK 照常產出，app 執行時 fallback 毛絨大頭照或無角色。cacert.pem / jansson dtoa.c / hatch.jpg 已入 repo，fresh clone 可直接 build。

### 已知限制

- 官方 avatar clips 不可入 repo/Release（授權限制，見上）；CI/Release 產出的是乾淨版 VPK（不含像素角色與毛絨圖，見「Release 版」）。
- 官方 avatar clip 不可入 repo/Release（授權）；自產自用。
- 憑證（identity/pairing/sdk_token）在 `ux0:/data/muse/` 明文存放。
- 只支援 2.4 GHz Wi-Fi（Vita 硬體限制）；PCH-1000 無內建使用者空間與麥克風差異請自行評估，開發/驗證機為 PCH-2000。
- 聊天顯示最近一問一答（非完整歷史）；長回覆可捲動。


---

## 目錄

- [使用手冊（00.58）](#使用手冊0058)
- [專案目標](#專案目標)
- [逐步完成流程圖 (Step-by-Step Diagram)](#逐步完成流程圖-step-by-step-diagram)
- [系統通訊與配對架構圖](#系統通訊與配對架構圖)
- [所需資源總覽](#所需資源總覽)
  - [1. PS Vita 硬體資源](#1-ps-vita-硬體資源)
  - [2. PS Vita 軟體資源（主機端與開發端）](#2-ps-vita-軟體資源主機端與開發端)
  - [3. Muse Gadget 生態系資源](#3-muse-gadget-生態系資源)
- [PS Vita 程式範例 (On GitHub)](#ps-vita-程式範例-on-github)
- [分階段實作 Checklist](#分階段實作-checklist)
- [專案目錄結構與 GitHub 部署指南](#專案目錄結構與-github-部署指南)
- [開發注意事項與常見限制](#開發注意事項與常見限制)

---

## 專案目標

1. **主機環境就緒**：將 PS Vita（PCH-1000 / PCH-2000 / PS TV）建置為穩定的永久自製系統（3.65 Ensō），並依傳輸棧選擇補齊現代網路安全連線能力（走系統 `SceHttp`/`SceSsl` 時用 `iTLS-Enso`；App 內嵌 `mbedtls`/`libcurl` 時自帶 CA bundle 驗證憑證，`iTLS-Enso` 非必需）。
2. **原生客戶端開發**：使用 **VitaSDK** 實作 Muse Gadget Client。語言在 Phase 2 決策：C/C++（CMake + `libvita2d`，工具鏈最穩）或 Rust（`cargo-vita`，target `armv7-sony-vita-newlibeabihf` 為 Tier 3、需 nightly build-std，但可借用 PSP 版 `wobsoriano/muse-gadget-psp` 的 `link/` 協議 crate）。對接 [`facebookincubator/muse-gadget-sdk`](https://github.com/facebookincubator/muse-gadget-sdk) 的通訊協議（HTTPS/TLS、WebSocket、Noise XX 加密會話），並支援 PS Vita 原生按鍵、觸控、系統輸入法（IME）及麥克風/音訊擴充。
3. **一鍵打包與 GitHub 部署**：透過 GitHub Actions 搭配官方 `vitasdk/vitasdk` Docker 映像檔，自動編譯產出可安裝於實機的 `.vpk` 套件並發布至 **GitHub Releases**。

---

## 逐步完成流程圖 (Step-by-Step Diagram)

以下流程圖完整涵蓋從 **PS Vita 硬體與改機準備**、**開發環境建置**、**Muse Gadget 整合開發**、**實機安裝測試** 到 **最終部署至 GitHub** 的每一個步驟：

```mermaid
flowchart TD
    Start(["開始：PS Vita x Muse Gadget 專案"]) --> P1_1

    subgraph P1["Phase 1：PS Vita 硬體與主機自製環境準備"]
        P1_1["1.1 確認主機型號與 2.4GHz Wi-Fi (PCH-1000/2000/PS TV)"]
        P1_2["1.2 使用瀏覽器執行 HENlo 漏洞 (韌體 3.65~3.74)"]
        P1_3["1.3 透過 VitaDeploy 降級/更新至 3.65 並安裝 Ensō 永久 CFW"]
        P1_4["1.4 安裝 VitaShell 與 YAMT (設定 SD2Vita 大容量儲存)"]
        P1_5["1.5 (依傳輸棧) iTLS-Enso 或 App 內嵌 mbedtls + CA bundle"]
        P1_1 --> P1_2 --> P1_3 --> P1_4 --> P1_5
    end

    subgraph P2["Phase 2：PC 開發工具鏈與專案環境建置"]
        P2_1["2.1 安裝 VitaSDK (vdpm 或 vitasdk/vitasdk Docker)"]
        P2_2["2.2 安裝相依套件 (libvita2d / curl / mbedtls / zlib / freetype)"]
        P2_3["2.3 參考官方 vitasdk/samples 驗證 Hello World .vpk 編譯"]
        P2_4["2.4 安裝 Vita3K 模擬器供 PC 端快速測試 UI 與流程"]
        P2_1 --> P2_2 --> P2_3 --> P2_4
    end

    subgraph P3["Phase 3：Muse Gadget 協議與 PSVita 客戶端實作"]
        P3_1["3.1 研究 muse-gadget-sdk、wobsoriano/muse-gadget-psp（已實證）與 msdyatt/MuseVita（僅 UI shell）"]
        P3_2["3.2 取得 Meta Muse 帳號與 Gadget SDK Token"]
        P3_3["3.3 實作網路傳輸層 (SceNet / TLS v1.2 / WSS / Noise XX)"]
        P3_4["3.4 一次性配對：在有 BLE 的 Linux/Pi 上配對，移轉 identity.json + pairing.json 到 Vita"]
        P3_5["3.5 實作原生 UI、搖桿操作、Vita IME 輸入與對話串流顯示"]
        P3_6["3.6 (進階) 整合麥克風錄音 (SceAudioIn) 與語音播放 (SceAudioOut)"]
        P3_1 --> P3_2 --> P3_3 --> P3_4 --> P3_5 --> P3_6
    end

    subgraph P4["Phase 4：編譯打包與 PS Vita 實機安裝驗證"]
        P4_1["4.1 執行 CMake + VitaSDK 編譯產出 muse_gadget.vpk"]
        P4_2["4.2 於 Vita3K 模擬器執行初步功能與介面驗證"]
        P4_3["4.3 透過 VitaShell (USB 或 FTP) 傳送 .vpk 至 ux0:/"]
        P4_4["4.4 在 PS Vita 上安裝並啟動 Muse Gadget App"]
        P4_5["4.5 完成 Muse App 配對並驗證即時 AI 對話與指令互動"]
        P4_1 --> P4_2 --> P4_3 --> P4_4 --> P4_5
    end

    subgraph P5["Phase 5：部署至 GitHub 與自動化發布"]
        P5_1["5.1 建立 GitHub Repository 並推送程式碼 (確認 .gitignore 排除 Token)"]
        P5_2["5.2 啟用 GitHub Actions (.github/workflows/build-vpk.yml)"]
        P5_3["5.3 推送版本標籤 (git tag v0.1.0) 觸發自動編譯"]
        P5_4["5.4 自動產生 GitHub Release 並附上編譯好的 .vpk 下載檔"]
        P5_1 --> P5_2 --> P5_3 --> P5_4
    end

    P1_5 --> P2_1
    P2_4 --> P3_1
    P3_6 --> P4_1
    P4_5 --> P5_1
    P5_4 --> Done(["完成：可公開下載安裝的 PS Vita Muse Gadget 專案"])
```

---

## 系統通訊與配對架構圖

由於 PS Vita 僅內建 **Bluetooth 2.1 + EDR（不支援 BLE 4.0+）** 與 **2.4 GHz Wi-Fi**，因此無法像 ESP32 / nRF54 裝置直接透過 BLE 與手機配對。現行 Muse Gadget 協議下，Web / QR Code 工具**無法**向 Muse 平台換取裝置憑證——QR 只能當傳輸通道。已被實證的路徑（`wobsoriano/muse-gadget-psp` 與官方 SDK 的 headless Pi 文件）是「**在有 BLE 的裝置上配對一次，再移轉身分**」：

```mermaid
sequenceDiagram
    participant User as 使用者 (手機 Muse App)
    participant Helper as 有 BLE 的 Linux / Raspberry Pi
    participant Vita as PS Vita (Muse Gadget VPK)
    participant Muse as Meta Muse Cloud (HTTPS / WSS)

    Note over User,Helper: 階段 A：一次性配對 (Onboarding)
    Helper->>Helper: 安裝 muse-gadget-sdk Linux client，產生 identity
    User->>Helper: Muse App 經 BLE 配對 (Developer mode)，取得 pairing
    Helper->>Vita: 移轉 identity.json + pairing.json (USB/FTP，視同密碼)
    Helper->>Helper: 停用該 client (一個 identity 一次只能給一台裝置用)
    Vita->>Vita: 將憑證儲存於 ux0:/data/muse/ (明文，見注意事項)

    Note over Vita,Muse: 階段 B：日常原生運行 (不需額外電腦/樹莓派中繼)
    Vita->>Muse: 透過 2.4GHz Wi-Fi 建立 TLS / WSS 連線 (mbedtls + CA bundle 或系統 TLS)
    Vita->>Muse: 執行 Noise XX 握手建立加密會話
    User->>Vita: 使用實體按鍵 / Vita IME / 麥克風輸入訊息
    Vita->>Muse: 傳送使用者訊息 / 語音資料
    Muse-->>Vita: 串流回傳 Muse AI 回覆
    Vita-->>User: 透過 libvita2d / vitaGL 渲染對話畫面與播放語音
```

---

## 所需資源總覽

### 1. PS Vita 硬體資源

#### 主機型號對照

| 型號 | 螢幕 | 內建儲存空間 | 傳輸介面 | 改機與開發備註 |
| :--- | :--- | :--- | :--- | :--- |
| **PS Vita PCH-1000 (Fat)** | 5" OLED (960×544) | 無預設使用者空間（可透過 `IMCUnlock` 劃出 1GB） | 專用充電/數據線 | 若無原廠記憶卡，改機時須先以 HENlo + VitaDeploy 建立內部儲存區 |
| **PS Vita PCH-2000 (Slim)** | 5" LCD (960×544) | 內建 1GB | Micro-USB | 最方便開發與除錯，免原廠記憶卡即可直接開始改機 |
| **PlayStation TV (VTE-1000)** | HDMI 輸出 | 內建 1GB | 乙太網路 + Wi-Fi + USB | 支援有線網路，無內建麥克風/觸控螢幕（需搭配 DualShock 3/4） |

#### 關鍵硬體規格（開發 Muse Gadget 必知）

| 項目 | 規格 | 對本專案的技術影響 |
| :--- | :--- | :--- |
| **CPU** | ARM Cortex-A9 MPCore（4 核，3 核供應用程式使用） | 足以流暢運行 UI、TLS、WebSocket 與基本音訊編解碼 |
| **GPU** | PowerVR SGX543MP4+（解析度 `960 × 544`） | 適合以 `libvita2d` 或 `vitaGL` 繪製高幀率介面 |
| **記憶體** | 512 MB RAM + 128 MB VRAM | 處理長對話歷史、圖片或音訊緩衝時需做好記憶體管理 |
| **Wi-Fi** | IEEE 802.11b/g/n（**僅 2.4 GHz**） | 路由器必須開啟 2.4 GHz SSID（不支援 5 GHz / Wi-Fi 6E） |
| **Bluetooth** | Bluetooth 2.1 + EDR（**無 BLE**） | 無法直接使用 BLE 進行 Muse Gadget 配對，需改走 Wi-Fi / Web 輔助配對 |
| **輸入與感測** | 內建麥克風、前後相機、雙面觸控板、六軸感測器、實體按鍵與雙搖桿 | 可完整打造掌上型語音＋視覺＋按鍵 AI 互動裝置 |

#### 必備周邊與開發硬體

- [x] **PS Vita 主機一台**：開發機為 **PCH-2000 (Slim)**，已改機 **3.65 Ensō**（2026-12-18 確認；勿升級系統）
- [ ] **USB 數據傳輸線**（PCH-1000 專用線或 PCH-2000 Micro-USB 數據線，需具備資料傳輸功能）
- [ ] **SD2Vita 轉接卡（建議 v5.0 / v6.0 白色版）** + **MicroSD 記憶卡**（建議 64GB～256GB，A1/A2 規格）
- [ ] **開發用主機 (PC/Mac)**：Linux、macOS 或 Windows（建議搭配 WSL2 或 Docker）
- [ ] **2.4 GHz Wi-Fi 網路環境**：供 PS Vita 連網、FTP 傳檔與連線至 Muse 雲端
- [ ] **手機或電腦瀏覽器**：用於操作 Muse Mobile App 並執行一次性裝置配對

---

### 2. PS Vita 軟體資源（主機端與開發端）

#### A. 主機端改機與必裝系統工具

| 工具名稱 | 來源 / GitHub | 用途說明 |
| :--- | :--- | :--- |
| **Vita Hacks Guide** | [vita.hacks.guide](https://vita.hacks.guide/) | 社群公認最安全、最新的逐步改機標準教學 |
| **HENlo** | [`TheOfficialFloW/HENlo`](https://github.com/TheOfficialFloW/HENlo) / [`SKGleba/henlo_jb`](https://github.com/SKGleba/henlo_jb) | 支援韌體 3.65～3.74 的瀏覽器免 PC 漏洞鏈 |
| **VitaDeploy** | [`SKGleba/VitaDeploy`](https://github.com/SKGleba/VitaDeploy) | 全能改機工具箱：降級 3.65、安裝常用自製軟體、格式化 SD2Vita |
| **Ensō** | [`henkaku/enso`](https://github.com/henkaku/enso) | 3.60 / 3.65 開機永久自製系統（CFW），重開機不需重跑漏洞 |
| **VitaShell** | [`TheOfficialFloW/VitaShell`](https://github.com/TheOfficialFloW/VitaShell) | 必備檔案總管，支援 USB/FTP 檔案傳輸與 `.vpk` 安裝 |
| **iTLS-Enso** | [`SKGleba/iTLS-Enso`](https://github.com/SKGleba/iTLS-Enso) | 只修系統 `SceHttp`/`SceSsl` 的 TLS 與 CA；若 App 內嵌 `mbedtls`/`libcurl` 則改自帶 CA bundle，此項非必需。先決定傳輸棧再決定裝不裝 |
| **YAMT** | [`SKGleba/yamt-vita`](https://github.com/SKGleba/yamt-vita) | 高速 SD2Vita 儲存掛載核心外掛（開機零延遲） |

#### B. 開發端工具鏈、函式庫與測試工具

| 工具 / 函式庫 | 來源 / GitHub | 用途說明 |
| :--- | :--- | :--- |
| **VitaSDK (`vdpm`)** | [`vitasdk/vdpm`](https://github.com/vitasdk/vdpm) | 官方工具鏈安裝器與套件管理器（管理 `arm-vita-eabi-gcc` 與相依函式庫） |
| **VitaSDK Docker** | [`vitasdk/docker`](https://github.com/vitasdk/docker) | 官方預建容器 `vitasdk/vitasdk:latest`，本地開發與 GitHub Actions CI 首選 |
| **VitaSDK Packages** | [`vitasdk/packages`](https://github.com/vitasdk/packages) | 預編譯好的 PS Vita 第三方函式庫（`curl`、`mbedtls`、`openssl`、`zlib`、`SDL2`、`freetype` 等） |
| **libvita2d** | [`xerpi/libvita2d`](https://github.com/xerpi/libvita2d) | 基於 `sceGxm` 的輕量 GPU 加速 2D 繪圖庫，適合文字對話與清爽 UI |
| **vitaGL** | [`Rinnegatamante/vitaGL`](https://github.com/Rinnegatamante/vitaGL) | OpenGL ES 1.1/2.0 硬體加速層，可搭配 SDL2 與 Dear ImGui 建構複雜介面 |
| **Vita3K** | [`Vita3K/Vita3K`](https://github.com/Vita3K/Vita3K) | 跨平台 PS Vita 模擬器（Linux/Windows/macOS），可在進實機前先行測試 `.vpk` |

---

### 3. Muse Gadget 生態系資源

| 資源名稱 | 來源 / GitHub | 用途說明 |
| :--- | :--- | :--- |
| **Meta Muse Gadget SDK** | [`facebookincubator/muse-gadget-sdk`](https://github.com/facebookincubator/muse-gadget-sdk) | Meta 官方開源 SDK，內含 ESP32 / Linux / Zephyr SDK、`xplat/` 跨平台核心與裝置通訊協議文件 |
| **muse-gadget-psp（已實證）** | [`wobsoriano/muse-gadget-psp`](https://github.com/wobsoriano/muse-gadget-psp) | Rust 原生 PSP client，實機跑通語音對話；配對移轉流程與 `link/` 協議 crate 是本專案最重要參考 |
| **MuseVita（社群原型）** | [`msdyatt/MuseVita`](https://github.com/msdyatt/MuseVita) | 僅 UI shell + QR demo 的原型；作者明言配對、Noise/TLS/WSS、訊息收發皆未實作，VPK 未驗證編譯。只當 UI 骨架參考 |
| **Meta Muse 帳號 & SDK Token** | Meta Muse 平台 / Muse Mobile App | 用於建立自訂裝置、簽發 SDK Token 並管理與個人 Muse AI Agent 的連線 |

---

## PS Vita 程式範例 (On GitHub)

開發本專案時，建議直接參考以下 GitHub 上的 PS Vita 開源程式碼與範例，按功能模組對照學習：

| GitHub 專案 | 開發語言 / 技術 | 與本專案對應的學習重點 |
| :--- | :--- | :--- |
| [**`vitasdk/samples`**](https://github.com/vitasdk/samples) | C / C++ / CMake | **官方基礎範例大全（必讀）**，涵蓋所有硬體與系統 API 最小可執行範例 |
| [**`wobsoriano/muse-gadget-psp`**](https://github.com/wobsoriano/muse-gadget-psp) | Rust | **最貼近目標且已實證**：原生 client、配對移轉、語音對話全流程 |
| [**`msdyatt/MuseVita`**](https://github.com/msdyatt/MuseVita) | C / CMake / `vita2d` / Python | UI 骨架與 QR demo 原型，協議未實作，不要當協議參考 |
| [**`facebookincubator/muse-gadget-sdk`**](https://github.com/facebookincubator/muse-gadget-sdk) | C / C++ / Python | 參考 `xplat/` 與 Linux SDK 實作 Noise XX、WSS、編解碼與會話狀態機 |
| [**`xerpi/libvita2d`**](https://github.com/xerpi/libvita2d) | C / `sceGxm` | 內含 `sample/` 目錄，示範文字、字型、貼圖與 2D 介面繪製 |
| [**`Rinnegatamante/vitaGL`**](https://github.com/Rinnegatamante/vitaGL) | C / OpenGL ES | 進階圖形渲染範例，適合需要整合 Dear ImGui / SDL2 打造進階設定選單時參考 |
| [**`TheOfficialFloW/VitaShell`**](https://github.com/TheOfficialFloW/VitaShell) | C / VitaSDK | 完整大型自製軟體範本：參考多執行緒、網路/FTP、檔案系統讀寫與 App 生命週期管理 |
| [**`isage/vita-samples`**](https://github.com/isage/vita-samples) | C / C++ / VitaSDK | 額外的 PS Vita 原生 SDK 與自製函式庫測試專案集合 |

### `vitasdk/samples` 中與 Muse Gadget 直接相關的子範例對照表

| 子目錄範例 | 對應功能模組 | 在 Muse Gadget 中的用途 |
| :--- | :--- | :--- |
| `net_http` / `net_libcurl` | 網路與 HTTPS | 測試 `SceNet` / `SceHttp` / `libcurl` 與 TLS 憑證驗證 |
| `ime` | 系統虛擬鍵盤 | 呼叫 PS Vita 原生中文/英文輸入法輸入文字訊息與設定參數 |
| `microphone` | 音訊輸入 (`SceAudioIn`) | 擷取內建麥克風語音，實作 Push-to-Talk 語音對話 |
| `audio` | 音訊輸出 (`SceAudioOut`) | 播放 Muse AI 回傳的語音串流或提示音效 |
| `ctrl` / `touch` | 按鍵與觸控 | 綁定實體按鍵（如按住 `R` 鍵說話、方向鍵捲動歷史訊息）與觸控點擊 |
| `camera` | 前後相機 | （選配）擷取畫面傳送給多模態 AI 進行視覺辨識 |
| `power` | 電源管理 | 防止對話或串流進行中主機自動休眠斷線，並顯示電量狀態 |
| `debugscreen` / `hello_world` | 除錯輸出 | 最快驗證開發環境與工具鏈是否正常編譯的最小骨架 |
| `pretty_livearea` | LiveArea 打包 | 設定 PS Vita 主畫面氣泡圖示（`icon0.png`、`bg.png`、`startup.png`、`template.xml`） |

---

## 分階段實作 Checklist

### Phase 1：準備 PS Vita 主機
- [ ] 確認主機可連接 **2.4 GHz Wi-Fi**
- [x] **3.65 Ensō** 永久自製系統（開發機已完成，2026-12-18 確認）
- [ ] 安裝 **VitaShell** 並確認 USB / FTP 傳輸正常
- [ ] （選配但強烈建議）設定 **YAMT + SD2Vita** 擴充儲存空間
- [ ] 依傳輸棧決定：走系統 TLS 才安裝 **iTLS-Enso**；內嵌 `mbedtls` 則準備 CA bundle 並驗證憑證鏈與系統時鐘

### Phase 2：建置開發環境
- [x] 選擇編譯方式：**方式 B vdpm 原生安裝**（2026-12-18，VitaSDK 2026.08 + `libvita2d`）
  - **方式 A（推薦，零污染）**：安裝 Docker 並拉取 `vitasdk/vitasdk:latest`
    ```bash
    docker pull vitasdk/vitasdk:latest
    ```
  - **方式 B（原生安裝）**：透過 `vitasdk/vdpm` 安裝至本機
    ```bash
    git clone https://github.com/vitasdk/vdpm
    cd vdpm && ./bootstrap-vitasdk.sh
    export VITASDK=/usr/local/vitasdk
    export PATH="$VITASDK/bin:$PATH"
    ```
- [x] 編譯 hello-world 確認可順利產出 `.vpk`（`phase2/hello-world`，見 `phase2/README.md`）
- [x] 實機安裝 hello-world `.vpk` 並驗證啟動/按鍵/退出（2026-12-18，PCH-2000）

### Phase 3：實作 Muse Gadget Client
- [ ] 建立根目錄 `CMakeLists.txt`（呼叫 `vita_create_self` 與 `vita_create_vpk`）與 `src/` 程式碼
- [ ] 整合網路模組（初始化 `SceNet`、`SceNetCtl`、`SceSsl` / `mbedtls` / `libcurl`）
- [ ] 依 `facebookincubator/muse-gadget-sdk` 規範實作裝置驗證、Noise XX 與 WebSocket 通訊
- [ ] 實作一次性配對移轉工具（例如 `tools/pair.py`：從 Linux client 取得 `identity.json` + `pairing.json` 後傳入 Vita）與 Vita 端憑證儲存（`ux0:/data/muse/`）
- [ ] 設計 LiveArea 圖示與 `libvita2d` 對話介面、接上 Vita IME 與按鍵控制

### Phase 4：編譯與實機測試
- [ ] 本地以 Docker 編譯測試：
  ```bash
  docker run --rm -v "$PWD:/workspace" -w /workspace vitasdk/vitasdk:latest \
    bash -c 'cmake -S . -B build-vita -DCMAKE_TOOLCHAIN_FILE="$VITASDK/share/vita.toolchain.cmake" -DCMAKE_BUILD_TYPE=Release && cmake --build build-vita --parallel'
  ```
- [ ] 先於 **Vita3K** 驗證基本啟動與 UI 渲染
- [ ] 透過 **VitaShell** 將 `build-vita/*.vpk` 傳至實機 `ux0:/` 並按下安裝
- [ ] 執行實機連線測試、配對 Muse 帳號並驗證訊息收發

### Phase 5：部署至 GitHub
- [ ] GitHub Repository 已建立：https://github.com/tamago797/muse-gadget-psvita（首次 push 前先確認 `.gitignore` 已擋憑證檔）
- [ ] 推送程式碼至 `main` 分支（自動觸發 CI 流程驗證）
- [ ] 確認 `.github/workflows/build-vpk.yml` 編譯成功並產出 `.vpk` Artifact
- [ ] 標記版本並發布至 GitHub Releases

---

## 專案目錄結構與 GitHub 部署指南

### 推薦專案目錄結構

```text
PSVita/
├── .github/
│   └── workflows/
│       └── build-vpk.yml        # GitHub Actions：以 vitasdk Docker 自動編譯並發布 .vpk
├── .gitignore                   # 忽略編譯產物與 Muse Token/憑證，避免外洩
├── README.md                    # 本專案藍圖、流程圖與資源總覽
├── CMakeLists.txt               # (開發階段新增) VitaSDK CMake 建置與 VPK 打包設定
├── src/                         # (開發階段新增) PSVita 原生 C/C++ 原始碼 (UI / Net / Muse Protocol / Audio)
├── sce_sys/                     # (開發階段新增) LiveArea 氣泡圖示與素材 (icon0.png, bg.png, template.xml)
└── tools/                       # (開發階段新增) 一次性配對移轉工具 (克服無 BLE 限制)
```

### 首次部署至 `github.com` 指令

```bash
# 1. 檢查目前檔案狀態
git status

# 2. 建立首次提交
git add .
git commit -m "chore: initialize PS Vita Muse Gadget project roadmap and CI workflow"

# 3. 綁定遠端 Repository
git remote add origin https://github.com/tamago797/muse-gadget-psvita.git

# 4. 推送至 GitHub
git push -u origin main
```

### 發布可下載 `.vpk` 的 GitHub Release

當專案加入 `CMakeLists.txt` 與原始碼後，只要推送語意化版本標籤，`.github/workflows/build-vpk.yml` 即會自動在雲端使用 `vitasdk/vitasdk:latest` 編譯並建立附帶 `.vpk` 的 GitHub Release：

```bash
git tag v0.1.0
git push origin v0.1.0
```

---

## 開發注意事項與常見限制

1. **安全與憑證保護**：切勿將個人的 Meta Muse SDK Token、私鑰或配對憑證提交至 Git（`.gitignore` 已排除 `.env`、`*.key`、`*.pem`、`*token*`、`*credentials*`、`.sdk_token`、`.openai_key`、`identity.json`、`pairing.json`、`state/`）。公開 Release 的 `.vpk` 不得內含任何人的 SDK token，每位使用者自備。
2. **憑證儲存限制**：Vita 的 `ux0:` 上憑證是明文，任何 homebrew 都讀得到；一個 identity 一次只能給一台裝置使用，移轉給 Vita 後原 Linux/Pi client 必須停用，token 輪換會使舊副本失效。
3. **TLS / SSL 錯誤排查**：先分清走哪條棧——系統 `SceHttp`/`SceSsl` 才看 **iTLS-Enso**；內嵌 `mbedtls` 則查 CA bundle、憑證驗證與 Vita 系統時鐘是否正確。不要為了省事關閉憑證驗證。
4. **2.4 GHz Wi-Fi 限制**：PS Vita 無法偵測 5 GHz Wi-Fi 訊號，實機測試時請確保無線基地台或手機熱點已開啟相容模式（2.4 GHz）。
5. **免責聲明**：本專案為非官方社群開發計畫，與 Sony Interactive Entertainment 及 Meta Platforms 無正式關聯；請遵守官方 SDK 授權條款與使用規範。

00.59 新增兩個 avatar 樣式，設定選單 Avatar 樣式切換：
- **點陣聖誕樹**：黑底面板上白色光點錐形聖誕樹繞 Y 軸旋轉（點大小/亮度依深度、底部約 10% 高點陣樹幹、落雪），樹面裝飾跟著轉——小白色雪花、中型時鐘（真實時間、紅秒針）、大白色雪花、「Merry Christmas」白字沿樹面左到右正確方向旋轉（背面淡出），頂部藍色伯利恆之星同步 3D 旋轉（側面變窄）。程序繪製無圖檔，乾淨版亦含；聆聽/思考轉速較快、說話時亮度脈動。
- **絨毛兔子**（個人版限定）：奶油絨毛兔戴耳麥打筆電的秘書圖（呼吸動畫＋兩隻爪子交替上下/前後打字，思考時打更快），由本機 `assets/rabbit.webp` 經 `tools/gen_rabbit.py` 去背打包。圖片衍生自官方風格，比照官方 avatar 不入 repo/Release，乾淨版不含此樣式。設定選單「兔子毛色」可選黑白/灰白/橘白/棕白（預設）（荷蘭兔花紋，程式染色保留白臉白肚），persist 於 settings.json。

00.66：兔子換成頭像選項2修正版灰白兔（頸到腰腹側＋雙前肢白、左下腰部小塊灰與頭同色）；四色染色白區維持白、灰區隨毛色，預設灰白。
00.65：兔子（及其他 avatar 樣式）狀態接上 server 工作狀態——idle 時持續收 /chat/subscribe 的 agent.status activity_code／task.status（手機與排程工作也算，thread 事件忽略）：工作中快速打字＋思考泡泡＋「工作中」徽章、完成愛心飄浮約 3 秒、待授權琥珀徽章「待授權 N」（橫幅保留）、錯誤／backoff／未配對變灰＋徽章、聆聽耳麥光暈、說話 bob 加大、閒置慢速呼吸。優先序：待授權＞錯誤＞聆聽/說話＞工作中＞完成愛心＞閒置。
00.64：兔子秘書換用灰白毛皮新圖（戴耳麥打筆電、粉腮紅，與 Muse 新頭像同圖），四色以灰白為基準重新染色、預設灰白；深色主題不再洗白。
00.63：檢查兔子 texture 額頭無異常色塊（棕色面罩像素檢查與目視皆正常），升版重 build。
00.62：兔子毛色改荷蘭兔面罩——眼周、臉頰、耳朵、頭頂上色，只留鼻樑窄白條、嘴邊與肚子白（四色皆適用）。
00.61：兔子爪子修正——毛色遮罩 sprite（無方形背景鬼影）、右爪從筆電螢幕移到鍵盤邊緣、打字振幅縮小。
00.60：兔子 texture 改為延遲載入（只載選中毛色 3 張，不再啟動載全部 12 張；縮小至 384px），修 00.59 實機啟動錯誤 0xFFFFFE。
