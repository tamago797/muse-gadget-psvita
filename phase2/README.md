# Phase 2：工具鏈與 hello-world VPK

目標：證明「VitaSDK 編譯 → `.vpk` → VitaShell 安裝 → 實機啟動 → 按鍵輸入 → 退出」
整條路在實機（PCH-2000 / 3.65 Ensō）上通，再投入 Phase 3 協議開發。
這個 hello-world 不連網、不含任何憑證、還不是 Muse client。

## 內容

- `hello-world/` — libvita2d 最小程式（Title ID `MUSEV0001`）
  - 按 ✕（CROSS）計數器 +1（驗證按鍵輸入）
  - 按 START 退出回 LiveArea

## 建置（Linux x86_64）

```sh
git clone https://github.com/vitasdk/vdpm
cd vdpm && ./bootstrap-vitasdk.sh --install-dir "$HOME/vitasdk"
export VITASDK="$HOME/vitasdk"
export PATH="$VITASDK/bin:$PATH"

vdpm install libvita2d

cd phase2/hello-world
cmake -S . -B build
cmake --build build
# 產物：build/muse_gadget_hello.vpk
```

注意：vdpm 套件名是 `libvita2d`，不是 `vita2d`。

## 安裝到實機（Windows 11 傳檔）

先在 Windows 11 上準備好 `muse_gadget_hello.vpk`（本機編譯產物，或
GitHub Actions 的 Artifact 下載解壓後取得）。傳檔二選一：

### 方法 A：USB（推薦，最快）

1. Vita 開 **VitaShell**，按 **START** 進設定，確認
   「SELECT 按鈕」設為 **USB**、「USB 裝置」設為記憶卡
   （有用 SD2Vita 則選 SD2Vita），按 START 退出設定。
2. 用 Micro-USB **數據線**（PCH-2000；充電專用線不行）連接 Vita 與
   Windows 11 電腦。
3. 在 VitaShell 按 **SELECT**，Vita 會以隨身碟形式出現在 Windows
   檔案總管（免裝驅動，Windows 11 內建支援）。
4. 把 `muse_gadget_hello.vpk` 複製到該磁碟根目錄（即 Vita 的 `ux0:/`）。
5. 複製完成後，在 Windows 安全退出該磁碟，再在 Vita 按 ○ 斷開 USB。

### 方法 B：FTP（免線）

1. Vita 與 Windows 11 電腦連同一個 Wi-Fi（Vita 只支援 2.4 GHz）。
2. Vita 開 **VitaShell**，按 START 進設定，確認「SELECT 按鈕」設為
   **FTP**，退出設定後按 **SELECT**，畫面會顯示
   `ftp://<Vita 的 IP>:1337`。
3. Windows 11 上用 FileZilla 或 WinSCP 連線：主機填該 IP、連接埠
   `1337`、帳號密碼留空（匿名登入）。
4. 把 `muse_gadget_hello.vpk` 上傳到 `ux0:/`，完成後在 Vita 按 ○
   關閉 FTP。

### 安裝與驗收

1. 在 VitaShell 裡移到 `ux0:/muse_gadget_hello.vpk`，按 ✕ → Install
   （若跳出權限警告，選 Yes 繼續）。
2. 回 LiveArea，啟動「Muse Gadget Hello」泡泡。
3. 看到紫色標題畫面、✕ 能計數、START 能退出，即 Phase 2 驗收通過。
   （2026-12-18 已在 PCH-2000 / 3.65 Ensō 驗證通過。）

常見問題：Windows 沒出現磁碟 → 換一條確定能傳資料的線、換 USB 孔，
或改用 FTP；VitaShell 設定裡 USB 裝置選錯會看到空白/錯誤的磁碟，
確認選的是目前 `ux0:` 所在的儲存裝置。安裝到約 99% 跳
`0x8010113D` → `sce_sys/` 下的 PNG 不是 8-bit indexed 格式
（24-bit truecolour 會被拒）；`tools/gen_icons.py` 已輸出 indexed
PNG，重新編譯即可。

`.vpk` 是建置產物，不進 git（見根目錄 `.gitignore`）；要散佈時走
GitHub Release（`v*` tag 觸發 workflow 的 release job）。
