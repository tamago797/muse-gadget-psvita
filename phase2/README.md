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

## 安裝到實機

1. 把 `muse_gadget_hello.vpk` 用 VitaShell 的 FTP（SELECT 鍵開啟）或 USB
   傳到 Vita 的 `ux0:/`。
2. 在 VitaShell 裡點該 `.vpk` → Install。
3. 回 LiveArea，啟動「Muse Gadget Hello」泡泡。
4. 看到紫色標題畫面、✕ 能計數、START 能退出，即 Phase 2 驗收通過。

`.vpk` 是建置產物，不進 git（見根目錄 `.gitignore`）；要散佈時走
GitHub Release（`v*` tag 觸發 workflow 的 release job）。
