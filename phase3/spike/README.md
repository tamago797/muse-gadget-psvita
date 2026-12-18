# Phase 3 Spike：協議核心驗證（PC）

純 Python stdlib 實作 Muse Noise 協議核心，證明原語與 wire format
理解正確，作為 Vita C 移植的規格。**不連真實伺服器、不用任何真實憑證。**

## 內容

- `muse_noise.py` — X25519、AES-256-GCM、Noise XX
  （`Noise_XX_25519_AESGCM_SHA256`）initiator/responder、Noise transport
  chunk framing、service envelope（protobuf）、control stream
  （u32 LE 長度前綴 JSON）、`link.register` 訊息組裝、token proof
  （HKDF/HMAC）。全部自己寫的，格式對照官方 SDK
  `linux/src/musegadget/noise/` 與 `link_client.py`。
- `test_spike.py` — 可重跑測試。

## 如何跑

```sh
python3 test_spike.py
# 24 passed, 0 failed, 1 skipped（無 cryptography 時跳過 SDK interop）
```

完整 interop（與官方 SDK Linux 實作 byte-for-byte 對照）需要
`cryptography` 套件與 SDK clone：

```sh
python3 -m venv /tmp/venv && /tmp/venv/bin/pip install cryptography
MUSE_SDK_DIR=/path/to/muse-gadget-sdk /tmp/venv/bin/python test_spike.py
# 30 passed, 0 failed, 0 skipped
```

## 驗證了什麼

- X25519：RFC 7748 向量、DH 對稱性、低階點拒絕
- AES-256-GCM：NIST zero 向量、roundtrip、錯誤 AAD 拒絕
- Noise XX：三段握手長度（32 / 96 / 64 bytes）、split 後雙向傳輸、
  竄改拒絕
- 與官方 SDK 互通：spike initiator ↔ SDK responder、SDK initiator ↔
  spike responder，雙向訊息皆通
- envelope 與 framing 編碼與 SDK **byte-for-byte 相同**
  （framing 的 chunk_id 需固定；SDK 預設隨機 int64）
- 官方 token-proof test vectors 5/5
  （`protocols/test-vectors/mg-token-proof-v1.json`）
- 本地全棧：握手 → 加密的 control stream request → 解出
  `POST /api/gadget/control`

注意：`muse_noise.py` 的純 Python 加密不是 constant-time，
只供 Spike 驗證規格，不可直接當生產實作。
