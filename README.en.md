# Muse Gadget for PS Vita

[中文版](README.md) | **English**

A native homebrew client that turns a **PlayStation Vita** into a **Meta Muse Gadget**: talk to your Muse with text or voice, hear spoken replies, and watch the Muse character listen, think, and speak on screen.

> **Status: 00.58** (2026-12-19, verified on a PCH-2000 running 3.65 Ensō). The native C client in `phase3/vita-client/` connects end to end on real hardware: token refresh → fetch_vms → WSS → Noise XX → link.register → streamed chat. The UI follows the PSP build's style: a soft light-blue gradient (dark theme available), a large Muse character, twinkling sparkles, a listening waveform, and a Muse portrait as the LiveArea icon. Host tests: 37 + 47, all passing.
>
> **Known limitations:** The official avatar clips are Meta's character and are not covered by the SDK licence, so they must not be committed to this repo or attached to a Release — everyone generates them from their own SDK copy (see "Building your own copy" below); without the SDK the app falls back to the plush portrait or no character. cacert.pem / jansson dtoa.c / hatch.jpg / the CI workflow were pushed on 2026-12-21, so a fresh clone builds directly and CI produces a dual-app VPK artifact.
>
> Repository: https://github.com/tamago797/muse-gadget-psvita

---


### Release (clean) VPK

The public Release ships the **clean** VPK (`-DMUSE_CLEAN_RELEASE=ON`, built by CI on `v*` tags): no official pixel avatar sheets and no plush portrait (the official character is outside the SDK licence); icons/LiveArea use a generic sparkle. Features match the personal build; only the character differs: the default style is "custom image" — drop your own PNG at `ux0:/data/muse/avatar.png` (transparent portrait recommended) and it shows up; without one, a generic glowing sparkle is drawn, or switch to "none" in settings. To use the official character, build locally from your own SDK copy (see "Building it yourself") and do not redistribute that build.

## User manual (00.58)

### What it does

- **Chat** — send text (Vita IME, Chinese/English) or voice (hold R and talk) to your Muse. Replies stream in next to the character, showing the most recent question and answer, and can be read aloud with TTS. Voice runs entirely over Muse's native voice channel: no third-party STT/TTS and no API key of your own.
- **Shortcuts** — one-button prompts for a daily summary, reminders, weather, and stock prices.
- **Character** — the official pixel avatar with mood animations (boot / idle / listening in blue / thinking in pink-purple / speaking in green), a plush portrait, your own image, or no character at all, switchable live from the settings menu.
- **Connection** — direct Wi-Fi to the Muse cloud with TLS certificate verification always on and a Noise XX encrypted session. No PC or Raspberry Pi relay needed day to day; reconnects automatically with backoff.
- **Pending-approval notifications** — when a permission card is waiting for your approval, an amber pulsing banner appears at the top of the screen ("! N approval(s) pending — please confirm in the phone app") with the first item's title, plus a short beep. It works even while idle, and disappears once you approve. Approving itself still happens in the phone app: the SDK has no approval API, so the Vita can notify but cannot approve. Can be turned off in settings (on by default).

### Installing (VPK)

Requirements: a hacked PS Vita (3.65 Ensō recommended), VitaShell, and a 2.4 GHz Wi-Fi network.

1. Get `muse_gadget_phase3.vpk` (from a GitHub Release, or build it yourself — see below).
2. Copy the VPK to the Vita with VitaShell over USB or FTP (for example to `ux0:/`).
3. Install it from VitaShell (Title ID `MUSEV0002`). Newer versions install over the old one; pairing files and settings are kept.
4. Pair once (next section), then launch Muse Gadget from the LiveArea.

### Pairing (one time)

The Vita has no BLE, so it cannot pair with the Muse app directly. Pair on a BLE-capable device first, then move the credentials over:

1. On a Windows 11 PC, use the pairing tool in `tools/windows-pairing/` to pair with the Muse app (see that folder's README; note the PC must be renamed to `MuseGadget` for the app to find it — you can rename it back afterwards).
2. Copy the generated `identity.json`, `pairing.json`, and `sdk_token` to `ux0:/data/muse/` on the Vita (VitaShell USB/FTP; create the folder if needed).
3. Launch the app. The status walks through refresh → fetch_vms → WSS → Noise → register and lands on `connected`. Without pairing files the app stays at `unpaired` and does not touch the network; once the files are in place it connects on its own.
4. After pairing, delete the pairing output and the `sdk_token.txt` copy from the PC. One identity can only be live on one device at a time — do not run the same identity on a PC/Pi at the same time.

Files in `ux0:/data/muse/`:

| File | Purpose | Safe to delete? |
|---|---|---|
| `identity.json` | Device identity | **No** (deleting means pairing again) |
| `pairing.json` | Pairing credentials (tokens) | **No** |
| `sdk_token` | SDK token (used for refresh) | **No** |
| `settings.json` | Settings menu state | Yes (resets to defaults) |
| `avatar.png` | Your custom character image | Yes (falls back to another style) |
| `link.log` | Diagnostic log (no tokens or chat content) | Yes |
| `voice.wav` | Most recent recording (for verification) | Yes |
| `cacert.pem` | Optional updated CA bundle (overrides the bundled one) | Yes (falls back to bundled) |
| `frame_phase.txt` | Render breadcrumb for crash diagnosis | Yes |

Credentials are stored in plaintext on the memory card and any homebrew can read them. Keep them to yourself; never share or commit them.

### Controls

| Button | Action |
|---|---|
| △ | Daily summary |
| SELECT (short press) | Reminder check |
| SELECT (hold ≥ 0.5 s) | Open the settings menu |
| × | Weather |
| L | Stock prices (0050 Yuanta Taiwan 50 first) |
| □ | Clear the conversation |
| Hold R | Record voice, release to send (30 s max; too-short recordings are cancelled) |
| ○ | IME text input (Chinese/English, Enter sends) |
| ↑ / ↓ | Scroll the reply text |
| START | Exit (closes the IME/settings first if open) |
| Touch | Tap the bottom bar for IME, tap "設定" (Settings) top-right for the menu, drag to scroll, tap menu rows to change settings |

Sending is rejected while a turn is in progress (waiting or streaming), so prompts cannot pile up.

### Settings menu

Hold SELECT or tap Settings in the top-right corner. ↑↓ to select, ○ or ←/→ to change, × to close (tapping rows and tapping outside also work). Settings are saved to `ux0:/data/muse/settings.json` on every change and loaded at startup; delete the file to reset.

| Setting | Options |
|---|---|
| Rabbit fur | Black-white / grey-white / orange-white / brown-white (default) (for the plush rabbit style) |
| Avatar style | Official pixel (mood clips) / plush portrait / plush rabbit (personal build) / custom image / dot-matrix Christmas tree / none (text only) |
| Pixel filter | Sharp pixels (point) / smooth (linear) |
| Character size | Large / medium / small |
| Voice replies | On / off (off mutes TTS; text still shows) |
| Theme | Light / dark |
| Approval notifications | On / off (default on; banner + beep when approval is pending) |

Custom image: put a PNG at `ux0:/data/muse/avatar.png` (transparent background, portrait orientation recommended) and pick "custom image" — no rebuild needed. If the selected style's image is missing (for example a build without the SDK has no official clips, or no custom image yet), the app falls back to an available style instead of crashing. There is only one official pixel character; mood clips change its expression and colour. The SDK's avatar tool converts arbitrary images into pixel packs.

### Building your own copy

The official avatar is Meta's character and the SDK's Apache licence does not cover it, so generated clips must not go into this repo or a Release. Everyone generates them locally from their own SDK copy for their own device (the same approach as wobsoriano/muse-gadget-psp).

```sh
# 1. Clone this repo
git clone https://github.com/tamago797/muse-gadget-psvita
cd muse-gadget-psvita

# 2. Clone the official SDK (only used to generate avatar clips; not committed)
git clone https://github.com/facebookincubator/muse-gadget-sdk ~/muse-gadget-sdk

# 3. Build (needs VitaSDK + Pillow; gen_avatar produces the sheets automatically)
export VITASDK="$HOME/vitasdk"
export PATH="$VITASDK/bin:$PATH"
export MUSE_GADGET_SDK="$HOME/muse-gadget-sdk"
cmake -S phase3/vita-client -B build-vita
cmake --build build-vita
# Output: build-vita/muse_gadget.vpk
```

It also builds without the SDK: leave `MUSE_GADGET_SDK` unset (or pointing nowhere) and CMake just warns, skips the pixel clips, and still produces a VPK; at runtime the app falls back to the plush portrait or no character. cacert.pem, jansson's dtoa.c and hatch.jpg are in the repo, so a fresh clone builds directly.

### Known limitations

- The official avatar clips must not be committed or attached to a Release (licence, see above); CI-built VPKs therefore omit the pixel character and fall back to plush/no avatar at runtime.
- Official avatar clips must not be committed or released (licence); generate your own for your own device.
- Credentials (`identity.json` / `pairing.json` / `sdk_token`) are plaintext in `ux0:/data/muse/`.
- 2.4 GHz Wi-Fi only (Vita hardware). Developed and verified on a PCH-2000; PCH-1000 differences (no built-in user storage) are untested.
- Chat shows the most recent question and answer rather than full history; long replies scroll.
- Approval notifications only notify — approving still requires the phone app.

---

## How it works

The Vita only has Bluetooth 2.1+EDR (no BLE) and 2.4 GHz Wi-Fi, so it cannot pair with the phone app over BLE like ESP32 gadgets. Under the current Muse Gadget protocol, web/QR helpers cannot obtain device credentials from Muse either. The proven path — used by wobsoriano/muse-gadget-psp, the official SDK's headless Pi guide, and this project — is to **pair once on a BLE-capable device and transfer the identity**:

1. Pair with the Muse app from a Windows PC (`tools/windows-pairing/`) or a Linux/Raspberry Pi running the official client.
2. Move `identity.json` + `pairing.json` + `sdk_token` to the Vita.
3. Day to day, the Vita connects directly over Wi-Fi: token refresh, fetch_vms, a WSS upgrade, a Noise XX handshake, `link.register`, then streamed chat and voice over the encrypted session. No relay computer involved.

The client is written in C with VitaSDK and libvita2d. TLS uses mbedTLS with a bundled Mozilla CA bundle and certificate verification always on; JSON is vendored jansson; the WebSocket and HTTP layers are hand-written minimal clients; Noise XX, framing, and the control/chat streams follow the official SDK protocol.

## Project layout

- `phase2/hello-world/` — toolchain smoke test VPK.
- `phase3/` — protocol spike (PC-side, with tests) and `phase3/vita-client/`, the real client.
- `tools/windows-pairing/` — Windows 11 BLE pairing tool (Python + WinRT) that produces the credential files.
- `tools/` — asset generation scripts (icons, avatar sheets).

## Credits and references

- [facebookincubator/muse-gadget-sdk](https://github.com/facebookincubator/muse-gadget-sdk) — official SDK and protocol.
- [wobsoriano/muse-gadget-psp](https://github.com/wobsoriano/muse-gadget-psp) — the proven PSP client; pairing-transfer flow and UI style reference.
- [vitasdk](https://github.com/vitasdk) and [libvita2d](https://github.com/xerpi/libvita2d) — toolchain and 2D library.

This is a hobby project, not affiliated with Sony or Meta. Hacking your Vita and storing credentials in plaintext carry the usual risks — proceed accordingly.

00.59 adds two avatar styles (Settings > Avatar style):
- **Dot-matrix Christmas tree**: white dots forming a cone-shaped tree rotating about its vertical axis on a black panel (dot size/brightness follow depth, ~10%-height dotted trunk, falling snow). Decorations fixed on the tree surface rotate with it: a small white snowflake, a medium real-time clock with a red second hand, a large white snowflake, and "Merry Christmas" lettering wrapped left-to-right around the cone (fading at the back), topped by a blue Star of Bethlehem rotating in sync (narrowing edge-on). Drawn procedurally with no image assets, so the clean release includes it too. It spins faster while listening/thinking and pulses while speaking.
- **Plush rabbit** (personal build only): a cream plush rabbit secretary wearing a headset at a laptop (gentle breathing animation plus alternating typing paws, faster while thinking), cut out from a locally supplied `assets/rabbit.webp` by `tools/gen_rabbit.py`. The image is derived from the official style, so like the official avatar it never enters the repo/Release and the clean build excludes it. Settings > Rabbit fur offers black-white / grey-white / orange-white (default) / brown-white Dutch-rabbit colourways (programmatic recolour keeping the white blaze/belly), persisted in settings.json.

00.66: rabbit switched to the corrected avatar-option-2 grey-white artwork (white ventral/forepaws, small grey waist patch matching the head); white areas stay white in all four colourways, grey areas take the fur colour, grey-white default.
00.65: avatar presence follows server work state - idle /chat/subscribe agent.status activity_code / task.status (phone and scheduled work included, thread events ignored) drives every avatar style: working = fast typing + thought bubble + badge, done = floating hearts ~3 s, pending approval = amber badge (banner kept), error/backoff/unpaired = grey tint + badge, listening = headset glow, speaking = bigger bob, idle = slow breathing. Priority: approval > error > listening/speaking > working > hearts > idle.
00.64: rabbit secretary now uses the grey-white fur artwork (headset + laptop, pink blush, same image as the new Muse avatar); four fur colours recoloured from the grey base, grey-white default; no longer washed out on the dark theme.
00.63: verified rabbit textures have no forehead colour artefact (brown mask checked pixel-wise and visually); version bump rebuild.
00.62: rabbit fur is now a Dutch-rabbit mask - colour around the eyes, cheeks, ears and crown, keeping only a narrow white nose blaze, muzzle and belly (all four colourways).
00.61: rabbit paw fix - fur-masked paw sprites, right paw moved from the laptop lid to the keyboard edge.
00.60: rabbit textures load lazily (selected fur colour only) and smaller, fixing the 00.59 on-device launch error 0xFFFFFE.
