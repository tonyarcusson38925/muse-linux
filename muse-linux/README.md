# muse-linux

Unofficial Linux desktop client for **Meta Muse**, built from reverse engineering `Muse-20.1.dmg` (macOS) and `Facebook.Muse_7.19.0.0.Msixbundle` (Windows).

See [`../docs/REVERSE_ENGINEERING.md`](../docs/REVERSE_ENGINEERING.md) for the full technical findings.

## Architecture
- **UI Shell**: GTK 4 + WebKitGTK 6.0 (Python `PyGObject`) reusing the official `hatch/index.html` SPA extracted locally from your own DMG or MSIX installer.
- **Native Bridge**: `window.webkit.messageHandlers.endoHatch` ↔ `window.endoHatch.init(...)`.
- **Native Libraries (`native/`)**:
  - `libmuse_noise.so` — OpenSSL 4.x `EVP` implementation of `Noise_XX_25519_AESGCM_SHA256` plus hybrid post-quantum CVM suites `Noise_NX1mlkem_MLKEM768+P521_AESGCM_SHA512` and `Noise_NX1mlkem_MLKEM1024+P521_AESGCM_SHA512`.
  - `libmuse_opus.so` — `libopus` implementation of the exact 4-function `muse_opus.dll` ABI.
- **Auth, CVM & Gateway**:
  - `muse_linux/auth.py` — Meta OIDC PKCE + WebKit cookie bootstrap (`hatch_sess` → `/api/session`) + Hatch Cloud API (VMs, refresh, wake, cold-lease CVM, subscription, viewer name, waitlist, value props).
  - `muse_linux/cvm.py` — 1,184-byte AMD SEV-SNP attestation parser/verifier, Noise msg2 challenge parser, and `hatch:rv-luks:v1:` HKDF key derivation.
  - `muse_linux/noise.py` — protobuf framing + async WebSocket Noise client.
  - `muse_linux/dictation.py` — `pw-record`/`parec` → `libmuse_opus.so` → RFC 7845 `OggS`/Opus muxer + NDJSON ASR transcript parser.
  - `muse_linux/config.py` — XDG paths, state persistence, and D-Bus Secret Service (`secret-tool`) with `0600` file fallback.
- **Desktop Node**: Scoped file access policy, Wayland/X11 desktop helpers (`grim`, `wtype`, `wl-copy`/`wl-paste` incl. clipboard files/images, `xdg-open`, `notify-send`), background RPC daemon loop, and single-instance `hatch://` IPC.

## Build & Run
```bash
# Build native shared libraries
make -C native

# Extract frontend assets from your local installer and run in preview mode
./run.sh --extract-from ../musewindows/Facebook.Muse_7.19.0.0_neutral_~_8xx8rvfyw5nnt.Msixbundle
./run.sh --offline-preview

# Run automated tests
python3 -m unittest discover -s tests -v
```
