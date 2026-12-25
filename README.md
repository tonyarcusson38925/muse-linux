# muse-linux

Unofficial Linux desktop client for **Meta Muse**, built with GTK 4, WebKitGTK 6.0, native C Noise/Opus libraries, and zero-root GNOME Wayland Computer Use via XDG Portals & PipeWire.

> **Disclaimer:** This is an **unofficial community port** and is **not affiliated with, endorsed by, or sponsored by Meta Platforms, Inc.** No proprietary installers, binaries, or frontend assets are included in this repository — the client extracts the Hatch SPA locally at runtime from an installer you provide yourself (`Muse-*.dmg` or `Facebook.Muse_*.Msixbundle`).

## Features

- **GTK 4 + WebKitGTK 6.0 Desktop Shell** — Hosts the Muse Hatch SPA with persistent WebKit sessions, `hatch://` / `endo-window://` deep-link IPC, full Settings support (13 tabs), theme sync, and localized UI (`zh_CN`, `en_US`, etc.).
- **Authentication & Cloud Session** — WebKit cookie bootstrap (`hatch_sess` → `/api/session`, `/api/auth/check`, `/api/hatch/token`), Meta OIDC PKCE helpers, silent session/gateway recovery, and D-Bus Secret Service (`secret-tool`) storage with `0600` file fallback.
- **Native Noise & Post-Quantum Crypto (`muse-linux/native/`)**
  - `libmuse_noise.so` — OpenSSL 4.x implementation of `Noise_XX_25519_AESGCM_SHA256` plus hybrid post-quantum CVM suites (`MLKEM768+P521` and `MLKEM1024+P521`).
  - `libmuse_opus.so` — `libopus` implementation matching the 4-function `muse_opus.dll` ABI for Ogg/Opus voice dictation.
- **Bidirectional Desktop Node Daemon** — Connects over multiplexed Noise WebSocket (`wss://hatch.metaaivm.com/v1/noise`), subscribes to `/chat/subscribe`, registers capabilities via `/client/register-capabilities`, sends `/api/ping` keepalives, and returns results + attachments via `/client/invoke-result`.
- **Zero-Root GNOME Wayland Computer Use** — Uses `org.freedesktop.portal.RemoteDesktop` v2 + `ScreenCast` v5 + GStreamer `pipewiresrc` with persistent `restore_token` (authorize once), HiDPI-aware cropping with automatic black-frame retry & full-screen fallback, AT-SPI2 + XWayland + `.desktop`-matched `/proc` window discovery (including Electron/Wayland apps), and XKB keyboard/pointer input injection.
- **Scoped File Access** — Configurable `allowed_folders`, `blocked_folders`, and `full_disk_access_enabled` in Settings → File system access (or `~/.config/muse-linux/state.json`), returning clear structured errors when a path is denied.
- **Gated Shell Execution (`shell.exec`)** — Run foreground or long-running background commands (with `cwd`, `timeout`, incremental `shell.poll`, `shell.list`, and process-group `shell.kill`), gated behind Settings → Computer use → Run commands (`ask` / `alwaysAllow` / `alwaysDeny`).
- **Voice Dictation & Desktop Integration** — `pw-record`/`parec` → `libmuse_opus.so` → RFC 7845 Ogg/Opus muxer, Wayland clipboard (text/files/images), `xdg-open`, `notify-send`, and XDG autostart.

## Requirements

- Linux desktop (tested on **Fedora 45 Workstation / GNOME Wayland**)
- Python 3.10+ with `PyGObject` (`Gtk 4.0`, `WebKit 6.0`, `Gst 1.0`, `Gio 2.0`, `GLib 2.0`, `Atspi 2.0`)
- `gcc`, `make`, OpenSSL 3.5+/4.x dev headers (with `ML-KEM` support for PQ CVM), `libopus` dev headers
- GStreamer 1.0 with `pipewiresrc`, `videoconvert`, `jpegenc`, `pngenc`, `appsink`
- Optional desktop tools: `wl-clipboard` (`wl-copy`/`wl-paste`), `libnotify` (`notify-send`), `libsecret` (`secret-tool`), `wireplumber` (`wpctl`), `pipewire` (`pw-record`), `xprop`

## Build & Run

```bash
cd muse-linux

# 1. Build native C libraries (libmuse_noise.so & libmuse_opus.so)
make -C native

# 2. Extract frontend assets from your own Muse macOS DMG or Windows MSIX bundle
./run.sh --extract-from /path/to/Facebook.Muse_7.19.0.0.Msixbundle

# 3. Launch the app
./run.sh
```

Useful flags:
- `./run.sh --offline-preview` — launch the UI shell without signing in.
- `./run.sh --devtools` — enable WebKitGTK developer extras.
- `./run.sh --smoke-test` / `./run.sh --live-smoke-test` — run automated boot verification.

## Configuration

User configuration lives at `~/.config/muse-linux/state.json` (credentials are stored in the system keyring via `secret-tool`, with a `0600` fallback file). Key options:
- `allowed_folders` / `blocked_folders` / `full_disk_access_enabled` — scoped `files.*` access policy (empty by default).
- `cua_policies` — per-capability policies for `computer.control` and `system.run` (`"ask"`, `"alwaysAllow"`, or `"alwaysDeny"`).
- `portal_restore_token` — cached GNOME RemoteDesktop/ScreenCast portal consent token.
- `locale` — UI locale (e.g. `"en_US"`, `"zh_CN"`).

## Testing

```bash
cd muse-linux
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

## Documentation

- [`docs/REVERSE_ENGINEERING.md`](docs/REVERSE_ENGINEERING.md) — technical protocol notes (macOS vs Windows diff, auth/OIDC/cookie bootstrap, `endoHatch` bridge, Noise protobuf framing, CVM PQ suites, dictation, and `muse_opus` ABI).
- [`muse-linux/README.md`](muse-linux/README.md) — package layout summary.

## Repository Structure

```text
.
├── docs/REVERSE_ENGINEERING.md
└── muse-linux/
    ├── muse_linux/
    │   ├── auth.py, bridge.py, config.py, cvm.py, dictation.py, ipc.py, noise.py
    │   ├── node/   # daemon.py, wayland_portal.py, a11y.py, files.py, shell.py, desktop.py
    │   └── ui/     # app.py, main_window.py, auth_window.py
    ├── native/     # muse_noise.c, muse_opus.c, Makefile
    ├── packaging/  # muse-linux.desktop
    └── tests/
```
