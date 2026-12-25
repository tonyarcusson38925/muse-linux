# Meta Muse Reverse Engineering Report (macOS 20.1 & Windows 7.19.0)

This report documents the interoperability-relevant findings from analyzing the official Meta Muse desktop installers:

- **macOS**: `Muse-20.1.dmg` → `Muse.app` (`com.meta.endo`, v20.1, build `1146332329`, universal `x86_64` + `arm64` Mach-O, `WKWebView` + Swift/ObjC)
- **Windows**: `Facebook.Muse_7.19.0.0_neutral_~_8xx8rvfyw5nnt.Msixbundle` → `Muse.Root_7.19.0.0_x64.msix` (.NET 10 WinUI 3 + WebView2)

## 1. Cross-Platform Architecture Comparison

| Aspect | macOS (20.1) | Windows (7.19.0) | Linux Port (`muse-linux`) |
| --- | --- | --- | --- |
| App ID / Package | `com.meta.endo` (Team `V9WTTPBFK9`) | `Facebook.Muse` (`CN=6E08453F-...`) | `com.meta.muse.linux` |
| Native Shell | AppKit + `WKWebView` | WinUI 3 + WebView2 (.NET 10) | GTK 4 + WebKitGTK 6.0 (Python + C) |
| Frontend Bundle | `Contents/Resources/hatch/index.html` (47.76 MB, 1,024 chunks) | `Embed/hatch/index.html` (47.78 MB, 1,022 chunks) | Reused directly from DMG/MSIX at runtime |
| `metaconfig.json` | 8,531 bytes | 8,531 bytes (**byte-for-byte identical**) | Extracted alongside `index.html` |
| Origin / Base URL | `https://muse.ai/` | `https://muse.ai/` | `https://muse.ai/` |
| URL Schemes | `hatch://`, `endo-window://` | `hatch://` | `hatch://`, `endo-window://` |
| Bridge Channel | `window.webkit.messageHandlers.endoHatch` | WebView2 shim mirroring `webkit.messageHandlers.endoHatch` | Native WebKitGTK `UserContentManager` (`endoHatch`) |
| Native → Web API | `window.endoHatch.<method>(...)` | `window.endoHatch.<method>(...)` | `window.endoHatch.<method>(...)` |
| i18n Loader | `window.__HATCH_I18N__[locale]` | `window.__HATCH_I18N__[locale]` | Injected from extracted `Embed/hatch/i18n/*.json` |
| Crypto Transport | TigonNoise (`Noise_XX_25519_AESGCM_SHA256` + PQ CVM) | `tigon_noise_core_c.dll` (mbedtls) | `libmuse_noise.so` (OpenSSL 4.0.4) |
| Voice Codec | Native Opus | `muse_opus.dll` (4 exports) | `libmuse_opus.so` (system `libopus` 1.6) |
| Telemetry | `falco_declared_events.txt` | `muse_falco.dll` (108 exports) | No-op / optional debug log |
| Fonts | `OptimisticAIVF.ttf`, `OptimisticMonoVF.ttf` | `OptimisticAIVF.ttf`, `OptimisticMonoVF.ttf`, `.woff2` | Loaded locally via `@font-face` / system fallback |

### Frontend Chunk Diff (macOS 20.1 vs Windows 7.19.0)
Stripping the 8-char Rolldown content hash suffix reveals virtually identical builds:
- **Only in Windows**: `museGameUpdate.js`, `useIsNearViewport.js`
- **Only in macOS**: `HatchStatusActivityEvent.js`, `HatchTimeline.react.js`, `museGameSharedEditing.js`
- **Shell difference outside `data-endo-chunks`**: only the entry chunk hash (`endo-initial-FdCbOysz.js` vs `endo-initial-hvEMjDtI.js`).

## 2. Authentication & Cloud API

Both platforms communicate with the exact same Meta cloud endpoints:

### Identifiers & User-Agent
- `FacebookAppID` / `FacebookLoggingAppID`: `988919250660868`
- `NativeLoginAppID`: `1181158755084833`
- `AnalyticsUserAgentAppName`: `EndoForMacOS` / `EndoForWindows`
- HTTP `User-Agent` token checked by frontend regexes: `HatchMac/<ver>` / `HatchWindows/<ver>`
- Timezone header: `X-Hatch-Client-Timezone: <IANA timezone>`
- Notary header: `x-hatch-notary-authorization`

### OIDC & Session Endpoints
- OIDC Authorization: `https://auth.meta.com/oidc` (`app_id`, `response_type`, `redirect_uri=https://auth.muse.ai/oidc/muse/`, `code_challenge_method=S256`, `code_challenge`)
- Web Callback / App Entry: `https://muse.ai/oidc/callback`, `https://muse.ai/?source=desktop_app`, `https://muse.ai/?hatch_aymh_complete=1`
- Session Bootstrap: `https://auth.meta.com/hatch/session/bootstrap/` → `https://muse.ai/api/session`
- Graph Token Helpers: `https://meta.graph.meta.com/oidc_callback_uri/`, `/webview_tokens_query`, `/webview_blobs_decrypt`
- Proton Login Exchange: `POST https://api.meta.ai/proton/login`
  - Headers: `Authorization: Bearer <token>`, `Content-Type: application/json`
  - Body: `{"frl_access_token": "<token>"}`
  - Response: `{ "access_token": "...", "abra_user_id": "...", ... }`

### Hatch API (`https://hatch-api.meta.ai`)
| Endpoint | Purpose |
| --- | --- |
| `POST /hatch/login` | Exchange auth credentials for Hatch session token & refresh token |
| `POST /hatch/refresh_access_token` | Refresh expired session token |
| `POST /hatch/logout` | Invalidate session |
| `GET /hatch/fetch_vms?notary_token=true\|false` | Fetch assigned VMs (`vm_id`, `gatewayUrl`, `vmName`, `vmState`, `auth_token`, `notary_token`) |
| `POST /hatch/lease_vm` | Lease a standard VM |
| `POST /hatch/cold-lease-cvm` | Cold-lease a Confidential VM (CVM) |
| `POST /hatch/vm/wake` | Wake a suspended VM |
| `POST /hatch/enable_vm` | Re-enable a disabled VM (`env_id`) |
| `GET /hatch/onboarding_statuses?locale=<loc>` | Fetch onboarding state |
| `GET /hatch/subscription?include=agreement` | Fetch subscription & agreement status |
| `GET /hatch/viewer/name` | Fetch viewer display name requirement |
| `POST /hatch/waitlist/join` | Join CVM waitlist |
| `GET /hatch/cvm-chip-allowlist?env_id=<id>` | Fetch AMD SEV-SNP chip allowlist |
| `POST /hatch/help_ticket` | Submit help ticket |
| `POST https://api.meta.ai/metaconfig/metaconfig` | Fetch client MetaConfig flags |
| `POST https://api.meta.ai/metaconfig/exposure` | Report MetaConfig exposure |
| `POST https://api.meta.ai/hatch/bug_report` | Upload bug report |

> **Key interoperability result**: Standard VM access does **not** require Apple App Attest or Windows TPM attestation. Standard OIDC / web session cookies + bearer tokens work across platforms. Confidential VM (CVM) attestation uses AMD SEV-SNP reports verified against `tigon_noise_core_c.dll` / `prod.muse.chip_allowlist`.

## 3. WebView Boot & `endoHatch` Bridge Protocol

### Frontend Bootstrap
1. `index.html` embeds 1,022+ ES module chunks inside `<script type="text/plain" data-endo-chunks>` delimited by `\n//# endo-chunk=<name>\n`.
2. Inline bootstrap converts each chunk into a `blob:` URL, constructs an `<script type="importmap">` mapping `@endo-chunk/<name> -> blob:...`, and imports `rolldown-runtime-*.js` and `endo-initial-*.js`.
3. Once React mounts, the frontend sets `window.endoHatch = { ... }` and posts `{ action: "ready", generation: <int|null> }` via `window.webkit.messageHandlers.endoHatch.postMessage(...)`.

### Native → Web `window.endoHatch.init(payload)`
Key fields consumed by `init(t)`:
- `platform`: `"macos"` | `"windows"` | `"linux"`
- `hostCapabilities`:
  - `deviceNoun`: `"mac"` | `"pc"`
  - `settingsApp`: `"systemSettings"` | `"windowsSettings"`
  - `fileAccess`: `{ grant: "systemSettings" | "inApp", appPermissions: bool, blockedFoldersNeedAccess: bool }`
  - `replaceVm`: bool
  - `oauthCallbackClient`: `null` | `"muse_windows"`
  - `scrollerRepaint`: bool
  - `accountLinkWindow`: bool
- `surface`: `"thread"` | `"full-app"`
- `nodeId`, `displayName`, `viewerLocale`, `accountSession`, `telemetryOwnerId`, `ownerId`
- `gatewayUrl`, `vmName`, `vmId`, `vmState` (`UNKNOWN`, `CREATING`, `DELETING`, `ERROR`, `UPDATING`, `DISABLED`, `MIGRATING_TO_CVM_SRC`, `MIGRATING_TO_CVM_DST`, `CVM_AWAITING_DST_VM_CHIP_SELECTION`, `CVM_DST_VM_STARTING`, `CVM_DST_VM_FAILED_TO_START`, `CVM_LOCKED`), `vmAuthToken`, `authTokenExpiresAt`, `noiseNotaryToken`
- `vms`: list of VM objects
- `metaConfig`: `{ values: { ... }, hostFlags: { ... } }`
- `cookieSession`: bool
- `appBehaviorSettings`, `fileSystemAccessSettings`, `scriptAccessSettings`, `systemPermissions`, `cuaSettings`, `blockedAppsSettings`, `shortcutSettings`, `dictationSettings`, `localConnectors`, `updateStatus`
- `durablePreferences`, `durableCaches`
- `attended`, `present`, `engaged`, `automaticVmWakeAllowed`, `nativeVoiceCall`

### Web → Native Actions (191 total)
Grouped by subsystem:
- **Lifecycle & Auth**: `ready`, `bootSkeletonVisible`, `connectionState`, `connectionCommand`, `refreshToken`, `requestVmToken`, `vmWake`, `leaseCvm`, `selectVm`, `logout`, `resetHatch`, `recoverAccountSession`, `revalidateAccount`, `gatewayRecoveryNeeded`
- **Navigation & System**: `openLink`, `openFile`, `saveFile`, `shareFile`, `openSettingsWindow`, `openSystemPermissionSettings`, `openLoginItemSettings`, `openBugReport`, `unreadBadge`, `themeChanged`, `windowDragRegions`, `requestClipboardFiles`
- **Persistence & Preferences**: `setDurablePreference`, `setDurableCache`, `setLanguagePreference`, `setNotificationsEnabled`, `setKeepAwake`, `setRunOnStartup`, `setShowFloatingButton`, `setShowMenuBarItem`, `setKeyboardShortcut`
- **Files & Connectors**: `grantFolderAccess`, `removeAllowedFolder`, `addBlockedFolder`, `removeBlockedFolder`, `setFileSystemAppAccess`, `revokeFileSystemAppFolder`, `setLocalConnectorEnabled`, `setLocalConnectorAutoSync`, `setLocalConnectorHitlMode`, `refreshLocalConnectors`
- **Computer Use & Automation**: `setCuaPermissionPolicy`, `setCuaKeepScreenAwake`, `addBlockedApp`, `removeBlockedApp`, `alwaysAllowCuaApprovalApp`, `decideCuaLocalRequest`, `setLocalBrowserEnabled`, `discoverChromeProfiles`, `chooseChromeFolder`
- **Voice & Dictation**: `startDictation`, `stopDictation`, `cancelDictation`, `startVoiceCall`, `cancelVoiceCall`, `ttsRequest`, `setDictationInputDevice`, `setDictationAutoSend`, `setDictationStreaming`
- **CVM & Billing**: `getRecoverySecret`, `storeRecoverySecret`, `clearRecoverySecret`, `deriveCvmKey`, `vestaAuth`, `requestSubscription`, `subscriptionOfferRequest`, `cvmWaitlistRequest`, `cvmValuePropsRequest`, `requestNameRequirement`, `saveViewerName`, `requestInviteReveal`
- **Diagnostics**: `debugLog`, `embedFatal`, `embedRootFailed`, `telemetryBatch`, `logMetaConfigExposure`, `bugReportLogsResult`

## 4. Tigon Noise Wire Protocol

Verified directly from `tigon_noise_core_c.dll` (TigonNoiseCoreC 1.6, mbedtls) and the JS client embedded in `index.html`:

- **WebSocket Endpoint**:
  ```
  wss://<host>/v1/noise?vm_id=<id>&auth_token=<token>[&notary_token=<nt>]&app_id=<app_id>[&app_version=<ver>]&request_id=<uuid>
  ```
  Default host: `hatch.metaaivm.com`.
- **Supported Protocols**:
  - Standard VM (JS & native): `Noise_XX_25519_AESGCM_SHA256`
  - Post-Quantum CVM (native only): `Noise_NX1mlkem_MLKEM768+P521_AESGCM_SHA512`, `Noise_NX1mlkem_MLKEM1024+P521_AESGCM_SHA512` (OpenSSL 4.0.4 on Fedora 45 natively supports `ML-KEM-768` & `ML-KEM-1024`!)
- **CipherState Nonce**: 12 bytes, big-endian 64-bit counter placed at bytes `[4..11]` (bytes `[0..3]` are zero).
- **AES-GCM Tag**: 128 bits (16 bytes). Associated data for transport messages: empty (`b""`).
- **Handshake Message 1 Payload**:
  - Standard: protobuf `{ field 2 (varint) = 1 }` → bytes `0x10 0x01`
  - CVM: protobuf `{ field 1 (bytes) = 32-byte client_nonce }` → tag `0x0a 0x20 <32B>`
- **Outer Chunking Protobuf (`ingress_rev_proxy.NoiseTransportFrame`)**:
  - `1`: `optional int64 chunk_id`
  - `2`: `optional uint32 chunk_index`
  - `3`: `optional uint32 total_chunks` (max 256)
  - `4`: `optional bytes payload` (max `65489` bytes/chunk, `16 MiB` max assembled)
- **Inner Envelope Protobuf (`hatch.noise`)**:
  - `ServiceType`: `0=SERVICE_DAEMON`, `1=SERVICE_SENTINEL`, `2=SERVICE_VAULT`, `3=SERVICE_AUTHD`, `4=SERVICE_SSH_ACCESS`, `5=SERVICE_YOLK`
  - `ServiceRequest`: `{ 1: ServiceType service, 2: bytes payload }`
  - `ServiceResponse`: `{ 1: bytes payload }`
  - `ServiceFrame`: `{ 1: int64 stream_id, oneof kind { 2: ApplicationRequest request, 3: ApplicationResponse response, 4: BodyChunk body_chunk, 5: Reset reset } }`
  - `ApplicationRequest`: `{ verb, path, repeated Header headers, body, end_body }`
  - `ApplicationResponse`: `{ status, repeated Header headers, body, end_body }`
  - `BodyChunk`: `{ data, end_body }`
  - `Reset`: `{ code (0..6), reason }`

## 5. Desktop Node Capabilities

Discovered from `Muse.Core.dll` and `Muse.Node.Abstractions.dll`:
- **Files**: `files.list`, `files.list.query`, `files.list.recursive`, `files.read`, `files.write`, `files.edit`, `files.mkdir`, `files.rename`, `files.copy`, `files.delete`, `files.trash`, `files.restore`, `files.search`, `files.download`, `files.upload`
- **Screen / Capture**: `screen.snap`, `screen.snap.app`, `screen.snap.window_id`, `camera.snap`
- **Clipboard**: `clipboard.read`, `clipboard.write`, `clipboard.restore`
- **System**: `system.notify`, `system.which`, `location.get`
- **Browser Node**: `browser.endpoint.v1`, `browser.navigate`, `browser.proxy`, `browser.task.*`
- **Connectors**: `calendar.search`, `contacts.search`

## 6. `muse_opus.dll` C ABI

Decompiled directly with `zword`:

```c
uint32_t muse_opus_abi_version(void); // returns 1

typedef struct muse_opus_encoder muse_opus_t;
muse_opus_t *muse_opus_create(int32_t sample_rate, int32_t bitrate, uint32_t *out_lookahead_48k);
// Internally: mono, OPUS_APPLICATION_VOIP (2048), VBR=1, VBR_CONSTRAINT=1,
// COMPLEXITY=8, SIGNAL=OPUS_SIGNAL_VOICE (3001), INBAND_FEC=0, DTX=0.
// *out_lookahead_48k = (lookahead * 48000) / sample_rate.

int32_t muse_opus_encode(muse_opus_t *enc, const int16_t *pcm, int32_t frame_size,
                         uint8_t *out_buf, int32_t max_bytes); // returns bytes or -1

void muse_opus_destroy(muse_opus_t *enc);
```

## 7. Additional Findings (Auth Cookies, Dictation ASR, & CVM)

- **Web Session & Cookie Bootstrap** (`Muse.Auth.dll`):
  - Session cookies on `.muse.ai`: `hatch_sess`, `oauth_csrf_token`, `oauth_pkce_verifier`, `datr`
  - `GET https://muse.ai/api/session` exchanges `.muse.ai` cookies for active session/VM info
  - `HatchOidcAppId`: `1302642031697155`
- **Voice Dictation Streaming** (`Muse.Core.dll`):
  - Endpoint: `POST /api/voice/dictation?sample_rate_hz=24000`
  - Audio container: RFC 7845 `OggS` / Opus (`ogg_opus` or `pcm_24khz`, gate `hatch_windows:voyager_dictation_ogg_opus`)
  - Response stream: `application/x-ndjson` emitting `Ack` and `Transcript { Final, ... }` frames
  - Windows itself searches for `libmuse_opus.so`, `libmuse_opus.dylib`, `muse_opus.dll` (confirming cross-platform `muse_opus` ABI).
- **Confidential VM (CVM) Noise msg2 Challenge**:
  - Protobuf fields: `1` = `bytes attestation` (1,184-byte AMD SEV-SNP report), `2` = `int32 state`, `3` = `bytes chipBinding`, `4` = `bytes extra`
  - Key derivation prefix: `hatch:rv-luks:v1:`
  - Post-Quantum hybrid suites supported in `libmuse_noise.so` via OpenSSL 4.0.4: `Noise_NX1mlkem_MLKEM768+P521_AESGCM_SHA512` and `Noise_NX1mlkem_MLKEM1024+P521_AESGCM_SHA512`.

