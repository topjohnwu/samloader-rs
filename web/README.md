# samloader-web

Browser-based Samsung firmware downloader and Odin flasher powered by [`samloader-fus`](../fus) and [`samloader-odin`](../odin) compiled to WebAssembly.

**Live Web App:** [https://topjohnwu.github.io/samloader-rs/](https://topjohnwu.github.io/samloader-rs/)

## Browser Compatibility

| Environment | Local Flashing | Samsung Server (Download & Flash) |
| --- | --- | --- |
| Desktop Chromium (Chrome, Edge, Brave, Opera) | WebUSB / Web Serial | Supported (via Tampermonkey) |
| Desktop Firefox 151+ | Web Serial | Supported (via Tampermonkey + OPFS) |
| Extension-capable Android Chromium (e.g. Edge) | WebUSB / Web Serial | Supported (via Tampermonkey) |
| Firefox for Android | Not supported (no WebUSB or Web Serial) | Download-only (via Tampermonkey + OPFS) |
| [Android App](https://topjohnwu.github.io/samloader-rs/samloader.apk) (`android/`) | Native (`UsbManager`) | Built-in (no Tampermonkey needed) |
| Android Chrome | WebUSB / Web Serial | Not supported |
| Safari / iOS | Not supported | Not supported |

## FUS Bridge Userscript

Samsung FUS blocks cross-origin browser requests (CORS). To access Samsung servers directly from a browser without a proxy, **Samsung Server** mode uses [`samloader-fus-bridge.user.js`](site/samloader-fus-bridge.user.js), restricted to allowlisted Samsung endpoints:

1. Install **Tampermonkey** (on Chrome MV3, enable **Allow User Scripts** / Developer Mode for the extension).
2. Click **Install Script** in the web UI banner.
3. Click **Reload Page** to connect.

### Download server

The web app and Android app share the **Download server** selector. **Global** (default) and **Mainland China** pin the FUS service and HTTPS download server without an IP lookup. **Auto (by IP)** asks Samsung's gateway to select a service. If the lookup fails or takes longer than four seconds, a note below the selector explains that the app is using Global. Auto stays selected for the next lookup. Only automatically selected China sessions retry setup once on Global. Transfers stay on one server. The firmware region is still set by **Region / CSC**.

The selector is enabled only when the helper script or Android bridge advertises regional FUS support. Otherwise, the app continues to use the original global service, even if a different preference was saved.

## Building & Running Locally

Ensure the WebAssembly target is installed:

```bash
rustup target add wasm32-unknown-unknown
```

Build the WASM bundle into `web/site/pkg/` from the repository root:

```bash
cargo xtask build-web                    # release build
cargo xtask build-web --dev              # debug build
cargo xtask build-web -- --features mock # include Mock Device backend for UI testing
```

Serve `web/site/` over any local static HTTP server and open `http://localhost:8000` (WebUSB, Web Serial, and OPFS require a Secure Context such as `https://` or `http://localhost`):

```bash
python3 -m http.server -d web/site 8000
```

## Deploying

Production builds deploy automatically to GitHub Pages via [`.github/workflows/pages.yml`](../.github/workflows/pages.yml). To stage a self-contained static bundle (including a stamped offline Service Worker cache) for any HTTPS static host:

```bash
cargo xtask build-web --dist dist
```

## License

Licensed under the **Apache License, Version 2.0**. Bundled fonts in `web/site/fonts/` (DM Sans, Roboto, Roboto Mono) are licensed under the SIL Open Font License, Version 1.1.
