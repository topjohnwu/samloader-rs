# Web App Instructions (`web/`)

## Building & Linting

- Rebuild WASM bindings into `web/site/pkg/` after editing `web/src/` or any workspace crate `samloader-web` depends on (`fus/`, `odin/`, `pit/`):
  ```bash
  cargo xtask build-web
  # Include the Mock Device backend when testing flashing without physical hardware:
  cargo xtask build-web -- --features mock
  ```
- Lint WASM code with:
  ```bash
  cargo clippy -p samloader-web --target wasm32-unknown-unknown -- -D warnings
  ```
- Keep `web/site/samloader-fus-bridge.user.js` targeting **Tampermonkey** (`@sandbox raw`, `GM.xmlHttpRequest`, `unsafeWindow`) and keep `@match` restricted strictly to `https://topjohnwu.github.io/samloader-rs/*` (do not add `localhost` or `127.0.0.1` to the published script).

## JavaScript Syntax, Unit Tests & Benchmarks

`web/` uses Node.js built-ins (`node --check`, `node:test`) with no npm dependencies. Test files live in `web/tests/` (excluded from `dist/` staging by `xtask`).

- **Syntax check** all JS files:
  ```bash
  for f in web/site/*.js web/site/app/*.js web/site/ui/*.js web/site/workers/*.js web/tests/*.mjs; do node --check "$f" || exit 1; done
  ```
- **Run unit tests** (userscript allowlist, direct main-thread transport, worker `MessagePort` credit-based backpressure, coalescing, abort/401 handling, and buffer helpers):
  ```bash
  node --test web/tests/*.test.mjs
  ```
- **Run bridge throughput benchmark** (64 MiB streaming across `openBridgePort()` + `createFusHttpTransport()` at 32 / 64 / 512 KiB upstream chunks):
  ```bash
  node web/tests/bench_bridge.mjs
  ```

## Testing Locally With Tampermonkey

Because `samloader-fus-bridge.user.js` only declares `@match https://topjohnwu.github.io/samloader-rs/*`, serving `web/site/` locally (e.g., `python3 -m http.server -d web/site 8000`) will not connect the userscript by default:

1. Install or update the script from `http://localhost:8000/samloader-fus-bridge.user.js` (or the live GitHub Pages URL).
2. In Tampermonkey's dashboard, open **samloader-rs FUS Bridge** → **Settings** → **Includes/Excludes** → **User matches** → **Add...** and add `http://localhost/*` (and/or `http://127.0.0.1/*`).
   - Standard `@match` patterns without a port match any port on that host.
   - **User matches** persist across normal script updates, but Tampermonkey's **Reinstall** resets per-script settings, so re-add `http://localhost/*` after reinstalling.

When automating Tampermonkey setup through MCP browser tools:
- **Chrome (`chrome-devtools` MCP):** Open `chrome-extension://dhdgffkkebhmkfjojejmpbldmpobfkfo/options.html#nav=dashboard` (or the `ask.html` install tab) directly and interact via `take_snapshot`, `click`, and `handle_dialog` (accepting the `Enter new rule` prompt with `http://localhost/*`).
- **Firefox (`firefox` MCP):** Standard `select_page` / DOM tools reject `moz-extension://` browsing contexts. With `@mozilla/firefox-mcp-moz` (`--tool-preset mozilla` and `--env MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1`), look up Tampermonkey's UUID via `list_extensions` and use `send_bidi_command` (`browsingContext.getTree`, `browsingContext.create`, `browsingContext.navigate`, `script.callFunction`) to drive `moz-extension://<uuid>/ask.html` and `options.html#nav=dashboard` (stub `window.prompt` around clicking **User matches → Add...**).

## Local CORS Relay Proxy (Browser Testing Without Tampermonkey)

When testing live Samsung FUS lookup, inspection, or downloads in a browser environment where Tampermonkey cannot be installed (e.g., automated or sandboxed browsers), start the local relay server:

```bash
python3 web/tests/dev_fus_relay.py 8088
```

Then open **`http://127.0.0.1:8088/`** (use `127.0.0.1` or `localhost` so the browser treats the tab as a Secure Context for OPFS `SyncAccessHandle`, WebUSB, and Web Serial).

What `dev_fus_relay.py` does:
- Serves `web/site/` statically with `Cache-Control: no-store` and proper `.wasm`/`.js` MIME types.
- Injects a `window.GM = { xmlHttpRequest }` shim and `<script src="/samloader-fus-bridge.user.js"></script>` into `index.html` in memory so the real userscript, `site/app/fus_bridge.js`, workers, and WASM run unmodified.
- Relays `POST /__fus_relay` to Samsung's 3 allowlisted FUS hosts with a per-host cookie jar and `64 KiB` streaming responses.
