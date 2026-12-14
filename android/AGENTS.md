# Android Container Instructions (`android/`)

Ultra-thin Android WebView container (`com.topjohnwu.samloader`) for `samloader-web`.

## Building

From `android/`:

```bash
# Debug APK (supports --es url override, WebView debugging, and loopback cleartext)
./gradlew assembleDebug

# R8-minified Release APK (locked strictly to https://topjohnwu.github.io/samloader-rs/)
./gradlew assembleRelease
```

Outputs:
- `android/app/build/outputs/apk/debug/app-debug.apk`
- `android/app/build/outputs/apk/release/app-release.apk` (signed with `android/signing.properties`, or debug keystore if absent)

To publish a new signed APK to the website, copy `android/app/build/outputs/apk/release/app-release.apk` to `web/site/samloader.apk`.

## Testing Locally on an Android Emulator (or Device) via `adb reverse`

1. **Build `samloader-web`** (include `--features mock` to test end-to-end Download & Flash without a physical Samsung device):
   ```bash
   cargo xtask build-web -- --features mock
   ```
   > Remember to rebuild without `--features mock` (`cargo xtask build-web`) before committing or deploying.

2. **Serve `web/site/` with a plain static HTTP server** (do **not** use `web/tests/dev_fus_relay.py` — the APK provides its own native `FusRelay`):
   ```bash
   python3 -m http.server -d web/site 8088 --bind 127.0.0.1
   ```

3. **Start an Android Emulator** (create an AVD once if none exists):
   ```bash
   android emulator list
   # If needed:
   # android emulator create --name samloader-test --image "system-images/android-37.0/google_apis/arm64-v8a"
   android emulator start samloader-test
   ```

4. **Forward the local web server into the emulator and launch the debug APK**:
   ```bash
   adb reverse tcp:8088 tcp:8088
   adb install -r android/app/build/outputs/apk/debug/app-debug.apk
   adb shell am start -n com.topjohnwu.samloader/.MainActivity --es url http://127.0.0.1:8088/
   ```
   The debug build allows `http://127.0.0.1` / `http://localhost` (Secure Context for OPFS, Service Worker, and WASM) via `src/debug/res/xml/network_security_config.xml` and debug `allowedOrigins`.

5. **Inspect logs and WebView DevTools**:
   ```bash
   adb logcat -s SamloaderWeb:* chromium:*
   ```
   Debug builds enable `WebView.setWebContentsDebuggingEnabled(true)`, so Chrome DevTools (`chrome://inspect`) can attach directly to the WebView.

## Verification Checklist

- **Startup & Bridge Detection**: Verify WASM initializes, `canFlash=true` & `canDownload=true`, no Tampermonkey banner or Helper Script badge is shown, and `sw.js` registers.
- **Samsung Server Lookup & Inspect**: Query a model/region (e.g. `SM-S931U1` / `XAA`) to verify live HTTPS/HTTP `FusRelay` streaming and per-host cookies.
- **Download & Flash (Mock Backend)**: Select **Mock Device (Debug)**, pair a Download Mode device, and run **Download & Flash** on a small component (e.g. `BL`) to verify OPFS staging, `onJsConfirm` wipe dialogs, Odin flashing, and OPFS cache cleanup.
- **Download Only (SAF) & Resume**: Run **Download**, select a folder in Android's SAF picker, verify direct `SafBridge` writes, cancel and resume, and click **Load into Local Flash**.
- **Blob Download (`Save Log` / `Save PIT`)**: Click **Save Log** and confirm Android's `ACTION_CREATE_DOCUMENT` picker saves the `.log` file.
- **Offline PWA Caching**: Stop the local HTTP server, force-stop (`adb shell am force-stop com.topjohnwu.samloader`), and relaunch with `--es url http://127.0.0.1:8088/` — verify the app boots from `sw.js` CacheStorage.
- **Physical USB OTG (Manual)**: Connect a Samsung device via OTG to verify `UsbBridge` pairing, Android USB permission dialog, DVIF query, Dump PIT, AT reboot, and Odin flashing.
