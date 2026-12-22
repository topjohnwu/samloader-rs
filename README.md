# samloader

An all-in-one Samsung firmware download and flash tool.

## Features

- Combines Samsung FUS firmware lookup, downloading, verification, and Odin flashing in a shared Rust core powering the CLI, Web App (WebAssembly), and Android App.
- Downloads firmware over parallel connections with resumable checkpoints, on-the-fly decryption, and selective component extraction (`BL`, `AP`, `CP`, `CSC` / `HOME_CSC`, `USERDATA`) without downloading or storing the entire encrypted archive first.
- Processes official `.tar` / `.tar.md5` firmware packages in-memory with MD5 verification and transmits raw LZ4-compressed images directly to supported devices to minimize disk I/O and USB transfer time.
- Supports advanced Odin flashing operations including raw/auto-matched partition images, AVB `vbmeta` flag patching (disable dm-verity and AVB verification), PIT dumping/flashing, NAND erase, and CSC/sales code updates.
- Queries Download Mode device diagnostics (DVIF) and reboots Normal Mode devices into Download Mode over AT.

## CLI

A native CLI executable is available for Linux, macOS, and Windows.

If you have a working Rust toolchain installed, you can install with:

```bash
cargo install samloader
```

Prebuilt executables are also available in the [latest GitHub release](https://github.com/topjohnwu/samloader-rs/releases/latest).

```
Usage: samloader [OPTIONS] <COMMAND>

Commands:
  download         Download firmware
  check-update     Check available versions
  detect           Indicates whether or not a download mode device can be detected
  dump-pit         Dumps the connected device's PIT file to the specified output file
  print-pit        Prints the contents of a PIT file in a human readable format
  flash            Flashes one or more firmware files to your phone
  verify-md5       Verifies the MD5 checksum of one or more .tar.md5 files
  reboot-download  Boot a connected Samsung device into download mode
  fix-usb          Add udev rules to fix USB device access permissions on Linux
  help             Print this message or the help of the given subcommand(s)

Options:
      --verbose                    Enable verbose output
      --usb-backend <USB_BACKEND>  The USB backend to use [default: nusb] [possible values: nusb, vcom]
  -h, --help                       Print help
  -V, --version                    Print version
```

### Firmware servers

`check-update` and `download` accept `--cdn global` (default), `--cdn cn` (mainland China), or `--cdn auto`. This selects both the FUS service and the HTTPS download server. The CSC (`-r`) still selects the firmware.

```bash
samloader check-update -m SM-S931U1 -r XAA --cdn auto
samloader download -m SM-S931U1 -r XAA --cdn cn
```

Only `--cdn auto` asks [Samsung's gateway](https://neofusgate.samsung.com.cn/api/ipaddr) to choose a server based on your public IP. It sends no device identifiers or firmware details. If the lookup fails or takes longer than four seconds, the CLI uses Global.

If Auto selects mainland China but download setup fails, the CLI retries once on Global with a fresh session and the same firmware version, if already known. Downloads never switch servers mid-transfer.

The [web and Android apps](web/README.md#download-server) offer the same choices under **Samsung Server → Download server** when the installed bridge supports regional servers.

## Web App

Use `samloader` directly in your browser at **[https://topjohnwu.github.io/samloader-rs/](https://topjohnwu.github.io/samloader-rs/)** without installing anything locally, or install it as a PWA for offline use. Powered by WebAssembly, it supports local flashing via WebUSB or Web Serial (`vcom`), and pairing it with a Tampermonkey userscript unlocks Samsung FUS firmware lookup, downloads, and **Download & Flash**.

See [web/README.md](web/README.md) for full details and the browser compatibility matrix.

## Android App

For Android 8.0+ (with Android System WebView 116+), an ultra-thin (~60 KB) WebView wrapper APK is available: **[samloader.apk](https://topjohnwu.github.io/samloader-rs/samloader.apk)**.

It runs the web app with offline Service Worker caching and natively bridges Samsung FUS downloads, USB OTG flashing (`UsbManager`), and Storage Access Framework (SAF) folder access — no Tampermonkey or specific browser required. Because it loads the live web app directly, it automatically picks up updates as soon as the web app is updated without needing to reinstall the APK.

## License & Acknowledgements

This project is licensed under the **Apache License, Version 2.0**.

`samloader` is built on top of and inspired by several incredible open-source projects:

- **Heimdall (Firmware Flashing):**
  The core flashing functionality is a derivative work of [~grimler/Heimdall](https://git.sr.ht/~grimler/Heimdall). This implementation began as a precise 1-to-1 conversion of the original C++ project into safe and idiomatic Rust. The original code is licensed under the **MIT License** (preserved in this repository), and copyright headers are preserved in the relevant source files.

- **Firmware Downloading / FUS:**
  The firmware downloading and decryption implementation was inspired from multiple places, including [samloader](https://github.com/samloader/samloader), [samfirm.js](https://github.com/jesec/samfirm.js/), [Bifrost](https://github.com/zacharee/Bifrost), and [asgard](https://github.com/ducthoe/asgard).
