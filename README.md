# samloader

An all-in-one Samsung firmware download and flash tool.

```
Usage: samloader [OPTIONS] <COMMAND>

Commands:
  download         Download firmware
  check-update     Check available versions
  detect           Indicates whether or not a download mode device can be detected
  doctor           Diagnose device visibility and handle access without flashing or rebooting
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

## Features

- Combines firmware downloading, verification, and Odin flashing into a single cross-platform utility for Linux, macOS, and Windows.
- Downloads firmware over multiple parallel connections (default: 8) with resumable checkpoints, on-the-fly decryption, and selective component extraction (`--select bl,ap,cp,home_csc,...`) without downloading or storing the entire encrypted archive first.
- Processes official `.tar` / `.tar.md5` firmware packages in-memory with MD5 verification and transmits raw LZ4-compressed images directly to supported devices to minimize disk I/O and USB transfer time.
- Supports advanced Odin flashing operations including raw/auto-matched partition images, partition skipping (`--skip`), AVB `vbmeta` flag patching (`--disable-verity`, `--disable-verification`), PIT dumping/flashing, NAND erase, and CSC/sales code updates (`--csc-code`).
- Queries Download Mode device diagnostics (`detect`, including `odin4 -i`-compatible `--json` output) and reboots normal-mode devices into Download Mode over AT (`reboot-download`).

## Troubleshoot device access

Run `samloader doctor` to check Download Mode device visibility and handle access
using the selected USB backend. Use `samloader doctor --json` for a machine-readable
report, or `samloader doctor --usb-backend vcom` to select a different enabled backend.
The report includes the CLI version, OS/architecture, enabled and selected backends,
diagnostic status, error details, and platform-specific troubleshooting suggestions.

Exit status is **0** when a device handle can be opened and **1** when no device is
visible or a backend/access check fails. JSON output is a single object on stdout,
including on diagnostic failure. Its `status` is one of `ok`, `device_not_found`,
`permission_denied`, `device_access_error`, or `backend_error`. The
`device_detected` and `device_accessible` fields are `null` when the respective
result is unknown or the check was not performed.

Doctor checks the **first** matching device and opens/closes its handle without
claiming interfaces, detaching drivers, resetting, sending Odin commands, flashing,
or rebooting. Serial handles use the OS driver at 115200 baud; opening a port may
apply the driver's serial line settings. It does not install drivers or change
permissions. A successful handle check does not guarantee a usable flashing
interface, and a missing device can also indicate an incompatible driver/backend.
On Windows, the default backend is `vcom` when available.

## Web App

You can also use `samloader` directly in your browser at **[https://topjohnwu.github.io/samloader-rs/](https://topjohnwu.github.io/samloader-rs/)** without installing anything locally, or install it as an offline-capable PWA. It runs via WebAssembly with WebUSB and Web Serial (`vcom`) across desktop Chromium, Android Chrome, and Desktop Firefox 151+ for local flashing, plus optional Samsung FUS firmware lookup, download, and **Download & Flash** via a Tampermonkey userscript on desktop Chromium and extension-capable Android browsers (such as Edge for Android). See [web/README.md](web/README.md) for full details and browser compatibility.

## Install

If you have a working Rust toolchain installed, you can install with:

```bash
cargo install samloader
```

Prebuilt executables for Linux, macOS, and Windows are also available in the [latest GitHub release](https://github.com/topjohnwu/samloader-rs/releases/latest).

## License & Acknowledgements

This project is licensed under the **Apache License, Version 2.0**.

`samloader` is built on top of and inspired by several incredible open-source projects:

- **Heimdall (Firmware Flashing):**
  The core flashing functionality is a derivative work of [~grimler/Heimdall](https://git.sr.ht/~grimler/Heimdall). This implementation began as a precise 1-to-1 conversion of the original C++ project into safe and idiomatic Rust. The original code is licensed under the **MIT License** (preserved in this repository), and copyright headers are preserved in the relevant source files.

- **Firmware Downloading / FUS:**
  The firmware downloading and decryption implementation was inspired from multiple places, including [samloader](https://github.com/samloader/samloader), [samfirm.js](https://github.com/jesec/samfirm.js/), [Bifrost](https://github.com/zacharee/Bifrost), and [asgard](https://github.com/ducthoe/asgard).
