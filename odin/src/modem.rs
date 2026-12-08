// Copyright 2026 John "topjohnwu" Wu
// Copyright 2010-2017 Benjamin Dobell, Glass Echidna
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The modem interface that Samsung devices expose in normal mode, which
//! accepts AT commands. This is a separate protocol from Odin, used to reboot
//! a device into Download Mode.

use crate::error::TransportError;
use crate::usb::{DeviceMode, UsbBackendOption};
use std::time::Duration;

/// The outcome of [`reboot_download`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadModeReboot {
    /// The reboot command was sent to a device in normal mode.
    Sent,
    /// No device in normal mode could be opened, but a device is already in
    /// Download Mode, so nothing was sent.
    AlreadyInDownloadMode,
}

/// Triggers a reboot of the connected Samsung device into Download Mode via the
/// specified backend protocol.
///
/// The AT command is sent to the first Samsung device not already in Download
/// Mode that exposes a usable interface; unrelated Samsung USB devices are
/// skipped. If no such device can be opened but one is already in Download
/// Mode, this is a no-op that returns [`DownloadModeReboot::AlreadyInDownloadMode`].
///
/// On WASM, the device must first be paired with
/// `usb::request_device(backend, DeviceMode::Normal)`.
pub async fn reboot_download(
    usb_backend: UsbBackendOption,
) -> Result<DownloadModeReboot, TransportError> {
    let mut backend = match DeviceMode::Normal.open_with(usb_backend).await {
        Ok(backend) => backend,
        Err(e) => {
            // The error may come from an unrelated device of the same vendor,
            // so check for a device already in Download Mode before reporting it.
            if DeviceMode::Download.find_with(usb_backend).await.is_ok() {
                if !matches!(e, TransportError::NormalModeDeviceNotFound) {
                    crate::progress::println_verbose(|| format!("Ignoring error: {e}"));
                }
                return Ok(DownloadModeReboot::AlreadyInDownloadMode);
            }
            return Err(e);
        }
    };

    let cmd: &[u8] = b"AT+SUDDLMOD=0,0\r";

    backend.send(cmd, Duration::from_secs(1)).await?;
    Ok(DownloadModeReboot::Sent)
}
