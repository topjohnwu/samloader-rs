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

//! Discovery of Samsung devices: which connected USB devices to talk to in
//! each mode, and waiting for and pairing with them.

use crate::error::TransportError;
use crate::usb::{UsbBackend, UsbBackendOption, UsbTransfer, with_backend};
use std::time::Duration;

const VID_SAMSUNG: u16 = 0x04E8;
const PID_GALAXY_S: u16 = 0x6601;
const PID_GALAXY_S2: u16 = 0x685D;
const PID_DROID_CHARGE: u16 = 0x68C3;

/// VID/PID pairs that Samsung devices enumerate with in Download Mode.
const DOWNLOAD_MODE_DEVICES: &[(u16, u16)] = &[
    (VID_SAMSUNG, PID_GALAXY_S),
    (VID_SAMSUNG, PID_GALAXY_S2),
    (VID_SAMSUNG, PID_DROID_CHARGE),
];

/// The mode a Samsung device is in, as identified by its USB VID/PID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceMode {
    /// Download Mode, where Odin flashing happens.
    Download,
    /// Normal mode, where the modem interface accepts AT commands.
    Normal,
}

/// Checks native handle access to the first Download Mode device.
///
/// Unlike connecting an Odin session, this does not claim interfaces, detach
/// drivers, reset the device, or send protocol data. Serial handles are opened
/// with the OS driver at 115200 baud. Successful access does not guarantee that
/// the device exposes a usable flashing interface.
///
/// Returns [`TransportError::DeviceNotFound`] if no compatible device is visible.
/// Open failures are wrapped in [`TransportError::DeviceAccess`]; enumeration
/// errors are propagated separately.
#[cfg(not(target_arch = "wasm32"))]
pub async fn probe_device_access(usb_backend: UsbBackendOption) -> Result<(), TransportError> {
    with_backend!(usb_backend, |B| probe_access::<B>().await)
}

#[cfg(not(target_arch = "wasm32"))]
async fn probe_access<B: UsbBackend>() -> Result<(), TransportError> {
    B::check_access(DeviceMode::Download.find::<B>().await?).await
}

impl DeviceMode {
    /// Returns the mode of a Samsung device with the given VID/PID, or `None` if
    /// it is not a Samsung device.
    pub fn of(vid: u16, pid: u16) -> Option<Self> {
        if DOWNLOAD_MODE_DEVICES.contains(&(vid, pid)) {
            Some(DeviceMode::Download)
        } else if vid == VID_SAMSUNG {
            Some(DeviceMode::Normal)
        } else {
            None
        }
    }

    /// Returns whether a device with the given VID/PID is a Samsung device in this mode.
    fn matches(self, vid: u16, pid: u16) -> bool {
        Self::of(vid, pid) == Some(self)
    }

    /// Finds the first connected device in this mode.
    async fn find<B: UsbBackend>(self) -> Result<B::UsbDevice, TransportError> {
        B::find_device(move |vid, pid| self.matches(vid, pid)).await
    }

    /// Opens a connected device in this mode.
    ///
    /// In normal mode, other Samsung USB devices (e.g. portable SSDs) also
    /// match, so devices that do not expose a usable interface are skipped.
    async fn open<B: UsbBackend>(self) -> Result<B, TransportError> {
        match self {
            DeviceMode::Download => B::new(self.find::<B>().await?).await,
            DeviceMode::Normal => {
                match open_first_usable(|vid, pid| self.matches(vid, pid)).await {
                    Err(TransportError::DeviceNotFound) => {
                        Err(TransportError::NormalModeDeviceNotFound)
                    }
                    res => res,
                }
            }
        }
    }

    /// Checks whether a device in this mode is connected, using the selected backend.
    pub(crate) async fn find_with(
        self,
        usb_backend: UsbBackendOption,
    ) -> Result<(), TransportError> {
        with_backend!(usb_backend, |B| self.find::<B>().await.map(drop))
    }

    /// Opens a device in this mode with the selected backend.
    pub(crate) async fn open_with(
        self,
        usb_backend: UsbBackendOption,
    ) -> Result<Box<dyn UsbTransfer>, TransportError> {
        with_backend!(usb_backend, |B| Ok(Box::new(self.open::<B>().await?)))
    }
}

/// Opens the first device matching `predicate` that the backend can initialize.
///
/// Unlike [`UsbBackend::find_device`], which returns only the first match, this
/// moves on to the next match when a device fails to open, e.g. an unrelated
/// device from the same vendor without a usable CDC data interface.
async fn open_first_usable<B, P>(predicate: P) -> Result<B, TransportError>
where
    B: UsbBackend,
    P: Fn(u16, u16) -> bool + Sync,
{
    // Errors that only indicate an unsuitable device are replaced by more
    // meaningful errors (e.g. permission denied) from later candidates.
    let mut error = TransportError::DeviceNotFound;
    let mut skip = 0usize;
    loop {
        // `find_device` returns only the first match, so devices are re-enumerated
        // on every attempt and the first `skip` matches are passed over. This
        // assumes a stable enumeration order; hotplug events between attempts
        // can at worst cause a device to be retried or skipped.
        let mut seen = 0usize;
        let mut id = (0u16, 0u16);
        let device = B::find_device(|vid, pid| {
            if predicate(vid, pid) {
                seen += 1;
                if seen > skip {
                    id = (vid, pid);
                    return true;
                }
            }
            false
        })
        .await;

        let device = match device {
            Ok(device) => device,
            Err(TransportError::DeviceNotFound) => return Err(error),
            Err(e) => return Err(e),
        };

        match B::new(device).await {
            Ok(backend) => return Ok(backend),
            Err(e) => {
                crate::progress::println_verbose(|| {
                    format!("Skipping device {:04X}:{:04X}: {e}", id.0, id.1)
                });
                if matches!(
                    error,
                    TransportError::DeviceNotFound | TransportError::NoUsableInterface
                ) {
                    error = e;
                }
            }
        }
        skip += 1;
    }
}

async fn poll_device<T, F, Fut>(wait: bool, mut f: F) -> Result<T, TransportError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, TransportError>>,
{
    let mut waiting = false;
    loop {
        match f().await {
            Ok(val) => return Ok(val),
            Err(TransportError::DeviceNotFound) if wait => {
                if !waiting {
                    crate::progress::on_event(crate::progress::FlashEvent::WaitingForDevice);
                    waiting = true;
                }
                crate::compat::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Opens and initializes the requested USB/VCOM backend interface in Download Mode.
pub(crate) async fn open_download_backend(
    usb_backend: UsbBackendOption,
    wait: bool,
) -> Result<Box<dyn UsbTransfer>, TransportError> {
    poll_device(wait, || DeviceMode::Download.open_with(usb_backend)).await
}

/// Checks whether a compatible Samsung device in Download Mode is connected.
///
/// Returns `Ok(false)` when no matching device is found (`wait == false`);
/// backend setup or device access errors are propagated as `Err`.
pub async fn detect_device(
    usb_backend: UsbBackendOption,
    wait: bool,
) -> Result<bool, TransportError> {
    match poll_device(wait, || DeviceMode::Download.find_with(usb_backend)).await {
        Ok(()) => Ok(true),
        Err(TransportError::DeviceNotFound) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Prompts the browser's device or serial port picker for a Samsung device in `mode`.
#[cfg(target_arch = "wasm32")]
pub async fn request_device(
    usb_backend: UsbBackendOption,
    mode: DeviceMode,
) -> Result<(), TransportError> {
    match usb_backend {
        #[cfg(feature = "nusb")]
        UsbBackendOption::Nusb => {
            let selectors: Vec<::nusb::DeviceSelector> = match mode {
                DeviceMode::Download => DOWNLOAD_MODE_DEVICES
                    .iter()
                    .map(|&(vid, pid)| ::nusb::DeviceSelector::all().with_vid_pid(vid, pid))
                    .collect(),
                // WebUSB matches the class code against both the device class and
                // its interface classes, so this matches the modem interface.
                DeviceMode::Normal => vec![
                    ::nusb::DeviceSelector::all()
                        .with_vid(VID_SAMSUNG)
                        .with_class(crate::usb::USB_CLASS_CDC_DATA),
                ],
            };

            ::nusb::request_device(&selectors)
                .await
                .map_err(|e| TransportError::DeviceAccess(Box::new(e)))?
                .ok_or(TransportError::DeviceNotFound)?;
            Ok(())
        }
        #[cfg(feature = "serialport")]
        UsbBackendOption::Vcom => match mode {
            DeviceMode::Download => {
                let filters: Vec<_> = DOWNLOAD_MODE_DEVICES
                    .iter()
                    .map(|&(vid, pid)| (vid, Some(pid)))
                    .collect();
                crate::usb::request_port(&filters).await
            }
            // Web Serial cannot filter by interface class, so this matches any
            // Samsung serial port. Ports of devices already in Download Mode are
            // skipped when opening a device in normal mode.
            DeviceMode::Normal => crate::usb::request_port(&[(VID_SAMSUNG, None)]).await,
        },
        #[cfg(feature = "mock")]
        UsbBackendOption::Mock => {
            let _ = mode;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::MaybeSend;
    use std::cell::RefCell;

    const PID_NORMAL: u16 = 0x6860;
    const PID_PORTABLE_SSD: u16 = 0x61F5;

    #[test]
    fn test_device_mode_of() {
        for pid in [PID_GALAXY_S, PID_GALAXY_S2, PID_DROID_CHARGE] {
            assert_eq!(DeviceMode::of(VID_SAMSUNG, pid), Some(DeviceMode::Download));
        }
        assert_eq!(
            DeviceMode::of(VID_SAMSUNG, PID_NORMAL),
            Some(DeviceMode::Normal)
        );
        assert_eq!(DeviceMode::of(0x18D1, PID_GALAXY_S2), None);
    }

    #[derive(Clone, Copy)]
    enum Open {
        Ok,
        NoInterface,
        ClaimFailed,
    }

    type FakeDevice = (u16, u16, Open);

    thread_local! {
        static DEVICES: RefCell<Vec<FakeDevice>> = const { RefCell::new(Vec::new()) };
        static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        static FAIL_ENUMERATION: RefCell<bool> = const { RefCell::new(false) };
    }

    struct FakeBackend {
        pid: u16,
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    impl UsbTransfer for FakeBackend {
        async fn reset(&mut self) {
            CALLS.with_borrow_mut(|calls| calls.push("reset"));
        }
        async fn send(&mut self, _data: &[u8], _timeout: Duration) -> Result<(), TransportError> {
            CALLS.with_borrow_mut(|calls| calls.push("send"));
            Ok(())
        }
        async fn receive(
            &mut self,
            _data: &mut [u8],
            _timeout: Duration,
        ) -> Result<usize, TransportError> {
            CALLS.with_borrow_mut(|calls| calls.push("receive"));
            Ok(0)
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    impl UsbBackend for FakeBackend {
        type UsbDevice = FakeDevice;

        #[cfg(not(target_arch = "wasm32"))]
        async fn check_access(device: Self::UsbDevice) -> Result<(), TransportError> {
            CALLS.with_borrow_mut(|calls| calls.push("check_access"));
            match device.2 {
                Open::Ok => Ok(()),
                _ => Err(TransportError::DeviceAccess(Box::new(
                    std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                ))),
            }
        }

        async fn new(device: Self::UsbDevice) -> Result<Self, TransportError> {
            CALLS.with_borrow_mut(|calls| calls.push("new"));
            match device.2 {
                Open::Ok => Ok(Self { pid: device.1 }),
                Open::NoInterface => Err(TransportError::NoUsableInterface),
                Open::ClaimFailed => Err(TransportError::Setup(
                    "Failed to claim USB interface".into(),
                    Box::new(std::io::Error::other("busy")),
                )),
            }
        }

        async fn find_device<'a, F>(mut predicate: F) -> Result<Self::UsbDevice, TransportError>
        where
            F: FnMut(u16, u16) -> bool + MaybeSend + 'a,
        {
            CALLS.with_borrow_mut(|calls| calls.push("find"));
            if FAIL_ENUMERATION.with_borrow(|fail| *fail) {
                return Err(TransportError::Backend(Box::new(std::io::Error::other(
                    "enumeration failed",
                ))));
            }
            DEVICES
                .with_borrow(|d| d.iter().copied().find(|&(vid, pid, _)| predicate(vid, pid)))
                .ok_or(TransportError::DeviceNotFound)
        }
    }

    fn open_normal_mode(devices: &[FakeDevice]) -> Result<FakeBackend, TransportError> {
        DEVICES.set(devices.to_vec());
        futures::executor::block_on(DeviceMode::Normal.open())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_probe_only_finds_and_checks_access() {
        DEVICES.set(vec![
            (VID_SAMSUNG, PID_NORMAL, Open::ClaimFailed),
            (0x18D1, PID_GALAXY_S2, Open::ClaimFailed),
            (VID_SAMSUNG, PID_GALAXY_S2, Open::Ok),
        ]);
        CALLS.set(Vec::new());
        futures::executor::block_on(probe_access::<FakeBackend>()).unwrap();
        assert_eq!(CALLS.take(), ["find", "check_access"]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_probe_not_found_does_not_open() {
        DEVICES.set(vec![(VID_SAMSUNG, PID_NORMAL, Open::Ok)]);
        CALLS.set(Vec::new());
        let result = futures::executor::block_on(probe_access::<FakeBackend>());
        assert!(matches!(result, Err(TransportError::DeviceNotFound)));
        assert_eq!(CALLS.take(), ["find"]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_probe_access_error_is_preserved() {
        DEVICES.set(vec![(VID_SAMSUNG, PID_GALAXY_S2, Open::ClaimFailed)]);
        CALLS.set(Vec::new());
        let result = futures::executor::block_on(probe_access::<FakeBackend>());
        assert!(matches!(result, Err(TransportError::DeviceAccess(_))));
        assert_eq!(CALLS.take(), ["find", "check_access"]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_probe_enumeration_error_is_not_missing_device() {
        CALLS.set(Vec::new());
        FAIL_ENUMERATION.set(true);
        let result = futures::executor::block_on(probe_access::<FakeBackend>());
        FAIL_ENUMERATION.set(false);
        assert!(matches!(result, Err(TransportError::Backend(_))));
        assert_eq!(CALLS.take(), ["find"]);
    }

    #[test]
    fn test_normal_mode_skips_download_mode_and_unusable_devices() {
        let backend = open_normal_mode(&[
            (VID_SAMSUNG, PID_GALAXY_S2, Open::Ok),
            (VID_SAMSUNG, PID_PORTABLE_SSD, Open::NoInterface),
            (0x18D1, 0x4EE7, Open::Ok),
            (VID_SAMSUNG, PID_NORMAL, Open::Ok),
        ])
        .unwrap();
        assert_eq!(backend.pid, PID_NORMAL);
    }

    #[test]
    fn test_normal_mode_tries_devices_sharing_vid_pid() {
        let backend = open_normal_mode(&[
            (VID_SAMSUNG, PID_NORMAL, Open::NoInterface),
            (VID_SAMSUNG, PID_NORMAL, Open::Ok),
        ])
        .unwrap();
        assert_eq!(backend.pid, PID_NORMAL);
    }

    #[test]
    fn test_normal_mode_not_found() {
        let res = open_normal_mode(&[(VID_SAMSUNG, PID_GALAXY_S2, Open::Ok)]);
        assert!(matches!(res, Err(TransportError::NormalModeDeviceNotFound)));
    }

    #[test]
    fn test_normal_mode_prefers_meaningful_error() {
        let res = open_normal_mode(&[
            (VID_SAMSUNG, PID_NORMAL, Open::ClaimFailed),
            (VID_SAMSUNG, PID_PORTABLE_SSD, Open::NoInterface),
        ]);
        assert!(matches!(res, Err(TransportError::Setup(..))));

        let res = open_normal_mode(&[(VID_SAMSUNG, PID_PORTABLE_SSD, Open::NoInterface)]);
        assert!(matches!(res, Err(TransportError::NoUsableInterface)));
    }
}
