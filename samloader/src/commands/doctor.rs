// Copyright 2026 John "topjohnwu" Wu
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

use super::AlreadyReported;
use crate::cli::DoctorArgs;
use samloader_odin::usb::{TransportError, UsbBackendOption, probe_device_access};
use serde_json::{Value, json};
use std::error::Error;
use std::fmt::Write as _;
use std::io::Write as _;

const SCOPE: &str = "Checks the first visible Download Mode device by opening and closing its handle. \
    No interface claims, driver changes, resets, Odin commands, flashing, or rebooting are performed. \
    Serial ports are opened through the OS driver at 115200 baud, which may apply serial line settings. \
    Successful handle access does not guarantee a usable flashing interface.";

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Ok,
    DeviceNotFound,
    PermissionDenied,
    DeviceAccessError,
    BackendError,
}

impl Status {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::DeviceNotFound => "device_not_found",
            Self::PermissionDenied => "permission_denied",
            Self::DeviceAccessError => "device_access_error",
            Self::BackendError => "backend_error",
        }
    }
}

struct Report {
    os: &'static str,
    backend: &'static str,
    status: Status,
    detected: Option<bool>,
    access: Option<bool>,
    error: Option<String>,
    suggestions: Vec<&'static str>,
}

fn permission_denied(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if let Some(io) = error.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::PermissionDenied
        {
            return true;
        }
        match error.source() {
            Some(source) => error = source,
            None => return false,
        }
    }
}

impl Report {
    fn new(
        backend: UsbBackendOption,
        os: &'static str,
        result: Result<(), TransportError>,
    ) -> Self {
        let (status, detected, access) = match &result {
            Ok(()) => (Status::Ok, Some(true), Some(true)),
            Err(TransportError::DeviceNotFound) => (Status::DeviceNotFound, Some(false), None),
            Err(TransportError::DeviceAccess(error)) => (
                if permission_denied(error.as_ref()) {
                    Status::PermissionDenied
                } else {
                    Status::DeviceAccessError
                },
                Some(true),
                Some(false),
            ),
            Err(_) => (Status::BackendError, None, None),
        };
        let mut suggestions = Vec::new();
        if status != Status::Ok {
            if status == Status::DeviceNotFound {
                suggestions.push(
                    "Put the phone in Download Mode, connect it directly, and check the USB data cable.",
                );
            }
            suggestions
                .push("Close Odin, Smart Switch, and other programs that may hold the device.");
            match os {
                "windows" if backend.as_str() == "vcom" => suggestions.push(
                    "Check Device Manager for a Samsung USB serial port and verify the Samsung USB drivers.",
                ),
                "windows" => suggestions.push(
                    "Check the selected backend's driver in Device Manager. Prefer --usb-backend vcom \
                     with Samsung drivers when available; do not replace drivers automatically.",
                ),
                "linux" => suggestions.push(
                    "Check USB or serial device permissions and udev rules. Review `sudo samloader fix-usb` \
                     for USB access; serial ports may also require membership in the port's owning group.",
                ),
                "macos" => suggestions.push(
                    "Check macOS USB accessory approval and close applications using the USB or serial device.",
                ),
                _ => suggestions.push("Check the operating system's USB or serial device access settings."),
            }
        }
        Self {
            os,
            backend: backend.as_str(),
            status,
            detected,
            access,
            error: result.err().map(|e| e.to_string()),
            suggestions,
        }
    }

    fn healthy(&self) -> bool {
        self.status == Status::Ok
    }

    fn json(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "os": self.os,
            "arch": std::env::consts::ARCH,
            "backend": self.backend,
            "enabled_backends": UsbBackendOption::ALL.iter().map(|b| b.as_str()).collect::<Vec<_>>(),
            "status": self.status.as_str(),
            "device_detected": self.detected,
            "device_accessible": self.access,
            "error": self.error,
            "suggestions": self.suggestions,
            "scope": SCOPE,
        })
    }

    fn text(&self) -> String {
        fn outcome(value: Option<bool>) -> &'static str {
            match value {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown / not checked",
            }
        }
        let enabled = UsbBackendOption::ALL
            .iter()
            .map(|b| b.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = format!(
            "samloader {} doctor\nOS: {} ({})\nBackend: {} (enabled: {})\n\
             Status: {}\nDownload Mode device detected: {}\nHandle accessible: {}\n",
            env!("CARGO_PKG_VERSION"),
            self.os,
            std::env::consts::ARCH,
            self.backend,
            enabled,
            self.status.as_str(),
            outcome(self.detected),
            outcome(self.access),
        );
        if let Some(error) = &self.error {
            let _ = writeln!(out, "Error: {error}");
        }
        for suggestion in &self.suggestions {
            let _ = writeln!(out, "Suggestion: {suggestion}");
        }
        let _ = writeln!(out, "\n{SCOPE}");
        out
    }
}

pub(crate) async fn run(args: DoctorArgs, backend: UsbBackendOption) -> Result<(), Box<dyn Error>> {
    let report = Report::new(
        backend,
        std::env::consts::OS,
        probe_device_access(backend).await,
    );
    let mut stdout = std::io::stdout().lock();
    if args.json {
        writeln!(stdout, "{}", report.json())?;
    } else {
        write!(stdout, "{}", report.text())?;
    }
    stdout.flush()?;
    if report.healthy() {
        Ok(())
    } else {
        Err(Box::new(AlreadyReported))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error as IoError, ErrorKind};

    fn report(result: Result<(), TransportError>) -> Report {
        Report::new(UsbBackendOption::ALL[0], "windows", result)
    }

    #[test]
    fn success_report_includes_environment_and_scope() {
        let report = report(Ok(()));
        assert!(report.healthy());
        let json = report.json();
        assert_eq!(json["status"], "ok");
        assert_eq!(json["device_detected"], true);
        assert_eq!(json["device_accessible"], true);
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(json["arch"], std::env::consts::ARCH);
        assert!(json["error"].is_null());
        assert_eq!(json["suggestions"], json!([]));
        let text = report.text();
        assert!(text.contains("Handle accessible: yes"));
        assert!(text.contains(SCOPE));
    }

    #[test]
    fn missing_device_does_not_claim_access_was_checked() {
        let report = report(Err(TransportError::DeviceNotFound));
        assert!(!report.healthy());
        assert_eq!(report.status, Status::DeviceNotFound);
        assert_eq!(report.detected, Some(false));
        assert_eq!(report.access, None);
        assert!(report.json()["device_accessible"].is_null());
        assert!(report.text().contains("Download Mode"));
    }

    #[test]
    fn access_errors_are_distinct_from_enumeration_errors() {
        let denied = report(Err(TransportError::DeviceAccess(Box::new(IoError::from(
            ErrorKind::PermissionDenied,
        )))));
        assert_eq!(denied.status, Status::PermissionDenied);
        assert_eq!(denied.detected, Some(true));
        assert_eq!(denied.access, Some(false));
        let busy = report(Err(TransportError::DeviceAccess(Box::new(IoError::other(
            "device busy",
        )))));
        assert_eq!(busy.status, Status::DeviceAccessError);
        let enumeration = report(Err(TransportError::Backend(Box::new(IoError::other(
            "enumeration failed",
        )))));
        assert_eq!(enumeration.status, Status::BackendError);
        assert_eq!(enumeration.detected, None);
        assert_eq!(enumeration.access, None);
        assert!(enumeration.json()["device_detected"].is_null());
    }

    #[test]
    fn platform_guidance_is_actionable() {
        for (os, expected) in [
            ("windows", "driver"),
            ("linux", "udev"),
            ("macos", "accessory"),
            ("other", "access settings"),
        ] {
            let report = Report::new(
                UsbBackendOption::ALL[0],
                os,
                Err(TransportError::DeviceNotFound),
            );
            assert!(report.text().contains(expected), "{os}");
        }
        #[cfg(feature = "serialport")]
        {
            let report = Report::new(
                UsbBackendOption::Vcom,
                "windows",
                Err(TransportError::DeviceNotFound),
            );
            assert!(report.text().contains("Samsung USB drivers"));
        }
    }

    #[test]
    fn json_round_trips_error_details_without_stdout_noise() {
        let message = "driver \"missing\"\\path\n\t\u{1}日本語";
        let report = report(Err(TransportError::DeviceAccess(Box::new(IoError::other(
            message,
        )))));
        let encoded = report.json().to_string();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            parsed["error"],
            format!("Failed to access device: {message}")
        );
        assert_eq!(parsed["status"], "device_access_error");
        assert!(!encoded.contains('\n'));
        assert!(!report.healthy());
    }
}
