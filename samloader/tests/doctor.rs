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

#![cfg(feature = "mock")]

use serde_json::Value;
use std::process::Command;

#[test]
fn doctor_json_is_a_single_report_even_with_verbose_enabled() {
    let output = Command::new(env!("CARGO_BIN_EXE_samloader"))
        .args(["doctor", "--json", "--usb-backend", "mock", "--verbose"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "ok");
    assert_eq!(report["backend"], "mock");
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["os"], std::env::consts::OS);
    assert_eq!(report["device_detected"], true);
    assert_eq!(report["device_accessible"], true);
    assert!(
        report["enabled_backends"]
            .as_array()
            .unwrap()
            .contains(&Value::from("mock"))
    );
}

#[test]
fn doctor_text_and_help_work_without_hardware() {
    let output = Command::new(env!("CARGO_BIN_EXE_samloader"))
        .args(["--usb-backend", "mock", "doctor"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Status: ok"));
    assert!(text.contains("Backend: mock"));
    assert!(text.contains("No interface claims"));
    let help = Command::new(env!("CARGO_BIN_EXE_samloader"))
        .args(["doctor", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("--json"));
}
