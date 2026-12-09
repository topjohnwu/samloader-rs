// Copyright 2026 John "topjohnwu" Wu
// Copyright 2021-2024 Henrik Grimler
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

use indicatif::{ProgressBar, ProgressStyle};
use samloader_odin::{FlashEvent, FlashProgress, FlashWarning, SkipReason, set_progress};
use std::sync::Mutex;
use std::time::Duration;

const PROGRESS_TEMPLATE: &str =
    "{msg}\n[{elapsed_precise}] [{bar:40}] {bytes}/{total_bytes} ({bytes_per_sec}) [{eta_precise}]";

/// Initializes and registers the global CLI progress reporter.
pub(crate) fn init(verbose: bool) {
    set_progress(CliProgress::new(verbose));
}

/// Reports library progress and diagnostics on the terminal, drawing a
/// progress bar while a partition is flashed or verified.
pub(crate) struct CliProgress {
    progress_bar: Mutex<Option<ProgressBar>>,
    verbose: bool,
}

impl CliProgress {
    fn new(verbose: bool) -> Self {
        Self {
            progress_bar: Mutex::new(None),
            verbose,
        }
    }

    fn println(&self, msg: &str) {
        if let Some(pb) = &*self.progress_bar.lock().unwrap() {
            pb.println(msg);
        } else {
            println!("{}", msg);
        }
    }
}

impl FlashProgress for CliProgress {
    fn inc(&self, bytes: u64) {
        if let Some(pb) = &*self.progress_bar.lock().unwrap() {
            pb.inc(bytes);
        }
    }

    fn eprintln(&self, msg: &str) {
        match &*self.progress_bar.lock().unwrap() {
            Some(pb) => pb.suspend(|| eprintln!("{}", msg)),
            None => eprintln!("{}", msg),
        }
    }

    fn is_verbose(&self) -> bool {
        self.verbose
    }

    fn on_event(&self, event: FlashEvent<'_>) {
        match event {
            FlashEvent::WaitingForDevice => self.println("Waiting for device..."),
            FlashEvent::HandshakeStart => self.println("Initializing protocol..."),
            FlashEvent::HandshakeEnd => self.println("Protocol initialization successful.\n"),
            FlashEvent::SessionStart => self.println("Beginning session..."),
            FlashEvent::SessionSetup => self.println(
                "\nSome devices may take up to 2 minutes to respond.\nPlease be patient!\n",
            ),
            FlashEvent::SessionReady => self.println("Session begun.\n"),
            FlashEvent::SessionEnd => self.println("Ending session..."),
            FlashEvent::Reboot { download: false } => self.println("Rebooting device..."),
            FlashEvent::Reboot { download: true } => {
                self.println("Rebooting device to Download Mode...")
            }
            FlashEvent::EraseStart => self.println("Erasing storage (USERDATA)..."),
            FlashEvent::EraseEnd { sectors } => self.println(&format!(
                "Storage erased successfully ({} sectors)\n",
                sectors
            )),
            FlashEvent::PitFlashStart => self.println("Flashing PIT"),
            FlashEvent::PitFlashEnd => self.println("PIT flash successful\n"),
            FlashEvent::PitDownloadStart => self.println("Downloading device's PIT file"),
            FlashEvent::SalesCodeSet(code) => {
                self.println(&format!("Setting device sales code to {code}..."))
            }
            FlashEvent::SuperSizeCheckStart => {
                self.println("Checking available super partition size...")
            }
            FlashEvent::PartitionSkipped { name, reason } => match reason {
                SkipReason::NotInDownloadList => {
                    self.println(&format!("Skipping {name} (not in download-list.txt)"))
                }
                SkipReason::NotInPit => self.println(&format!(
                    "Skipping orphan file \"{name}\" (no matching partition in PIT)"
                )),
                SkipReason::Excluded => {
                    self.println(&format!("Skipping {name} (excluded by skip filter)"))
                }
                _ => self.println(&format!("Skipping {name}")),
            },
            FlashEvent::VbmetaRewritten { partition, offset } => self.println(&format!(
                "Rewriting {partition} vbmeta struct at offset: {offset}"
            )),
            FlashEvent::Warning(warning) => match warning {
                FlashWarning::UnusedSkipTargets => {
                    self.println("Warning: skip targets ignored when no partitions are flashed")
                }
                FlashWarning::UnusedDisableVerity => self.println(
                    "Warning: disable-verity option ignored when no partitions are flashed",
                ),
                FlashWarning::UnusedDisableVerification => self.println(
                    "Warning: disable-verification option ignored when no partitions are flashed",
                ),
                FlashWarning::VbmetaTooSmall { partition } => self.println(&format!(
                    "Warning: {partition} is smaller than a vbmeta header, AVB flags left unchanged"
                )),
                FlashWarning::NoVbmetaFlashed => self
                    .println("Warning: no vbmeta image is being flashed, AVB flags left unchanged"),
                _ => {}
            },
            FlashEvent::PartitionStart {
                name,
                transfer_size,
                ..
            } => {
                let pb = ProgressBar::no_length()
                    .with_style(ProgressStyle::with_template(PROGRESS_TEMPLATE).unwrap());
                pb.enable_steady_tick(Duration::from_secs(1));
                pb.set_message(format!("Flashing {}", name));
                if transfer_size > 0 {
                    pb.set_length(transfer_size);
                }
                *self.progress_bar.lock().unwrap() = Some(pb);
            }
            FlashEvent::PartitionEnd(name) => {
                if let Some(pb) = self.progress_bar.lock().unwrap().take() {
                    pb.set_message(format!("{} flash successful", name));
                    pb.finish();
                    println!();
                }
            }
            FlashEvent::PartitionFail(name) => {
                if let Some(pb) = self.progress_bar.lock().unwrap().take() {
                    pb.abandon_with_message(format!("{} flash failed", name));
                }
            }
            FlashEvent::Md5Start {
                name,
                size: total_bytes,
            } => {
                let pb = ProgressBar::no_length()
                    .with_style(ProgressStyle::with_template(PROGRESS_TEMPLATE).unwrap());
                pb.enable_steady_tick(Duration::from_secs(1));
                pb.set_message(format!("Verifying MD5 checksum for {}", name));
                if total_bytes > 0 {
                    pb.set_length(total_bytes);
                }
                *self.progress_bar.lock().unwrap() = Some(pb);
            }
            FlashEvent::Md5End(name) => {
                if let Some(pb) = self.progress_bar.lock().unwrap().take() {
                    pb.set_message(format!("{} MD5 verification successful", name));
                    pb.finish();
                    println!();
                }
            }
            FlashEvent::Md5Fail(name) => {
                if let Some(pb) = self.progress_bar.lock().unwrap().take() {
                    pb.abandon_with_message(format!("{} MD5 verification failed", name));
                }
            }
            _ => {}
        }
    }
}
