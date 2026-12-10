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

use crate::cli::FlashArgs;
use crate::progress;
use crate::readahead::ReadaheadFile;
use samloader_odin::usb::UsbBackendOption;
use samloader_odin::{FlashError, FlashRequest, OdinConnection, verify_md5_footer};
use std::error::Error;
use std::fs::File;
use std::io::{self, BufRead, IsTerminal, Write};

// Asks a y/n question on the terminal, declining when stdin is closed
fn confirm(question: &str) -> bool {
    let mut stdin = io::stdin().lock();
    loop {
        print!("{} [y/n] ", question);
        let _ = io::stdout().flush();

        let mut answer = String::new();
        if stdin.read_line(&mut answer).unwrap_or(0) == 0 {
            println!();
            return false;
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return true,
            "n" | "no" => return false,
            _ => {}
        }
    }
}

// Opens a file for reading by the async flashing pipeline, reading ahead of
// the USB transfer on a helper thread
fn open(path: &str) -> Result<ReadaheadFile, String> {
    File::open(path)
        .and_then(ReadaheadFile::new)
        .map_err(|e| format!("Failed to open file \"{}\": {}", path, e))
}

/// Flashes firmware packages and partition images to the connected device.
pub(crate) async fn run(
    args: FlashArgs,
    usb_backend: UsbBackendOption,
    verbose: bool,
) -> Result<(), Box<dyn Error>> {
    if args.packages().next().is_none()
        && args.partition.is_empty()
        && args.file.is_empty()
        && args.csc_code.is_none()
        && !args.erase
        && !args.odin.redownload
    {
        return Err(
            "No packages, files, partitions, CSC code, erase option, or redownload \
                    option specified for flashing."
                .into(),
        );
    }

    let mut opened_packages = args
        .packages()
        .map(|pkg| Ok((pkg, open(pkg)?)))
        .collect::<Result<Vec<_>, String>>()?;

    let opened_partitions = args
        .partitions()
        .map(|(name, file)| Ok((name, file, open(file)?)))
        .collect::<Result<Vec<_>, String>>()?;

    let pit_bytes = match &args.pit {
        Some(pit_path) => Some(
            std::fs::read(pit_path)
                .map_err(|e| format!("Failed to read file \"{}\": {}", pit_path, e))?,
        ),
        None => None,
    };

    progress::init(verbose);

    if !args.skip_md5 {
        for (pkg, reader) in &mut opened_packages {
            if pkg.to_lowercase().ends_with(".md5") {
                verify_md5_footer(reader, pkg)
                    .await
                    .map_err(|e| format!("MD5 verification failed for \"{}\": {}", pkg, e))?;
            }
        }
    }

    let mut request = FlashRequest::new()
        .reboot_mode(args.odin.reboot_mode())
        .skip_size_check(args.skip_size_check)
        .erase(args.erase)
        .packages(opened_packages)
        .partitions(opened_partitions)
        .skip(&args.skip)
        .disable_verity(args.disable_verity)
        .disable_verification(args.disable_verification);

    if let Some(csc) = args.csc_code {
        request = request.sales_code(csc);
    }

    if let Some(buffer) = pit_bytes {
        request = request.pit(buffer);
    }

    // Validate and index the inputs before connecting to the device
    let prepared = request.prepare().await?;

    if !args.force
        && let Some(reason) =
            wipe_warning_reason(prepared.erases_userdata(), prepared.flashes_userdata())
    {
        if !io::stdin().is_terminal() {
            return Err(format!(
                "{reason}, which will wipe the device's data. \
                 Pass --force to continue without a terminal."
            )
            .into());
        }
        if !confirm(&format!(
            "{reason}. This will wipe the device's data. Continue?"
        )) {
            return Err("Flashing aborted by user.".into());
        }
    }

    let session = OdinConnection::connect(usb_backend, args.odin.wait)
        .await?
        .begin_session()
        .await?;
    if let Err(err) = prepared.execute(session).await {
        return match err {
            FlashError::PartitionTooSmall(_) => {
                Err(format!("{err}. Use --skip-size-check to flash anyways.").into())
            }
            other => Err(other.into()),
        };
    }
    Ok(())
}

fn wipe_warning_reason(erases_userdata: bool, flashes_userdata: bool) -> Option<&'static str> {
    match (erases_userdata, flashes_userdata) {
        (true, true) => Some("NAND erase is enabled and flash list contains userdata"),
        (true, false) => Some("NAND erase is enabled"),
        (false, true) => Some("Flash list contains userdata"),
        (false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::wipe_warning_reason;

    #[test]
    fn test_wipe_warning_reason() {
        assert_eq!(wipe_warning_reason(false, false), None);
        assert_eq!(
            wipe_warning_reason(true, false),
            Some("NAND erase is enabled")
        );
        assert_eq!(
            wipe_warning_reason(false, true),
            Some("Flash list contains userdata")
        );
        assert_eq!(
            wipe_warning_reason(true, true),
            Some("NAND erase is enabled and flash list contains userdata")
        );
    }
}
