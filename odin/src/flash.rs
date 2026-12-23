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

use crate::FlashError;
use crate::error::SendPartitionError;
use crate::firmware::avb;
use crate::firmware::{
    FirmwareImage, FirmwareReaders, ImageSource, PackageIndex, normalize_basename,
};
use crate::progress::{self, FlashEvent, FlashWarning, SkipReason};
use crate::session::{OdinSession, RebootMode, SalesCode};
use futures::io::{AsyncRead, AsyncSeek, AsyncSeekExt, Cursor};
use samloader_pit::{PitData, PitEntry};
use std::collections::HashSet;
use std::io::SeekFrom;

/// Identifies which partition on the device a standalone image should be flashed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionTarget {
    /// Match the PIT entry by the image's normalized filename (without directory
    /// or `.lz4` suffix).
    Auto,
    /// Match the PIT entry with this partition name (case-insensitive).
    Name(String),
    /// Match the PIT entry with this numeric partition ID.
    Id(u32),
}

/// Options carried from a [`FlashRequest`] into execution.
#[derive(Default)]
struct FlashOptions {
    reboot_mode: RebootMode,
    skip_size_check: bool,
    sales_code: Option<String>,
    erase: bool,
    skip: Vec<String>,
    vbmeta_flags: u32,
}

impl FlashOptions {
    /// Resolves the skip targets into the IDs of the PIT entries they match. A target
    /// matches the flash file name or the partition name of an entry. Partition names
    /// also match their `_A` and `_B` slots on A/B devices.
    fn skipped_partition_ids(&self, pit_data: &PitData) -> Result<HashSet<u32>, FlashError> {
        let mut skipped_ids = HashSet::new();
        for target in &self.skip {
            let (filename, _) = normalize_basename(target);
            let names = ["", "_A", "_B"].map(|slot| format!("{target}{slot}"));
            let mut matched = false;
            for entry in &pit_data.entries {
                if entry.flash_filename.eq_ignore_ascii_case(&filename)
                    || names
                        .iter()
                        .any(|n| entry.partition_name.eq_ignore_ascii_case(n))
                {
                    skipped_ids.insert(entry.partition_id);
                    matched = true;
                }
            }
            if !matched {
                return Err(FlashError::SkipTargetNotFound(target.clone()));
            }
        }
        Ok(skipped_ids)
    }

    /// Warns about options that only apply when partitions are flashed.
    fn warn_unused(&self) {
        if !self.skip.is_empty() {
            progress::on_event(FlashEvent::Warning(FlashWarning::UnusedSkipTargets));
        }
        if self.vbmeta_flags & avb::AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED != 0 {
            progress::on_event(FlashEvent::Warning(FlashWarning::UnusedDisableVerity));
        }
        if self.vbmeta_flags & avb::AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED != 0 {
            progress::on_event(FlashEvent::Warning(FlashWarning::UnusedDisableVerification));
        }
    }
}

/// Configures a flash operation. Building it performs no I/O.
///
/// Call [`prepare`](Self::prepare) to read and validate the inputs, then
/// [`PreparedFlash::execute`] to flash a device.
pub struct FlashRequest<P = Cursor<&'static [u8]>, I = Cursor<&'static [u8]>> {
    options: FlashOptions,
    pit: Option<Vec<u8>>,
    readers: FirmwareReaders<P, I>,
}

impl FlashRequest {
    /// Creates a new `FlashRequest` with default options and no inputs.
    pub fn new() -> Self {
        Self {
            options: FlashOptions::default(),
            pit: None,
            readers: FirmwareReaders::default(),
        }
    }
}

impl Default for FlashRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl<P, I> FlashRequest<P, I> {
    /// Sets whether to perform a low-level NAND hardware erase on the `USERDATA` partition
    /// prior to flashing or as a standalone wipe operation.
    pub fn erase(mut self, enabled: bool) -> Self {
        self.options.erase = enabled;
        self
    }

    /// Sets a 3-letter CSC / Sales Code to configure on the device.
    pub fn sales_code(mut self, sales_code: impl Into<String>) -> Self {
        self.options.sales_code = Some(sales_code.into());
        self
    }

    /// Sets the reboot mode to perform after flashing completes.
    pub fn reboot_mode(mut self, mode: RebootMode) -> Self {
        self.options.reboot_mode = mode;
        self
    }

    /// Sets whether to skip partition size checks.
    pub fn skip_size_check(mut self, enabled: bool) -> Self {
        self.options.skip_size_check = enabled;
        self
    }

    /// Sets an explicit PIT payload to flash. Without one, a PIT found in a
    /// package is flashed.
    pub fn pit(mut self, pit_bytes: impl Into<Vec<u8>>) -> Self {
        self.pit = Some(pit_bytes.into());
        self
    }

    /// Sets the list of TAR packages `(name, reader)` to flash.
    pub fn packages<S: Into<String>, R>(
        self,
        packages: impl IntoIterator<Item = (S, R)>,
    ) -> FlashRequest<R, I> {
        FlashRequest {
            options: self.options,
            pit: self.pit,
            readers: FirmwareReaders {
                packages: packages
                    .into_iter()
                    .map(|(name, reader)| (name.into(), reader))
                    .collect(),
                partitions: self.readers.partitions,
            },
        }
    }

    /// Sets the list of individual partition inputs `(target, filename, reader)` to flash.
    pub fn partitions<S: Into<String>, R>(
        self,
        partitions: impl IntoIterator<Item = (PartitionTarget, S, R)>,
    ) -> FlashRequest<P, R> {
        FlashRequest {
            options: self.options,
            pit: self.pit,
            readers: FirmwareReaders {
                packages: self.readers.packages,
                partitions: partitions
                    .into_iter()
                    .map(|(target, name, reader)| (target, name.into(), reader))
                    .collect(),
            },
        }
    }

    /// Sets the partitions to exclude from flashing. Each target is either a file name
    /// or a partition name in the PIT. Partition names also exclude their `_A` and `_B`
    /// slots.
    pub fn skip(mut self, targets: &[impl AsRef<str>]) -> Self {
        self.options.skip = targets
            .iter()
            .map(|t| t.as_ref().trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        self
    }

    /// Sets whether to disable dm-verity in the flashed vbmeta images, like fastboot's
    /// `--disable-verity`. Every partition named `VBMETA`, `VBMETA_A` or `VBMETA_B`
    /// (optionally with a prefix) is rewritten, and LZ4 compressed images are sent
    /// decompressed. Devices without a vbmeta partition have `BOOT` rewritten instead.
    pub fn disable_verity(mut self, enabled: bool) -> Self {
        self.set_vbmeta_flag(avb::AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED, enabled);
        self
    }

    /// Sets whether to disable AVB verification in the flashed vbmeta images, like
    /// fastboot's `--disable-verification`. The same images as with
    /// [`disable_verity`](Self::disable_verity) are rewritten.
    pub fn disable_verification(mut self, enabled: bool) -> Self {
        self.set_vbmeta_flag(avb::AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED, enabled);
        self
    }

    fn set_vbmeta_flag(&mut self, flag: u32, enabled: bool) {
        if enabled {
            self.options.vbmeta_flags |= flag;
        } else {
            self.options.vbmeta_flags &= !flag;
        }
    }
}

impl<P: AsyncRead + AsyncSeek + Unpin, I: AsyncRead + AsyncSeek + Unpin> FlashRequest<P, I> {
    /// Reads and validates all inputs without a device or PIT.
    ///
    /// This indexes the packages, parses the LZ4 header of every LZ4 compressed
    /// image, and inspects standalone super images. A local PIT is checked to
    /// be valid, but not used. The result only depends on the inputs and
    /// options, as matching images to partitions, including skips, needs the
    /// device's PIT and happens in [`PreparedFlash::execute`].
    pub async fn prepare(self) -> Result<PreparedFlash<P, I>, FlashError> {
        let Self {
            options,
            pit,
            mut readers,
        } = self;

        let sales_code = options
            .sales_code
            .as_deref()
            .map(str::parse::<SalesCode>)
            .transpose()?;

        if readers.is_empty() && pit.is_none() {
            options.warn_unused();
            return Ok(PreparedFlash {
                options,
                sales_code,
                pit,
                readers,
                images: Vec::new(),
                super_used_size: None,
                has_download_list: false,
            });
        }

        let index = PackageIndex::scan(&mut readers.packages, pit.is_none()).await?;
        let pit = pit.or(index.pit_bytes);
        if let Some(pit_bytes) = &pit {
            PitData::from_bytes(pit_bytes).map_err(FlashError::PitUnpackFailed)?;
        }

        let mut images = Vec::with_capacity(index.entries.len() + readers.partitions.len());
        for entry in index.entries {
            let source = ImageSource::Package {
                index: entry.package_index,
                offset: entry.offset,
                size: entry.size,
            };
            let image = FirmwareImage::inspect(source, entry.is_lz4, &mut readers)
                .await
                .map_err(|e| FlashError::Lz4Header(entry.original_name.clone(), e))?;
            images.push(PlannedImage {
                target: Target::File(entry.normalized_name),
                display_name: entry.original_name,
                image,
                super_used_size: None,
            });
        }

        for index in 0..readers.partitions.len() {
            let (part_target, filename, reader) = &mut readers.partitions[index];
            let (normalized_name, is_lz4) = normalize_basename(filename);
            let target = match part_target {
                PartitionTarget::Auto => Target::File(normalized_name),
                PartitionTarget::Name(name) => Target::Partition(name.clone()),
                PartitionTarget::Id(id) => Target::PartitionId(*id),
            };
            let display_name = filename.clone();
            let size = reader
                .seek(SeekFrom::End(0))
                .await
                .map_err(|e| FlashError::FileReadFailed(display_name.clone(), e))?;
            let source = ImageSource::Image { index, size };
            let image = FirmwareImage::inspect(source, is_lz4, &mut readers)
                .await
                .map_err(|e| FlashError::Lz4Header(display_name.clone(), e))?;
            let super_used_size = if target.is_super() {
                image.super_used_size(&mut readers).await
            } else {
                None
            };
            images.push(PlannedImage {
                target,
                display_name,
                image,
                super_used_size,
            });
        }

        Ok(PreparedFlash {
            options,
            sales_code,
            pit,
            readers,
            images,
            super_used_size: index.super_used_size,
            has_download_list: index.has_download_list,
        })
    }
}

/// Ends the session after a failure between transfers, so that the next run can
/// handshake again, and returns that failure. Ending the session is best-effort.
async fn abort(session: OdinSession, error: FlashError) -> FlashError {
    let _ = session.finish(RebootMode::None).await;
    error
}

/// How an image is matched to a PIT entry during execution.
#[derive(Debug, PartialEq)]
enum Target {
    /// Flash file name in the PIT, with any directory and `.lz4` suffix stripped.
    File(String),
    /// Explicit partition name.
    Partition(String),
    /// Explicit partition ID.
    PartitionId(u32),
}

impl Target {
    /// Whether the target is known to be the super partition without a PIT.
    fn is_super(&self) -> bool {
        match self {
            Self::File(name) => name.eq_ignore_ascii_case("super.img"),
            Self::Partition(name) => name.eq_ignore_ascii_case("SUPER"),
            Self::PartitionId(_) => false,
        }
    }
}

/// Odin/AVB partition role classification for [`PitEntry`].
trait PitEntryExt {
    /// Whether this is the dynamic `SUPER` partition, identified by its
    /// partition name or its `super.img` flash file name (case-insensitive).
    fn is_super(&self) -> bool;
    /// Whether this is a boot partition (`BOOT`, `BOOT_A`, or `BOOT_B`, case-insensitive).
    fn is_boot(&self) -> bool;
    /// Whether this is the top-level vbmeta partition (`VBMETA`, `VBMETA_A`, or
    /// `VBMETA_B`, case-insensitive).
    fn is_top_level_vbmeta(&self) -> bool;
    /// Whether the partition name ends with `VBMETA`, `VBMETA_A`, or `VBMETA_B`
    /// (case-insensitive), matching prefixed ones like `GUEST_VBMETA_A` but not
    /// `VBMETA_SYSTEM`.
    fn is_vbmeta(&self) -> bool;
}

impl PitEntryExt for PitEntry {
    fn is_super(&self) -> bool {
        self.partition_name.eq_ignore_ascii_case("SUPER")
            || self.flash_filename.eq_ignore_ascii_case("super.img")
    }

    fn is_boot(&self) -> bool {
        has_slotted_name(self, "BOOT")
    }

    fn is_top_level_vbmeta(&self) -> bool {
        has_slotted_name(self, "VBMETA")
    }

    fn is_vbmeta(&self) -> bool {
        let name = self.partition_name.to_ascii_uppercase();
        ["VBMETA", "VBMETA_A", "VBMETA_B"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
    }
}

fn has_slotted_name(entry: &PitEntry, base: &str) -> bool {
    ["", "_A", "_B"].iter().any(|slot| {
        entry
            .partition_name
            .eq_ignore_ascii_case(&format!("{base}{slot}"))
    })
}

/// An input image collected without a PIT.
struct PlannedImage {
    target: Target,
    display_name: String,
    image: FirmwareImage,
    /// Samsung DDP `super_used_size` read from the image's header, if it
    /// targets the super partition.
    super_used_size: Option<u32>,
}

impl PlannedImage {
    /// Whether the image is a standalone file rather than a package entry.
    fn is_standalone(&self) -> bool {
        matches!(self.image.source, ImageSource::Image { .. })
    }
}

/// A flash prepared from a [`FlashRequest`], holding everything that can be
/// determined without a device or PIT. Created by [`FlashRequest::prepare`].
pub struct PreparedFlash<P = Cursor<&'static [u8]>, I = Cursor<&'static [u8]>> {
    options: FlashOptions,
    /// The validated sales code to set, if any.
    sales_code: Option<SalesCode>,
    /// PIT to flash, given explicitly or found in a package.
    pit: Option<Vec<u8>>,
    readers: FirmwareReaders<P, I>,
    /// Package entries in order, followed by standalone files.
    images: Vec<PlannedImage>,
    /// Value of `super_used_size.txt`, if present.
    super_used_size: Option<u32>,
    has_download_list: bool,
}

impl<P, I> PreparedFlash<P, I> {
    /// Returns whether the flash writes the userdata partition, which wipes the
    /// device's data. As the device's PIT is not consulted, this is a name-based
    /// check meant for confirmation prompts before connecting to a device, which
    /// honors the configured skip targets. Partitions given by numeric ID cannot
    /// be resolved.
    pub fn flashes_userdata(&self) -> bool {
        // Skip targets are file names or partition names, like in `skipped_partition_ids`
        let is_skipped = |name: &str| {
            self.options.skip.iter().any(|target| {
                target.eq_ignore_ascii_case("USERDATA")
                    || normalize_basename(target).0.eq_ignore_ascii_case(name)
            })
        };

        self.images.iter().any(|planned| match &planned.target {
            Target::File(name) | Target::Partition(name) => {
                name.to_ascii_lowercase().starts_with("userdata") && !is_skipped(name)
            }
            Target::PartitionId(_) => false,
        })
    }

    /// Returns whether a low-level NAND hardware erase of `USERDATA` was
    /// requested, which wipes the device's data.
    pub fn erases_userdata(&self) -> bool {
        self.options.erase
    }

    fn is_empty(&self) -> bool {
        self.readers.is_empty() && self.pit.is_none()
    }
}

/// A partition image resolved to the PIT entry it will be flashed to.
struct FirmwarePartitionPayload<'a> {
    /// PIT partition entry associated with this payload.
    pit_entry: &'a PitEntry,
    /// The image to flash.
    image: FirmwareImage,
}

impl FirmwarePartitionPayload<'_> {
    /// Returns the number of bytes transferred over USB for this payload.
    fn transfer_size(&self, session: &OdinSession) -> u64 {
        match &self.image.lz4_header {
            None => self.image.size(),
            Some(header) if session.accepts_lz4_blocks(header.block_max_size) => self.image.size(),
            Some(header) => header.content_size,
        }
    }

    /// Streams the image to its partition, passing LZ4 blocks through when the
    /// device accepts them and decompressing them on the fly otherwise. Read
    /// errors are reported with `display_name`.
    async fn send<P, I>(
        &self,
        session: &mut OdinSession,
        readers: &mut FirmwareReaders<P, I>,
        display_name: &str,
    ) -> Result<(), FlashError>
    where
        P: AsyncRead + AsyncSeek + Unpin,
        I: AsyncRead + AsyncSeek + Unpin,
    {
        let read_error = |e| FlashError::FileReadFailed(display_name.to_string(), e);
        let image = &self.image;
        let mut reader = image.open(readers).await.map_err(read_error)?;
        let sent = match &image.lz4_header {
            None => {
                let slices = image.slices(&mut reader, OdinSession::MAX_SLICE_SIZE);
                session.send_partition(self.pit_entry, slices).await
            }
            Some(header) if session.accepts_lz4_blocks(header.block_max_size) => {
                let slices = image.compressed_slices(&mut reader, OdinSession::MAX_SLICE_SIZE);
                session.send_lz4_partition(self.pit_entry, slices).await
            }
            Some(_) => {
                let slices = image.decompressed_slices(&mut reader, OdinSession::MAX_SLICE_SIZE);
                session.send_partition(self.pit_entry, slices).await
            }
        };
        sent.map_err(|e| match e {
            SendPartitionError::Source(e) => read_error(e),
            SendPartitionError::Session(e) => FlashError::Odin(e),
        })
    }
}

/// The device-specific plan: a prepared flash resolved against a PIT.
#[derive(Default)]
struct FlashPlan<'p> {
    payloads: Vec<FirmwarePartitionPayload<'p>>,
    /// Index into `PreparedFlash::images` of each payload.
    image_indices: Vec<usize>,
    /// Whether a super partition is excluded with a skip target.
    super_skipped: bool,
}

impl<P: AsyncRead + AsyncSeek + Unpin, I: AsyncRead + AsyncSeek + Unpin> PreparedFlash<P, I> {
    /// Resolves the flash against the device's PIT, flashes the device, and
    /// consumes `session` (ending the session and rebooting as configured).
    ///
    /// With a local PIT, the flash is first resolved against it to catch
    /// errors before the PIT is flashed. Nothing is written to the device, not
    /// even the CSC, before the flash has been resolved.
    ///
    /// If resolving or the super partition size check fails, the session is
    /// ended without rebooting before the error is returned.
    pub async fn execute(mut self, mut session: OdinSession) -> Result<(), FlashError> {
        if self.is_empty() {
            self.prepare_device(&mut session).await?;
            session.finish(self.options.reboot_mode).await?;
            return Ok(());
        }

        // With a local PIT, the CSC is set and the device erased right before the PIT is
        // flashed, after resolving against the local PIT. Otherwise, this happens after
        // resolving against the device's PIT.
        let local_pit = self.pit.take();
        if let Some(pit_bytes) = &local_pit {
            let pit_data = PitData::from_bytes(pit_bytes).map_err(FlashError::PitUnpackFailed)?;
            if let Err(e) = self.resolve(&pit_data, false).await {
                return Err(abort(session, e).await);
            }
            self.prepare_device(&mut session).await?;

            progress::on_event(FlashEvent::PitFlashStart);
            session.send_pit_info(pit_bytes).await?;
            progress::on_event(FlashEvent::PitFlashEnd);
        }

        progress::on_event(FlashEvent::PitDownloadStart);
        let pit_buffer = session.receive_pit_info().await?;
        let device_pit = match PitData::from_bytes(&pit_buffer) {
            Ok(pit_data) => pit_data,
            Err(e) => return Err(abort(session, FlashError::PitUnpackFailed(e)).await),
        };
        let plan = match self.resolve(&device_pit, true).await {
            Ok(plan) => plan,
            Err(e) => return Err(abort(session, e).await),
        };
        if local_pit.is_none() {
            self.prepare_device(&mut session).await?;
        }

        let super_used_size = self.super_used_size(&plan).await;
        self.flash(session, plan, super_used_size).await
    }

    /// Sets the CSC and erases the device as configured. These are the first writes
    /// to the device.
    async fn prepare_device(&self, session: &mut OdinSession) -> Result<(), FlashError> {
        if let Some(sales_code) = self.sales_code {
            progress::on_event(FlashEvent::SalesCodeSet(sales_code));
            session.set_sales_code(sales_code).await?;
        }
        if self.options.erase {
            session.nand_erase().await?;
        }
        Ok(())
    }

    /// Matches images to the entries of `pit_data`, applies overrides, skips and
    /// size checks, and rewrites vbmeta images. Reading sparse headers (when
    /// checking sizes) and vbmeta images is the only input I/O.
    async fn resolve<'p>(
        &mut self,
        pit_data: &'p PitData,
        report: bool,
    ) -> Result<FlashPlan<'p>, FlashError> {
        let skipped_ids = self.options.skipped_partition_ids(pit_data)?;

        // 1. Match each image to a PIT entry
        let mut candidates = Vec::with_capacity(self.images.len());
        for (index, planned) in self.images.iter().enumerate() {
            let pit_entry = match &planned.target {
                Target::File(name) => match pit_data.find_entry_by_flash_filename(name) {
                    Some(entry) => entry,
                    None if planned.is_standalone() => {
                        return Err(FlashError::PartitionNotFound(planned.display_name.clone()));
                    }
                    None => {
                        if report {
                            progress::on_event(FlashEvent::PartitionSkipped {
                                name: &planned.display_name,
                                reason: SkipReason::NotInPit,
                            });
                        }
                        continue;
                    }
                },
                Target::Partition(name) => pit_data
                    .find_entry_by_name(name)
                    .ok_or_else(|| FlashError::PartitionNotFound(name.clone()))?,
                Target::PartitionId(id) => pit_data
                    .find_entry_by_id(*id)
                    .ok_or(FlashError::PartitionIdNotFound(*id))?,
            };
            candidates.push((pit_entry, index));
        }

        // 2. Partition deduplication: last writer wins
        let mut mapped_partition_ids = HashSet::new();
        let mut unique_candidates = Vec::new();
        for candidate in candidates.into_iter().rev() {
            if mapped_partition_ids.insert(candidate.0.partition_id) {
                unique_candidates.push(candidate);
            }
        }
        unique_candidates.reverse();

        // 3. Drop partitions excluded with skip targets
        unique_candidates.retain(|(pit_entry, _)| {
            if skipped_ids.contains(&pit_entry.partition_id) {
                if report {
                    progress::on_event(FlashEvent::PartitionSkipped {
                        name: &pit_entry.partition_name,
                        reason: SkipReason::Excluded,
                    });
                }
                false
            } else {
                true
            }
        });

        // 4. Validate sizes
        let mut plan = FlashPlan {
            super_skipped: pit_data
                .entries
                .iter()
                .any(|e| skipped_ids.contains(&e.partition_id) && e.is_super()),
            ..Default::default()
        };
        for (pit_entry, index) in unique_candidates {
            let image = self.images[index].image.clone();
            if !self.options.skip_size_check
                && let Some(partition_size) = pit_entry.partition_size()
                && partition_size > 0
                && image.expanded_size(&mut self.readers).await > partition_size
            {
                return Err(FlashError::PartitionTooSmall(
                    pit_entry.partition_name.clone(),
                ));
            }
            plan.payloads
                .push(FirmwarePartitionPayload { pit_entry, image });
            plan.image_indices.push(index);
        }

        self.rewrite_vbmeta_payloads(pit_data, &mut plan.payloads, report)
            .await?;

        Ok(plan)
    }

    // Set the requested AVB flags in vbmeta payloads. Like fastboot, the top-level
    // vbmeta is looked up in boot on devices without a vbmeta partition.
    async fn rewrite_vbmeta_payloads(
        &mut self,
        pit_data: &PitData,
        planned_partitions: &mut [FirmwarePartitionPayload<'_>],
        report: bool,
    ) -> Result<(), FlashError> {
        let vbmeta_flags = self.options.vbmeta_flags;
        if vbmeta_flags == 0 {
            return Ok(());
        }

        let has_vbmeta_partition = pit_data.entries.iter().any(|e| e.is_top_level_vbmeta());
        let mut rewritten = false;
        for planned in planned_partitions.iter_mut() {
            let pit_entry = planned.pit_entry;
            let in_footer = if pit_entry.is_vbmeta() {
                false
            } else if !has_vbmeta_partition && pit_entry.is_boot() {
                true
            } else {
                continue;
            };

            let name = pit_entry.partition_name.as_str();
            let rewrite_err = |e| FlashError::VbmetaRewriteFailed(name.to_string(), e);

            // The patched image is sent uncompressed, bypassing LZ4 passthrough
            let mut data = planned
                .image
                .read_all(&mut self.readers)
                .await
                .map_err(rewrite_err)?;

            let Some(offset) =
                avb::rewrite_vbmeta(&mut data, vbmeta_flags, in_footer).map_err(rewrite_err)?
            else {
                if report {
                    progress::on_event(FlashEvent::Warning(FlashWarning::VbmetaTooSmall {
                        partition: name,
                    }));
                }
                rewritten = true;
                continue;
            };

            if report {
                progress::on_event(FlashEvent::VbmetaRewritten {
                    partition: name,
                    offset,
                });
            }
            planned.image = FirmwareImage {
                source: ImageSource::Memory(data),
                lz4_header: None,
            };
            rewritten = true;
        }

        if !rewritten && report {
            progress::on_event(FlashEvent::Warning(FlashWarning::NoVbmetaFlashed));
        }

        Ok(())
    }

    /// Determines the super partition size to check against the device.
    ///
    /// Package super images rely exclusively on `super_used_size.txt` and are
    /// never inspected. When the resolved `SUPER` payload is an explicit
    /// standalone image, its own DDP header is used instead.
    async fn super_used_size(&mut self, plan: &FlashPlan<'_>) -> Option<u32> {
        if plan.super_skipped {
            return None;
        }

        let super_payload = plan
            .payloads
            .iter()
            .zip(&plan.image_indices)
            .find(|(payload, _)| payload.pit_entry.is_super());

        if let Some((payload, &index)) = super_payload {
            let planned = &self.images[index];
            if planned.is_standalone() {
                if planned.target.is_super() {
                    // Already inspected while preparing
                    return planned.super_used_size;
                }
                return payload.image.super_used_size(&mut self.readers).await;
            }
        }

        self.super_used_size
    }

    /// Flashes resolved payloads to the device, then ends the session and reboots
    /// as configured.
    async fn flash(
        &mut self,
        mut session: OdinSession,
        plan: FlashPlan<'_>,
        super_used_size: Option<u32>,
    ) -> Result<(), FlashError> {
        let total_bytes: u64 = plan
            .payloads
            .iter()
            .map(|p| p.image.uncompressed_size())
            .sum();

        session.set_total_bytes(total_bytes).await?;
        progress::on_event(FlashEvent::FlashStart {
            total_bytes,
            partitions: plan.payloads.len(),
        });

        if let Some(super_used_size) = super_used_size
            && super_used_size > 0
            && session.supports_super_size_check()
        {
            let check_size = if self.has_download_list || self.readers.packages.is_empty() {
                super_used_size
            } else {
                0
            };
            progress::on_event(FlashEvent::SuperSizeCheckStart);
            if let Err(e) = session.check_super_size(check_size).await {
                return Err(abort(session, FlashError::SuperSizeCheckFailed(e)).await);
            }
        }

        for (planned, index) in plan.payloads.into_iter().zip(plan.image_indices) {
            let name = planned.pit_entry.partition_name.as_str();
            let display_name = &self.images[index].display_name;
            let uncompressed_size = planned.image.uncompressed_size();
            let transfer_size = planned.transfer_size(&session);

            progress::on_event(FlashEvent::PartitionStart {
                name,
                uncompressed_size,
                transfer_size,
            });

            if let Err(e) = planned
                .send(&mut session, &mut self.readers, display_name)
                .await
            {
                progress::on_event(FlashEvent::PartitionFail(name));
                return Err(e);
            }

            progress::on_event(FlashEvent::PartitionEnd(name));
        }

        session.finish(self.options.reboot_mode).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
