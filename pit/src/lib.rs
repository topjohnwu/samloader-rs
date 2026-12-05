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

//! Crate for parsing and manipulation of Partition Information Table (PIT) files
//! used by Samsung devices.

#![deny(missing_docs)]

use binrw::{BinRead, BinWrite, binrw, io::Cursor};
use modular_bitfield::prelude::*;
use std::ffi::CStr;

pub use ::binrw;
pub use ::modular_bitfield;

const FILE_IDENTIFIER: u32 = 0x12349876;
const HEADER_DATA_SIZE: u32 = 28;

const DATA_SIZE: usize = 132;
const PROJECT_NAME_LENGTH: usize = 8;
const CPU_BL_ID_LENGTH: usize = 8;
const PARTITION_NAME_LENGTH: usize = 32;
const FLASH_FILENAME_LENGTH: usize = 32;
const FOTA_FILENAME_LENGTH: usize = 32;

fn parse_fixed_string<const LEN: usize>(data: [u8; LEN]) -> String {
    match CStr::from_bytes_until_nul(&data) {
        Ok(cstr) => cstr.to_string_lossy().into_owned(),
        Err(_) => String::from_utf8_lossy(&data).into_owned(),
    }
}

fn write_fixed_string<const LEN: usize>(s: &str) -> Result<[u8; LEN], std::io::Error> {
    if s.len() > LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "string length ({} bytes) exceeds maximum ({LEN} bytes)",
                s.len()
            ),
        ));
    }
    if s.as_bytes().contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "string contains an interior NUL byte",
        ));
    }
    let mut data = [0u8; LEN];
    data[..s.len()].copy_from_slice(s.as_bytes());
    Ok(data)
}

/// Represents the target processor for the binary image.
#[derive(BinRead, BinWrite, PartialEq, Eq, Copy, Clone, Debug)]
#[br(map = Self::from_raw)]
#[bw(map = |x: &Self| x.as_raw())]
#[non_exhaustive]
pub enum BinaryType {
    /// Application processor (AP / system firmware).
    ApplicationProcessor,
    /// Communication processor (CP / modem baseband).
    CommunicationProcessor,
    /// Unrecognized binary type discriminant.
    ///
    /// Known discriminants should be constructed via their named variants or [`Self::from_raw`].
    Unknown(u32),
}

impl BinaryType {
    /// Converts a raw 32-bit PIT binary type discriminant into a `BinaryType`.
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::ApplicationProcessor,
            1 => Self::CommunicationProcessor,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw 32-bit discriminant for this binary type.
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::ApplicationProcessor => 0,
            Self::CommunicationProcessor => 1,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Represents the physical flash/storage media type on the device.
#[derive(BinRead, BinWrite, PartialEq, Eq, Copy, Clone, Debug)]
#[br(map = Self::from_raw)]
#[bw(map = |x: &Self| x.as_raw())]
#[non_exhaustive]
pub enum DeviceType {
    /// OneNAND flash storage.
    OneNand,
    /// Standard file-system or FAT partition.
    File,
    /// MultiMediaCard / eMMC flash storage (sector size of 512 bytes).
    MMC,
    /// All storage devices.
    All,
    /// Universal Flash Storage (sector size of 4096 bytes).
    UFS,
    /// Unrecognized storage media type discriminant.
    ///
    /// Known discriminants should be constructed via their named variants or [`Self::from_raw`].
    Unknown(u32),
}

impl DeviceType {
    /// Converts a raw 32-bit PIT device type discriminant into a `DeviceType`.
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::OneNand,
            1 => Self::File,
            2 => Self::MMC,
            3 => Self::All,
            8 => Self::UFS,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw 32-bit discriminant for this device type.
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::OneNand => 0,
            Self::File => 1,
            Self::MMC => 2,
            Self::All => 3,
            Self::UFS => 8,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Partition block properties and flags.
#[bitfield(bits = 32)]
#[derive(BinRead, BinWrite, Copy, Clone, Default, Debug, PartialEq, Eq)]
#[br(map = |x: u32| Self::from_bytes(x.to_le_bytes()))]
#[bw(map = |x: &Self| u32::from_le_bytes(x.into_bytes()))]
pub struct Attribute {
    /// Whether the partition is writable.
    pub write: bool,
    /// Whether the partition has Samsung's sector translation layer (STL).
    pub stl: bool,
    #[skip]
    __: B30,
}

/// Partition update and firmware attribute flags.
#[bitfield(bits = 32)]
#[derive(BinRead, BinWrite, Copy, Clone, Default, Debug, PartialEq, Eq)]
#[br(map = |x: u32| Self::from_bytes(x.to_le_bytes()))]
#[bw(map = |x: &Self| u32::from_le_bytes(x.into_bytes()))]
pub struct UpdateAttribute {
    /// Whether the partition is updated via FOTA.
    pub fota: bool,
    /// Whether the partition is cryptographically secured.
    pub secure: bool,
    #[skip]
    __: B30,
}

/// Represents an individual partition entry in the Partition Information Table (PIT).
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitEntry {
    /// Target processor for the partition.
    pub binary_type: BinaryType,
    /// Flash storage media type.
    pub device_type: DeviceType,
    /// Unique identifier for the partition.
    pub partition_id: u32,
    /// Block/write attributes.
    pub attributes: Attribute,
    /// Update and FOTA attributes.
    pub update_attributes: UpdateAttribute,
    /// Starting block offset or logical block size.
    pub start_block: u32,
    /// Total block count allocated to the partition.
    pub block_count: u32,
    /// Obsolete file offset field.
    pub file_offset: u32,
    /// Obsolete file size field.
    pub file_size: u32,
    /// Name of the partition.
    #[br(map = parse_fixed_string::<PARTITION_NAME_LENGTH>)]
    #[bw(try_map = |s: &String| write_fixed_string::<PARTITION_NAME_LENGTH>(s))]
    pub partition_name: String,
    /// Target flashing image filename.
    #[br(map = parse_fixed_string::<FLASH_FILENAME_LENGTH>)]
    #[bw(try_map = |s: &String| write_fixed_string::<FLASH_FILENAME_LENGTH>(s))]
    pub flash_filename: String,
    /// FOTA payload package filename.
    #[br(map = parse_fixed_string::<FOTA_FILENAME_LENGTH>)]
    #[bw(try_map = |s: &String| write_fixed_string::<FOTA_FILENAME_LENGTH>(s))]
    pub fota_filename: String,
}

impl PitEntry {
    /// Calculates the size of the partition in bytes based on sector counts of MMC (512B) or UFS (4096B),
    /// or `None` for storage types without a fixed sector size.
    pub fn partition_size(&self) -> Option<u64> {
        let block_size = match self.device_type {
            DeviceType::MMC => 512,
            DeviceType::UFS => 4096,
            _ => return None,
        };
        Some(u64::from(self.block_count) * block_size)
    }
}

/// Represents the parsed layout and headers of a Partition Information Table (PIT).
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitData {
    /// Magic identifier for verification (always 0x12349876).
    #[br(temp, assert(magic == FILE_IDENTIFIER))]
    #[bw(calc = FILE_IDENTIFIER)]
    magic: u32,
    /// Number of partition entries contained in the PIT.
    #[br(temp)]
    #[bw(calc = entries.len() as u32)]
    entry_count: u32,
    /// Device project name / tag (validated by bootloader as "Invalid PIT Project Name").
    #[br(map = parse_fixed_string::<PROJECT_NAME_LENGTH>)]
    #[bw(try_map = |s: &String| write_fixed_string::<PROJECT_NAME_LENGTH>(s))]
    pub project_name: String,
    /// CPU or bootloader target hardware tag.
    #[br(map = parse_fixed_string::<CPU_BL_ID_LENGTH>)]
    #[bw(try_map = |s: &String| write_fixed_string::<CPU_BL_ID_LENGTH>(s))]
    pub cpu_bl_id: String,
    /// Logical partition units count.
    pub lu_count: u16,
    /// The collection of partition records.
    #[br(pad_before = 2, count = entry_count)]
    #[bw(pad_before = 2)]
    pub entries: Vec<PitEntry>,
}

impl PitData {
    /// Parses binary PIT bytes into a structured `PitData` instance.
    pub fn from_bytes(data: &[u8]) -> Result<Self, binrw::Error> {
        if data.len() < 8 {
            return Err(binrw::Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Buffer too small for PIT header",
            )));
        }

        let entry_count = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let expected_size = (entry_count as usize)
            .checked_mul(DATA_SIZE)
            .and_then(|n| (HEADER_DATA_SIZE as usize).checked_add(n))
            .ok_or_else(|| {
                binrw::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("PIT entry count ({entry_count}) overflows buffer size"),
                ))
            })?;

        if data.len() < expected_size {
            return Err(binrw::Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "Buffer size ({}) is smaller than declared PIT size ({})",
                    data.len(),
                    expected_size
                ),
            )));
        }

        let mut cursor = Cursor::new(&data[..expected_size]);
        Self::read(&mut cursor)
    }

    /// Finds a partition entry by its name, ignoring case. Partition names are
    /// uppercase on most devices but lowercase on others, such as MediaTek ones,
    /// so an exact match is only preferred.
    pub fn find_entry_by_name(&self, name: &str) -> Option<&PitEntry> {
        self.entries
            .iter()
            .find(|e| e.partition_name == name)
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| e.partition_name.eq_ignore_ascii_case(name))
            })
    }

    /// Finds a partition entry by its numeric partition identifier.
    pub fn find_entry_by_id(&self, id: u32) -> Option<&PitEntry> {
        self.entries.iter().find(|e| e.partition_id == id)
    }

    /// Finds a partition entry by the name of the file flashed to it, ignoring case.
    pub fn find_entry_by_flash_filename(&self, filename: &str) -> Option<&PitEntry> {
        self.entries
            .iter()
            .find(|e| e.flash_filename.eq_ignore_ascii_case(filename))
    }

    /// Packs and serializes the structured PIT representation back into standard binary bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, binrw::Error> {
        let mut cursor = Cursor::new(Vec::new());
        self.write(&mut cursor)?;
        Ok(cursor.into_inner())
    }
}

impl std::fmt::Display for PitData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "--- PIT Header ---")?;
        writeln!(f, "Entry Count: {}", self.entries.len())?;
        writeln!(f, "Project Name: {}", self.project_name)?;
        writeln!(f, "CPU/bootloader tag: {}", self.cpu_bl_id)?;
        writeln!(f, "Logic unit count: {}", self.lu_count)?;

        for (i, entry) in self.entries.iter().enumerate() {
            writeln!(f, "\n\n--- Entry #{} ---", i)?;

            let binary_type_str = match entry.binary_type {
                BinaryType::ApplicationProcessor => "AP",
                BinaryType::CommunicationProcessor => "CP",
                BinaryType::Unknown(_) => "Unknown",
            };
            writeln!(
                f,
                "Binary Type: {} ({})",
                entry.binary_type.as_raw(),
                binary_type_str
            )?;

            let device_type_str = match entry.device_type {
                DeviceType::OneNand => "OneNAND",
                DeviceType::File => "File/FAT",
                DeviceType::MMC => "MMC",
                DeviceType::All => "All (?)",
                DeviceType::UFS => "UFS",
                DeviceType::Unknown(_) => "Unknown",
            };
            writeln!(
                f,
                "Device Type: {} ({})",
                entry.device_type.as_raw(),
                device_type_str
            )?;

            writeln!(f, "Partition ID: {}", entry.partition_id)?;

            let mut attr_str = String::new();
            if entry.attributes.stl() {
                attr_str.push_str("STL ");
            }
            if entry.attributes.write() {
                attr_str.push_str("Read/Write");
            } else {
                attr_str.push_str("Read-Only");
            }
            writeln!(
                f,
                "Attributes: {} ({})",
                u32::from_le_bytes(entry.attributes.into_bytes()),
                attr_str
            )?;

            let mut update_attr_str = String::new();
            let update_attributes_u32 = u32::from_le_bytes(entry.update_attributes.into_bytes());
            if update_attributes_u32 != 0 {
                if entry.update_attributes.fota() {
                    if entry.update_attributes.secure() {
                        update_attr_str.push_str(" (FOTA, Secure)");
                    } else {
                        update_attr_str.push_str(" (FOTA)");
                    }
                } else if entry.update_attributes.secure() {
                    update_attr_str.push_str(" (Secure)");
                }
            }
            writeln!(
                f,
                "Update Attributes: {}{}",
                update_attributes_u32, update_attr_str
            )?;

            writeln!(f, "Start Block: {}", entry.start_block)?;
            writeln!(f, "Partition Block Count: {}", entry.block_count)?;
            writeln!(f, "File Offset (Obsolete): {}", entry.file_offset)?;
            writeln!(f, "File Size (Obsolete): {}", entry.file_size)?;
            writeln!(f, "Partition Name: {}", entry.partition_name)?;
            writeln!(f, "Flash Filename: {}", entry.flash_filename)?;
            writeln!(f, "FOTA Filename: {}", entry.fota_filename)?;
        }
        writeln!(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pit_repack() {
        let original_bytes = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/Q7MQ_EUR_OPENX.pit"
        ));
        let pit_data = PitData::from_bytes(original_bytes).expect("Failed to parse original PIT");
        let repacked_bytes = pit_data.to_bytes().expect("Failed to repack PIT");

        let entry_count = u32::from_le_bytes(original_bytes[4..8].try_into().unwrap());
        let expected_data_size = HEADER_DATA_SIZE as usize + (entry_count as usize * DATA_SIZE);

        // Verify that the packed bytes are exactly of the expected length
        assert_eq!(repacked_bytes.len(), expected_data_size);

        // Note: The original file contains an appended 512-byte Samsung cryptographic
        // signature ("SignerVer02...") at the end, which is ignored by PitData during
        // parsing and not serialized by PitData::to_bytes(). We verify that the actual
        // PIT data itself matches the original file exactly byte-for-byte.
        assert_eq!(&repacked_bytes, &original_bytes[..expected_data_size]);
    }

    #[test]
    fn test_find_entries() {
        let pit_data = PitData::from_bytes(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/Q7MQ_EUR_OPENX.pit"
        )))
        .unwrap();

        let entry = pit_data.find_entry_by_flash_filename("SUPER.IMG").unwrap();
        assert_eq!(entry.partition_name, "SUPER");
        assert_eq!(
            pit_data.find_entry_by_name("SUPER").unwrap().partition_id,
            entry.partition_id
        );
        assert_eq!(
            pit_data
                .find_entry_by_id(entry.partition_id)
                .unwrap()
                .partition_name,
            "SUPER"
        );
        assert!(
            pit_data
                .find_entry_by_flash_filename("missing.img")
                .is_none()
        );
    }

    #[test]
    fn test_find_entry_by_name_ignores_case() {
        // MediaTek devices like the Galaxy A14 4G use lowercase partition names
        let pit_data = PitData::from_bytes(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/A14M_MEA_OPEN.pit"
        )))
        .unwrap();
        for name in ["init_boot", "INIT_BOOT", "Init_Boot"] {
            let entry = pit_data.find_entry_by_name(name).unwrap();
            assert_eq!(entry.partition_name, "init_boot");
        }
        assert!(pit_data.find_entry_by_name("init_boo").is_none());

        // An exact match wins over one that differs in case
        let mut pit_data = pit_data;
        pit_data.entries = vec![entry("boot", ""), entry("BOOT", "")];
        pit_data.entries[1].partition_id = 1;
        assert_eq!(pit_data.find_entry_by_name("BOOT").unwrap().partition_id, 1);
        assert_eq!(pit_data.find_entry_by_name("boot").unwrap().partition_id, 0);
        assert_eq!(pit_data.find_entry_by_name("Boot").unwrap().partition_id, 0);
    }

    fn entry(partition_name: &str, flash_filename: &str) -> PitEntry {
        PitEntry {
            binary_type: BinaryType::ApplicationProcessor,
            device_type: DeviceType::UFS,
            partition_id: 0,
            attributes: Default::default(),
            update_attributes: Default::default(),
            start_block: 0,
            block_count: 0,
            file_offset: 0,
            file_size: 0,
            partition_name: partition_name.to_string(),
            flash_filename: flash_filename.to_string(),
            fota_filename: String::new(),
        }
    }

    #[test]
    fn test_fixed_string_serialization_limits() {
        assert_eq!(parse_fixed_string([0u8; 8]), "");
        assert_eq!(parse_fixed_string(*b"COM_TAR2"), "COM_TAR2");
        assert_eq!(parse_fixed_string([b'A', 0, b'X', 0]), "A");
        assert_eq!(
            parse_fixed_string([b'O', b'K', 0xFF, 0, 0, 0, 0, 0]),
            "OK\u{FFFD}"
        );

        let mut pit = PitData {
            project_name: "12345678".to_string(),
            cpu_bl_id: "SM8750".to_string(),
            lu_count: 1,
            entries: vec![entry("BOOT_A", "boot.img")],
        };
        let bytes = pit.to_bytes().unwrap();
        let reparsed = PitData::from_bytes(&bytes).unwrap();
        assert_eq!(reparsed, pit);

        pit.project_name = "123456789".to_string();
        assert!(pit.to_bytes().is_err());

        pit.project_name = "AB\0CD".to_string();
        assert!(pit.to_bytes().is_err());
    }

    #[test]
    fn test_unknown_enum_discriminants_and_round_trip() {
        let mut pit = PitData::from_bytes(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/M3_EUR_OPEN_4G.pit"
        )))
        .unwrap();
        pit.entries[0].binary_type = BinaryType::Unknown(0xDEAD_BEEF);
        pit.entries[0].device_type = DeviceType::Unknown(42);

        let bytes = pit.to_bytes().unwrap();
        let reparsed = PitData::from_bytes(&bytes).unwrap();
        assert_eq!(reparsed, pit);
        assert_eq!(reparsed.entries[0].binary_type.as_raw(), 0xDEAD_BEEF);
        assert_eq!(reparsed.entries[0].device_type.as_raw(), 42);

        let rendered = format!("{reparsed}");
        assert!(rendered.contains(&format!("Binary Type: {} (Unknown)", 0xDEAD_BEEFu32)));
        assert!(rendered.contains("Device Type: 42 (Unknown)"));
    }

    #[test]
    fn test_partition_size_option() {
        let mut e = entry("TEST", "test.img");
        e.device_type = DeviceType::MMC;
        e.block_count = 10;
        assert_eq!(e.partition_size(), Some(5120));

        e.device_type = DeviceType::UFS;
        e.block_count = 0;
        assert_eq!(e.partition_size(), Some(0));

        for dt in [
            DeviceType::OneNand,
            DeviceType::File,
            DeviceType::All,
            DeviceType::Unknown(99),
        ] {
            e.device_type = dt;
            e.block_count = 100;
            assert_eq!(e.partition_size(), None);
        }
    }

    #[test]
    fn test_enum_raw_conversions_and_endianness() {
        for raw in [0, 1, 2, 3, 8, 99, 0xDEAD_BEEF] {
            let bt = BinaryType::from_raw(raw);
            assert_eq!(bt.as_raw(), raw);
            let mut bytes = Vec::new();
            bt.write_le(&mut Cursor::new(&mut bytes)).unwrap();
            assert_eq!(bytes, raw.to_le_bytes());
            assert_eq!(BinaryType::read_le(&mut Cursor::new(&bytes)).unwrap(), bt);

            let dt = DeviceType::from_raw(raw);
            assert_eq!(dt.as_raw(), raw);
            bytes.clear();
            dt.write_le(&mut Cursor::new(&mut bytes)).unwrap();
            assert_eq!(bytes, raw.to_le_bytes());
            assert_eq!(DeviceType::read_le(&mut Cursor::new(&bytes)).unwrap(), dt);
        }
    }

    #[test]
    fn test_overflow_entry_count_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&FILE_IDENTIFIER.to_le_bytes());
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        buf.extend_from_slice(&[0u8; 20]);
        let err = PitData::from_bytes(&buf).unwrap_err();
        let expected_kind = if cfg!(target_pointer_width = "32") {
            std::io::ErrorKind::InvalidData
        } else {
            std::io::ErrorKind::UnexpectedEof
        };
        assert!(matches!(err, binrw::Error::Io(e) if e.kind() == expected_kind));
    }
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
