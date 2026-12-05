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

#![cfg(target_arch = "wasm32")]

#[cfg(not(any(feature = "nusb", feature = "serialport")))]
compile_error!("At least one USB backend must be enabled!");

mod fus;
mod http;
mod progress;
mod reader;
mod storage;

macro_rules! js_obj {
    ($($key:expr => $val:expr),* $(,)?) => {{
        let obj = js_sys::Object::new();
        $(
            let _ = js_sys::Reflect::set(&obj, &JsValue::from($key), &JsValue::from($val));
        )*
        JsValue::from(obj)
    }};
}
pub(crate) use js_obj;

use futures::io::AsyncReadExt;
use samloader_odin::{
    DeviceMode, DownloadModeReboot, FlashRequest, OdinConnection, PartitionTarget, PreparedFlash,
    RebootMode, UsbBackendOption, create_backend, reboot_download, request_device,
    request_reboot_device, verify_md5_footer,
};
use samloader_pit::PitData;
use wasm_bindgen::prelude::*;

use crate::reader::{
    JsReader, extract_explicit_name_from_js, extract_explicit_partition_from_js,
    extract_reader_from_js,
};

fn parse_backend(backend: Option<&str>) -> Result<UsbBackendOption, JsValue> {
    let Some(raw) = backend else {
        return UsbBackendOption::ALL
            .first()
            .copied()
            .ok_or_else(|| JsValue::from_str("No USB backend enabled in this build"));
    };
    let s = raw.to_ascii_lowercase();
    let canonical = match s.as_str() {
        "webusb" => "nusb",
        "webserial" | "serial" => "vcom",
        other => other,
    };
    canonical.parse::<UsbBackendOption>().map_err(to_js_err)
}

fn parse_reboot_mode(mode: &str) -> RebootMode {
    match mode.trim().to_ascii_lowercase().as_str() {
        "download" | "redownload" => RebootMode::Download,
        "normal" | "reboot" => RebootMode::Normal,
        _ => RebootMode::None,
    }
}

fn to_js_err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

pub(crate) fn js_err_string(e: &JsValue) -> String {
    if let Some(s) = e.as_string() {
        return s;
    }
    if e.is_object() {
        let name = js_sys::Reflect::get(e, &"name".into())
            .ok()
            .and_then(|v| v.as_string())
            .filter(|s| !s.is_empty() && s != "Error");
        let message = js_sys::Reflect::get(e, &"message".into())
            .ok()
            .and_then(|v| v.as_string())
            .filter(|s| !s.is_empty());
        match (name, message) {
            (Some(n), Some(m)) => return format!("{n}: {m}"),
            (None, Some(m)) => return m,
            (Some(n), None) => return n,
            (None, None) => {}
        }
    }
    format!("{e:?}")
}

pub(crate) fn js_value_to_bytes(val: JsValue) -> Result<Option<Vec<u8>>, &'static str> {
    if val.is_null() || val.is_undefined() {
        return Ok(None);
    }
    let arr = match val.dyn_into::<js_sys::Uint8Array>() {
        Ok(arr) => arr,
        Err(other) if other.is_instance_of::<js_sys::ArrayBuffer>() => {
            js_sys::Uint8Array::new(&other)
        }
        Err(_) => return Err("Expected Uint8Array, ArrayBuffer, or null"),
    };
    Ok(Some(arr.to_vec()))
}

/// Returns the mode of a Samsung device with the given USB VID/PID: "download" or
/// "normal", or `undefined` if it is not a Samsung device.
#[wasm_bindgen]
pub fn device_mode(vid: u16, pid: u16) -> Option<String> {
    DeviceMode::of(vid, pid).map(|mode| {
        match mode {
            DeviceMode::Download => "download",
            DeviceMode::Normal => "normal",
        }
        .to_string()
    })
}

/// Returns the version of samloader-web. All samloader-rs crates share the same version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn backend_label(backend: UsbBackendOption) -> &'static str {
    match backend {
        #[cfg(feature = "nusb")]
        UsbBackendOption::Nusb => "WebUSB (nusb)",
        #[cfg(feature = "serialport")]
        UsbBackendOption::Vcom => "WebSerial (vcom)",
        #[cfg(feature = "mock")]
        UsbBackendOption::Mock => "Mock Device (Debug)",
        other => other.to_str(),
    }
}

/// Returns the supported USB backend options as `{ id, label }` objects, in preference order.
#[wasm_bindgen]
pub fn get_backend_options() -> Result<js_sys::Array, JsValue> {
    let options = js_sys::Array::new();
    for &backend in UsbBackendOption::ALL {
        let obj = js_sys::Object::new();
        js_sys::Reflect::set(&obj, &"id".into(), &backend.to_str().into())?;
        js_sys::Reflect::set(&obj, &"label".into(), &backend_label(backend).into())?;
        options.push(&obj);
    }
    Ok(options)
}

/// Prompts the browser's device picker for a Samsung device in Download Mode.
#[wasm_bindgen]
pub async fn pair_download_device(backend_str: Option<String>) -> Result<(), JsValue> {
    let backend = parse_backend(backend_str.as_deref())?;
    request_device(backend).await.map_err(to_js_err)
}

/// Prompts the browser's device picker for any Samsung device in normal mode (for AT reboot).
#[wasm_bindgen]
pub async fn pair_samsung_device(backend_str: Option<String>) -> Result<(), JsValue> {
    let backend = parse_backend(backend_str.as_deref())?;
    request_reboot_device(backend).await.map_err(to_js_err)
}

/// Detects a Download Mode device and queries DVIF device info.
///
/// Returns `{ model?, salesCode?, bootloaderVersion?, fields }`, where `fields` is an array of
/// `[label, value]` pairs in display order. `fields` is empty if the device did not report any DVIF info.
#[wasm_bindgen]
pub async fn detect_download_device(
    backend_str: Option<String>,
    wait: bool,
) -> Result<JsValue, JsValue> {
    let backend = parse_backend(backend_str.as_deref())?;
    let transport = create_backend(backend, wait).await.map_err(to_js_err)?;
    let mut connection = OdinConnection::open(transport);

    let info = connection.query_device_info().await.ok();
    let fields = js_sys::Array::new();
    for (label, value) in info.iter().flat_map(|info| info.fields()) {
        fields.push(&js_sys::Array::of2(&label.into(), &value.into()));
    }

    let obj = js_sys::Object::new();
    if let Some(info) = info {
        if let Some(model) = info.model {
            js_sys::Reflect::set(&obj, &"model".into(), &model.into())?;
        }
        if let Some(sales_code) = info.sales_code {
            js_sys::Reflect::set(&obj, &"salesCode".into(), &sales_code.into())?;
        }
        if let Some(bootloader_version) = info.bootloader_version {
            js_sys::Reflect::set(
                &obj,
                &"bootloaderVersion".into(),
                &bootloader_version.into(),
            )?;
        }
    }
    js_sys::Reflect::set(&obj, &"fields".into(), &fields)?;
    Ok(obj.into())
}

/// Reboots a normal-mode/AT-mode Samsung device into Download Mode using `AT+SUDDLMOD=0,0\r`.
/// Returns `true` if the AT reboot command was sent, or `false` if the device is already in Download Mode.
#[wasm_bindgen]
pub async fn reboot_to_download_at(backend_str: Option<String>) -> Result<bool, JsValue> {
    let backend = parse_backend(backend_str.as_deref())?;
    match reboot_download(backend).await.map_err(to_js_err)? {
        DownloadModeReboot::Sent => Ok(true),
        DownloadModeReboot::AlreadyInDownloadMode => Ok(false),
    }
}

/// Opens an Odin session on a Download Mode device and reboots it (`download` or `normal`).
#[wasm_bindgen]
pub async fn reboot_from_odin(
    backend_str: Option<String>,
    reboot_mode: String,
    wait: bool,
) -> Result<(), JsValue> {
    let backend = parse_backend(backend_str.as_deref())?;
    let mode = parse_reboot_mode(&reboot_mode);

    let transport = create_backend(backend, wait).await.map_err(to_js_err)?;
    let mut session = OdinConnection::open(transport)
        .begin_session()
        .await
        .map_err(to_js_err)?;
    session.finish(mode).await.map_err(to_js_err)
}

/// Connects to a Download Mode device, downloads its PIT, and applies `reboot_mode`.
///
/// Returns `{ text, data }`: the formatted PIT table and the raw PIT bytes as a `Uint8Array`.
#[wasm_bindgen]
pub async fn print_pit(
    backend_str: Option<String>,
    reboot_mode: String,
    wait: bool,
) -> Result<JsValue, JsValue> {
    let backend = parse_backend(backend_str.as_deref())?;
    let mode = parse_reboot_mode(&reboot_mode);

    let transport = create_backend(backend, wait).await.map_err(to_js_err)?;
    let mut session = OdinConnection::open(transport)
        .begin_session()
        .await
        .map_err(to_js_err)?;

    let pit_res = match session.receive_pit_info().await {
        Ok(pit_bytes) => PitData::from_bytes(&pit_bytes)
            .map(|pit_data| (pit_data, pit_bytes))
            .map_err(|e| JsValue::from_str(&format!("Failed to unpack device's PIT file: {e}"))),
        Err(e) => Err(to_js_err(e)),
    };

    let finish_res = session.finish(mode).await.map_err(to_js_err);
    let (pit_data, pit_bytes) = pit_res?;
    finish_res?;

    let obj = js_sys::Object::new();
    js_sys::Reflect::set(&obj, &"text".into(), &format!("{pit_data}").into())?;
    js_sys::Reflect::set(
        &obj,
        &"data".into(),
        &js_sys::Uint8Array::from(pit_bytes.as_slice()).into(),
    )?;
    Ok(obj.into())
}

/// Verifies the trailing MD5 checksum appended to `.tar.md5` package files using `samloader_odin`.
#[wasm_bindgen]
pub async fn verify_package_md5(file: JsValue) -> Result<(), JsValue> {
    let reader = extract_reader_from_js(&file)?;
    let filename =
        extract_explicit_name_from_js(&file).unwrap_or_else(|| "package.tar.md5".to_string());
    verify_md5_footer(reader, &filename)
        .await
        .map_err(to_js_err)
}

/// Options for [`prepare_flash`], mirroring the CLI's flash options. Constructed in
/// JavaScript with `new FlashOptions()` and set field by field.
#[wasm_bindgen]
#[derive(Default)]
pub struct FlashOptions {
    /// Reboot mode after flashing: "normal" (default), "download" or "none".
    #[wasm_bindgen(getter_with_clone)]
    pub reboot: Option<String>,
    /// Performs a NAND erase of USERDATA before flashing.
    pub erase: bool,
    /// Disables dm-verity in the flashed vbmeta images.
    pub disable_verity: bool,
    /// Disables AVB verification in the flashed vbmeta images.
    pub disable_verification: bool,
    /// Allows images larger than their PIT partitions.
    pub skip_size_check: bool,
    /// Sales code (CSC) to set on the device.
    #[wasm_bindgen(getter_with_clone)]
    pub sales_code: Option<String>,
    /// File or partition names to exclude from flashing.
    #[wasm_bindgen(getter_with_clone)]
    pub skip: Vec<String>,
}

#[wasm_bindgen]
impl FlashOptions {
    /// Creates options with every setting at its default.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Odin package slots, in the order the CLI passes them to `FlashRequest::packages`.
const PACKAGE_SLOTS: [&str; 5] = ["BL", "AP", "CP", "CSC", "USERDATA"];
/// Input key for the PIT file.
const PIT_SLOT: &str = "PIT";
/// Input key for the array of individual partition images.
const PARTITIONS_KEY: &str = "partitions";

/// Returns the value of `key` in `obj`, or `None` if it is missing, `null` or `undefined`.
fn get_present(obj: &js_sys::Object, key: &str) -> Result<Option<JsValue>, JsValue> {
    let val = js_sys::Reflect::get(obj, &JsValue::from_str(key))?;
    Ok((!val.is_null() && !val.is_undefined()).then_some(val))
}

/// A validated flash, ready to be executed on a device. Created by [`prepare_flash`].
#[wasm_bindgen]
pub struct FlashJob {
    prepared: PreparedFlash<JsReader, JsReader>,
    erase: bool,
}

#[wasm_bindgen]
impl FlashJob {
    /// Returns whether the flash list writes userdata, which wipes the device's data.
    pub fn flashes_userdata(&self) -> bool {
        self.prepared.flashes_userdata()
    }

    /// Returns whether a NAND erase of USERDATA was requested, which wipes the device's data.
    pub fn erases_userdata(&self) -> bool {
        self.erase
    }

    /// Connects to a Samsung Download Mode device and executes the flash, consuming the job.
    pub async fn execute(self, backend_str: Option<String>, wait: bool) -> Result<(), JsValue> {
        let backend = parse_backend(backend_str.as_deref())?;
        let transport = create_backend(backend, wait).await.map_err(to_js_err)?;
        let mut session = OdinConnection::open(transport)
            .begin_session()
            .await
            .map_err(to_js_err)?;
        self.prepared.execute(&mut session).await.map_err(to_js_err)
    }
}

/// Validates and indexes firmware package files without connecting to a device.
#[wasm_bindgen]
pub async fn prepare_flash(
    files: js_sys::Object,
    options: FlashOptions,
) -> Result<FlashJob, JsValue> {
    // Like the CLI, the slot alone decides how an input is used: package slots are
    // always TAR packages (`--bl`, `--ap`, ...), the PIT slot is always the PIT
    // (`--pit`), and `partitions` are always raw images (`-p` / `-f`).
    for key in js_sys::Object::keys(&files).iter() {
        let key = key.as_string().unwrap_or_default();
        if !PACKAGE_SLOTS.contains(&key.as_str()) && key != PIT_SLOT && key != PARTITIONS_KEY {
            return Err(JsValue::from_str(&format!("Unknown flash input \"{key}\"")));
        }
    }

    let mut packages_vec: Vec<(String, JsReader)> = Vec::new();
    for slot in PACKAGE_SLOTS {
        if let Some(val) = get_present(&files, slot)? {
            let name = extract_explicit_name_from_js(&val).unwrap_or_else(|| slot.to_string());
            packages_vec.push((name, extract_reader_from_js(&val)?));
        }
    }

    let mut pit_bytes: Option<Vec<u8>> = None;
    if let Some(val) = get_present(&files, PIT_SLOT)? {
        let mut bytes = Vec::new();
        extract_reader_from_js(&val)?
            .read_to_end(&mut bytes)
            .await
            .map_err(to_js_err)?;
        pit_bytes = Some(bytes);
    }

    let mut partitions_vec: Vec<(PartitionTarget, String, JsReader)> = Vec::new();
    if let Some(val) = get_present(&files, PARTITIONS_KEY)? {
        if !js_sys::Array::is_array(&val) {
            return Err(JsValue::from_str("\"partitions\" must be an array"));
        }
        let arr: js_sys::Array = val.unchecked_into();
        for entry_js in arr.iter() {
            if entry_js.is_null() || entry_js.is_undefined() {
                continue;
            }
            let reader = extract_reader_from_js(&entry_js)?;
            let filename = extract_explicit_name_from_js(&entry_js)
                .ok_or_else(|| JsValue::from_str("Partition entry is missing a filename"))?;
            let target_partition = extract_explicit_partition_from_js(&entry_js);
            partitions_vec.push((target_partition, filename, reader));
        }
    }

    let reboot_mode = options
        .reboot
        .as_deref()
        .map_or(RebootMode::Normal, parse_reboot_mode);
    let sales_code = options
        .sales_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut req = FlashRequest::new()
        .erase(options.erase)
        .reboot_mode(reboot_mode)
        .disable_verity(options.disable_verity)
        .disable_verification(options.disable_verification)
        .skip_size_check(options.skip_size_check)
        .skip(&options.skip)
        .sales_code(sales_code);

    if let Some(pit) = pit_bytes {
        req = req.pit(pit);
    }

    let prepared = req
        .packages(packages_vec)
        .partitions(partitions_vec)
        .prepare()
        .await
        .map_err(to_js_err)?;

    Ok(FlashJob {
        prepared,
        erase: options.erase,
    })
}
