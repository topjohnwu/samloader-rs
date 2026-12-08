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

use crate::Error;
use fast_md5::Md5;
use roxmltree::{Document, Node};
use std::collections::HashMap;

fn get_logic_check(inp: &str, nonce: &str) -> String {
    let mut out = String::new();
    for c in nonce.chars() {
        let idx = (c as u32) & 0xf;
        if let Some(ch) = inp.chars().nth(idx as usize) {
            out.push(ch);
        } else {
            out.push('.');
        }
    }
    out
}

/// Firmware version information parsed from server responses (e.g., `version.xml` or `history.xml`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionInfo {
    /// The latest available stable firmware version string.
    pub latest: String,
    /// A list of previous stable firmware version strings, sorted from newer build to older build.
    pub previous: Vec<String>,
    /// A list of beta firmware version strings, sorted from newer build to older build.
    pub beta: Vec<String>,
}

pub(crate) fn normalize_version(v: &str) -> String {
    let mut parts: Vec<&str> = v.split('/').collect();
    if parts.len() == 3 {
        parts.push(parts[0]);
    }
    if parts.len() >= 3 && parts[2].is_empty() {
        parts[2] = parts[0];
    }
    parts.join("/")
}

pub(crate) fn parse_version_xml(xml: &str) -> crate::Result<VersionInfo> {
    let doc = Document::parse(xml).map_err(|e| Error::InvalidResponse(e.to_string()))?;

    let latest = doc
        .descendants()
        .find(|n| n.has_tag_name("latest"))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_version)
        .ok_or_else(|| Error::InvalidResponse("missing latest version in version.xml".into()))?;

    let mut upgrade_entries = Vec::new();
    if let Some(upgrade_node) = doc.descendants().find(|n| n.has_tag_name("upgrade")) {
        for value_node in upgrade_node.children().filter(|n| n.has_tag_name("value")) {
            if let Some(text) = value_node.text() {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let rcount = value_node
                        .attribute("rcount")
                        .and_then(|a| a.parse::<u64>().ok())
                        .unwrap_or(0);
                    let fwsize = value_node
                        .attribute("fwsize")
                        .and_then(|a| a.parse::<u64>().ok())
                        .unwrap_or(0);

                    upgrade_entries.push((rcount, fwsize, normalize_version(trimmed)));
                }
            }
        }
    }

    upgrade_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let previous: Vec<String> = upgrade_entries
        .into_iter()
        .map(|(_, _, version)| version)
        .collect();

    Ok(VersionInfo {
        latest,
        previous,
        beta: Vec::new(),
    })
}

pub(crate) fn binary_inform_req_xml(model: &str, region: &str, fw: &str, nonce: &str) -> String {
    let logic_check = get_logic_check(fw, nonce);

    format!(
        r#"<FUSMsg>
<FUSHdr><ProtoVer>1.0</ProtoVer><SessionID>0</SessionID><MsgID>1</MsgID></FUSHdr>
<FUSBody>
    <Put>
        <CmdID>1</CmdID>
        <ACCESS_MODE><Data>1</Data></ACCESS_MODE>
        <BINARY_NATURE><Data>1</Data></BINARY_NATURE>
        <REQUEST_TYPE><Data>2</Data></REQUEST_TYPE>
        <LOGIC_CHECK><Data>{logic_check}</Data></LOGIC_CHECK>
        <BINARY_SW_VERSION><Data>{fw}</Data></BINARY_SW_VERSION>
        <BINARY_LOCAL_CODE><Data>{region}</Data></BINARY_LOCAL_CODE>
        <BINARY_MODEL_NAME><Data>{model}</Data></BINARY_MODEL_NAME>
    </Put>
    <Get>
        <CmdID>2</CmdID>
        <BINARY_SW_VERSION></BINARY_SW_VERSION>
    </Get>
</FUSBody>
</FUSMsg>"#
    )
}

pub(crate) fn binary_init_req_xml(
    filename: &str,
    nonce: &str,
    fw: &str,
    model_type: &str,
    region: &str,
) -> String {
    let char_count = filename.chars().count();
    let start = char_count.saturating_sub(25);
    let end = char_count.saturating_sub(9);
    let checkinp: String = filename.chars().skip(start).take(end - start).collect();

    let logic_check = get_logic_check(&checkinp, nonce);

    format!(
        r#"<FUSMsg>
<FUSHdr><ProtoVer>1.0</ProtoVer><SessionID>0</SessionID><MsgID>1</MsgID></FUSHdr>
<FUSBody>
    <Put>
        <BINARY_NAME><Data>{filename}</Data></BINARY_NAME>
        <BINARY_SW_VERSION><Data>{fw}</Data></BINARY_SW_VERSION>
        <DEVICE_LOCAL_CODE><Data>{region}</Data></DEVICE_LOCAL_CODE>
        <DEVICE_MODEL_TYPE><Data>{model_type}</Data></DEVICE_MODEL_TYPE>
        <LOGIC_CHECK><Data>{logic_check}</Data></LOGIC_CHECK>
    </Put>
</FUSBody>
</FUSMsg>"#
    )
}

pub(crate) fn history_req_xml(model: &str, region: &str) -> String {
    format!(
        r#"<FUSMsg>
<FUSHdr><ProtoVer>1.0</ProtoVer><SessionID>0</SessionID><MsgID>1</MsgID></FUSHdr>
<FUSBody>
    <Put>
        <CmdID>1</CmdID>
        <ACCESS_MODE><Data>1</Data></ACCESS_MODE>
        <BINARY_LOCAL_CODE><Data>{region}</Data></BINARY_LOCAL_CODE>
        <BINARY_MODEL_NAME><Data>{model}</Data></BINARY_MODEL_NAME>
    </Put>
</FUSBody>
</FUSMsg>"#
    )
}

fn parse_xml_status(doc: &Document) -> crate::Result<()> {
    let status_str = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("FUSBody"))
        .and_then(|n| n.children().find(|n| n.has_tag_name("Results")))
        .and_then(|n| n.children().find(|n| n.has_tag_name("Status")))
        .and_then(|n| n.text())
        .ok_or_else(|| Error::InvalidResponse("missing FUSBody/Results/Status".into()))?;

    if status_str != "200" && status_str != "S00" {
        return Err(Error::ServerStatus {
            status: status_str.to_string(),
        });
    }

    Ok(())
}

pub(crate) fn check_xml_status(xml: &str) -> crate::Result<()> {
    let doc = Document::parse(xml).map_err(|e| Error::InvalidResponse(e.to_string()))?;
    parse_xml_status(&doc)
}

pub(crate) fn is_s3_not_found_xml(xml: &str) -> bool {
    Document::parse(xml).ok().is_some_and(|doc| {
        let root = doc.root_element();
        root.has_tag_name("Error")
            && root
                .children()
                .find(|n| n.has_tag_name("Code"))
                .and_then(|n| n.text())
                .is_some_and(|code| matches!(code.trim(), "AccessDenied" | "NoSuchKey"))
    })
}

fn get_xml_node_data<'a>(node: Node<'a, 'a>) -> HashMap<&'a str, &'a str> {
    let mut kv = HashMap::new();
    for n in node.descendants().filter(|n| n.has_tag_name("Data")) {
        if let Some(v) = n.text()
            && let Some(parent) = n.parent()
        {
            kv.insert(parent.tag_name().name(), v);
        }
    }
    kv
}

fn update_len_prefixed(hasher: &mut Md5, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

/// Resolved metadata for a firmware binary package returned by FUS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryInform {
    pub(crate) version: String,
    pub(crate) filename: String,
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) key: [u8; 16],
    pub(crate) model_type: String,
    pub(crate) region: String,
}

impl BinaryInform {
    /// Returns the firmware build version identifier (e.g., `PDA/CSC/PHONE/PHONE`).
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the encrypted firmware file name on the server.
    pub fn filename(&self) -> &str {
        &self.filename
    }

    /// Returns the firmware file name with any trailing `.enc4` or `.enc2` suffix stripped.
    pub fn decrypted_filename(&self) -> &str {
        self.filename
            .strip_suffix(".enc4")
            .or_else(|| self.filename.strip_suffix(".enc2"))
            .unwrap_or(&self.filename)
    }

    /// Returns the encrypted size of the firmware binary package on the server in bytes.
    pub const fn encrypted_size(&self) -> u64 {
        self.size
    }

    /// Inclusive byte length range of the decrypted payload.
    ///
    /// Encrypted FUS files may include up to 16 trailing PKCS#7 padding bytes
    /// stripped at EOF, so non-empty packages have bounds `size.saturating_sub(16)..=size`.
    pub const fn decrypted_size_bounds(&self) -> std::ops::RangeInclusive<u64> {
        if self.size == 0 {
            0..=0
        } else {
            self.size.saturating_sub(16)..=self.size
        }
    }

    /// Computes a stable 128-bit identity fingerprint for this firmware binary package,
    /// suitable for binding persisted resume checkpoints to a specific build.
    pub fn fingerprint(&self) -> [u8; 16] {
        let mut hasher = Md5::new();
        update_len_prefixed(&mut hasher, self.version.as_bytes());
        update_len_prefixed(&mut hasher, self.filename.as_bytes());
        update_len_prefixed(&mut hasher, self.path.as_bytes());
        hasher.update(&self.size.to_le_bytes());
        hasher.update(&self.key);
        update_len_prefixed(&mut hasher, self.model_type.as_bytes());
        update_len_prefixed(&mut hasher, self.region.as_bytes());
        hasher.finalize()
    }

    pub(crate) fn parse(xml: &str) -> crate::Result<BinaryInform> {
        let missing = |field: &str| Error::InvalidResponse(format!("missing {field}"));
        let doc = Document::parse(xml).map_err(|e| Error::InvalidResponse(e.to_string()))?;
        parse_xml_status(&doc)?;
        let kv = get_xml_node_data(doc.root());

        let fw_ver = kv
            .get("BINARY_SW_VERSION")
            .or_else(|| kv.get("LATEST_FW_VERSION"))
            .copied()
            .ok_or_else(|| missing("BINARY_SW_VERSION"))?;
        let filename = kv
            .get("BINARY_NAME")
            .copied()
            .ok_or_else(|| missing("BINARY_NAME"))?;
        let region = kv
            .get("BINARY_LOCAL_CODE")
            .or_else(|| kv.get("DEVICE_LOCAL_CODE"))
            .copied()
            .ok_or_else(|| missing("BINARY_LOCAL_CODE"))?;

        let key = if filename.ends_with(".enc2") {
            let model = kv
                .get("BINARY_MODEL_NAME")
                .or_else(|| kv.get("DEVICE_MODEL_NAME"))
                .copied()
                .or_else(|| filename.split('_').next())
                .ok_or_else(|| missing("BINARY_MODEL_NAME"))?;
            let dec_str = format!("{region}:{model}:{fw_ver}");
            fast_md5::digest(dec_str.as_bytes())
        } else {
            let logic_val = kv
                .get("LOGIC_VALUE_FACTORY")
                .or_else(|| kv.get("LOGIC_VALUE_HOME"))
                .copied()
                .ok_or_else(|| missing("LOGIC_VALUE"))?;
            let key = get_logic_check(fw_ver, logic_val);
            fast_md5::digest(key.as_bytes())
        };

        let path = kv
            .get("MODEL_PATH")
            .copied()
            .ok_or_else(|| missing("MODEL_PATH"))?;
        let size = kv
            .get("BINARY_BYTE_SIZE")
            .copied()
            .ok_or_else(|| missing("BINARY_BYTE_SIZE"))?
            .parse()
            .map_err(|_| Error::InvalidResponse("invalid BINARY_BYTE_SIZE".into()))?;
        let model_type = kv
            .get("DEVICE_MODEL_TYPE")
            .copied()
            .ok_or_else(|| missing("DEVICE_MODEL_TYPE"))?;

        Ok(Self {
            version: fw_ver.to_owned(),
            filename: filename.to_owned(),
            path: path.to_owned(),
            size,
            key,
            model_type: model_type.to_owned(),
            region: region.to_owned(),
        })
    }
}

struct BinaryInfo<'a> {
    sw_version: &'a str,
    index: &'a str,
    sequence: i64,
    open_date: &'a str,
}

impl<'a> BinaryInfo<'a> {
    fn parse(kv: &HashMap<&'a str, &'a str>) -> Option<Self> {
        Some(Self {
            sw_version: *kv.get("BINARY_SW_VERSION")?,
            index: *kv.get("BINARY_INDEX")?,
            sequence: kv.get("BINARY_SEQUENCE")?.parse().ok()?,
            open_date: kv.get("BINARY_OPEN_DATE").copied().unwrap_or(""),
        })
    }
}

pub(crate) fn parse_history_xml(xml: &str) -> crate::Result<VersionInfo> {
    let doc = Document::parse(xml).map_err(|e| Error::InvalidResponse(e.to_string()))?;
    let mut consolidated: HashMap<(&str, &str, i64), BinaryInfo<'_>> = HashMap::new();

    for node in doc.descendants().filter(|n| n.has_tag_name("BINARY_INFO")) {
        let kv = get_xml_node_data(node);
        if let Some(entry) = BinaryInfo::parse(&kv) {
            let key = (entry.sw_version, entry.index, entry.sequence);
            consolidated
                .entry(key)
                .and_modify(|existing| {
                    if entry.open_date > existing.open_date {
                        existing.open_date = entry.open_date;
                    }
                })
                .or_insert(entry);
        }
    }

    if consolidated.is_empty() {
        return Err(Error::InvalidResponse(
            "no firmware entries in history.xml".into(),
        ));
    }

    // Chronological Sorting (Newest First)
    let mut sorted_entries: Vec<BinaryInfo<'_>> = consolidated.into_values().collect();
    sorted_entries.sort_unstable_by(|a, b| {
        b.sequence
            .cmp(&a.sequence)
            .then_with(|| b.open_date.cmp(a.open_date))
    });

    let (stable_entries, beta_entries): (Vec<BinaryInfo<'_>>, Vec<BinaryInfo<'_>>) =
        sorted_entries.into_iter().partition(|e| e.index != "90");

    let mut previous: Vec<String> = stable_entries
        .into_iter()
        .map(|e| normalize_version(e.sw_version))
        .collect();
    previous.dedup();

    let mut beta: Vec<String> = beta_entries
        .into_iter()
        .map(|e| normalize_version(e.sw_version))
        .collect();
    beta.dedup();

    if previous.is_empty() {
        return Err(Error::InvalidResponse(
            "no stable firmware versions in history.xml".into(),
        ));
    }

    let latest = previous.remove(0);

    Ok(VersionInfo {
        latest,
        previous,
        beta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version_xml() {
        let xml_content = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/version.xml"
        ));

        let info = parse_version_xml(xml_content).unwrap();
        assert_eq!(
            info.latest,
            "S931U1UESACZE1/S931U1OYMACZE1/S931U1UESACZE1/S931U1UESACZE1"
        );
        assert_eq!(info.previous.len(), 15);
        assert_eq!(
            info.previous[0],
            "S931U1UES8BZBB/S931U1OYM8BZBB/S931U1UES8BZBB/S931U1UES8BZBB"
        );
        assert_eq!(
            info.previous[13],
            "S931U1UEU1AYB3/S931U1OYM1AYB3/S931U1UEU1AYB3/S931U1UEU1AYB3"
        );
        assert_eq!(
            info.previous[14],
            "S931U1UEU1AYA1/S931U1OYM1AYA1/S931U1UEU1AYA1/S931U1UEU1AYA1"
        );
        assert!(info.beta.is_empty());
    }

    #[test]
    fn test_parse_history_xml() {
        let xml_content = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-data/history.xml"
        ));

        let info = parse_history_xml(xml_content).unwrap();
        assert_eq!(
            info.latest,
            "S931U1UEUACZF1/S931U1OYMACZF1/S931U1UEUACZF1/S931U1UEUACZF1"
        );
        assert_eq!(info.previous.len(), 18);
        assert_eq!(
            info.previous[17],
            "S931U1UEU1AYA1/S931U1OYM1AYA1/S931U1UEU1AYA1/S931U1UEU1AYA1"
        );
        assert_eq!(
            info.previous[16],
            "S931U1UEU1AYB3/S931U1OYM1AYB3/S931U1UEU1AYB3/S931U1UEU1AYB3"
        );
        assert_eq!(
            info.previous[1],
            "S931U1UEU9CZDP/S931U1OYM9CZDP/S931U1UEU9CZDP/S931U1UEU9CZDP"
        );
        assert_eq!(info.beta.len(), 11);
        assert_eq!(
            info.beta[10],
            "S931U1UEU7ZYL8/S931U1OYM7ZYL8/S931U1UEU7CYL8/S931U1UEU7ZYL8"
        );
        assert_eq!(
            info.beta[0],
            "S931U1UES9BZBH/S931U1OYM9BZBH/S931U1UES9BZBH/S931U1UES9BZBHZ"
        );
    }

    #[test]
    fn test_parse_binary_inform_enc2() {
        let xml = r#"<FUSMsg>
<FUSBody>
    <Results><Status>S00</Status></Results>
    <Put>
        <BINARY_NAME><Data>GT-I9305_XSP_10_20140109111610_rk8g0x6leq_fac.zip.enc2</Data></BINARY_NAME>
        <BINARY_BYTE_SIZE><Data>1029656336</Data></BINARY_BYTE_SIZE>
        <BINARY_LOCAL_CODE><Data>XSP</Data></BINARY_LOCAL_CODE>
        <BINARY_MODEL_NAME><Data>GT-I9305</Data></BINARY_MODEL_NAME>
        <BINARY_SW_VERSION><Data>I9305XXUEML8/I9305QLBEML4/I9305XXUEMK1/I9305XXUEML8</Data></BINARY_SW_VERSION>
        <DEVICE_MODEL_TYPE><Data>9</Data></DEVICE_MODEL_TYPE>
        <MODEL_PATH><Data>/neofus/9/</Data></MODEL_PATH>
        <LOGIC_VALUE_FACTORY><Data></Data></LOGIC_VALUE_FACTORY>
        <LOGIC_VALUE_HOME><Data></Data></LOGIC_VALUE_HOME>
    </Put>
</FUSBody>
</FUSMsg>"#;

        let info = BinaryInform::parse(xml).expect("Failed to parse enc2 inform");
        assert_eq!(
            info.filename(),
            "GT-I9305_XSP_10_20140109111610_rk8g0x6leq_fac.zip.enc2"
        );
        assert_eq!(
            info.decrypted_filename(),
            "GT-I9305_XSP_10_20140109111610_rk8g0x6leq_fac.zip"
        );
        assert_eq!(info.encrypted_size(), 1029656336);
        assert_eq!(info.decrypted_size_bounds(), 1029656320..=1029656336);
        assert_eq!(info.region, "XSP");
        assert_eq!(info.model_type, "9");
        assert_eq!(info.path, "/neofus/9/");
        assert_eq!(
            info.key,
            fast_md5::digest(b"XSP:GT-I9305:I9305XXUEML8/I9305QLBEML4/I9305XXUEMK1/I9305XXUEML8")
        );
    }

    #[test]
    fn test_parse_binary_inform_enc4_and_fingerprint() {
        let xml = r#"<FUSMsg>
<FUSBody>
    <Results><Status>S00</Status></Results>
    <Put>
        <BINARY_NAME><Data>SM-S931U1_1_20240101000000_abcdefghij_fac.zip.enc4</Data></BINARY_NAME>
        <BINARY_BYTE_SIZE><Data>5000000000</Data></BINARY_BYTE_SIZE>
        <BINARY_LOCAL_CODE><Data>XAA</Data></BINARY_LOCAL_CODE>
        <BINARY_MODEL_NAME><Data>SM-S931U1</Data></BINARY_MODEL_NAME>
        <BINARY_SW_VERSION><Data>S931U1UEU1AWF1/S931U1OYM1AWF1/S931U1UEU1AWF1/S931U1UEU1AWF1</Data></BINARY_SW_VERSION>
        <DEVICE_MODEL_TYPE><Data>9</Data></DEVICE_MODEL_TYPE>
        <MODEL_PATH><Data>/neofus/9/</Data></MODEL_PATH>
        <LOGIC_VALUE_FACTORY><Data>1234567890abcdef</Data></LOGIC_VALUE_FACTORY>
    </Put>
</FUSBody>
</FUSMsg>"#;

        let info = BinaryInform::parse(xml).expect("Failed to parse enc4 inform");
        assert_eq!(
            info.version(),
            "S931U1UEU1AWF1/S931U1OYM1AWF1/S931U1UEU1AWF1/S931U1UEU1AWF1"
        );
        assert_eq!(
            info.filename(),
            "SM-S931U1_1_20240101000000_abcdefghij_fac.zip.enc4"
        );
        assert_eq!(
            info.decrypted_filename(),
            "SM-S931U1_1_20240101000000_abcdefghij_fac.zip"
        );
        assert_eq!(info.encrypted_size(), 5000000000);
        assert_eq!(info.decrypted_size_bounds(), 4999999984..=5000000000);
        assert_eq!(info.region, "XAA");
        assert_eq!(info.key, fast_md5::digest(b"931U1UEU1S931U1U"));

        let mut empty = info.clone();
        empty.size = 0;
        assert_eq!(empty.decrypted_size_bounds(), 0..=0);

        let mut mutated = info.clone();
        mutated.size += 16;
        assert_eq!(info.fingerprint(), info.fingerprint());
        assert_ne!(info.fingerprint(), mutated.fingerprint());
    }

    #[test]
    fn test_parse_binary_inform_errors() {
        let status_xml =
            r#"<FUSMsg><FUSBody><Results><Status>S01</Status></Results></FUSBody></FUSMsg>"#;
        assert!(matches!(
            check_xml_status(status_xml),
            Err(Error::ServerStatus { status }) if status == "S01"
        ));
        assert!(matches!(
            BinaryInform::parse(status_xml),
            Err(Error::ServerStatus { status }) if status == "S01"
        ));

        let ok_xml =
            r#"<FUSMsg><FUSBody><Results><Status>S00</Status></Results></FUSBody></FUSMsg>"#;
        assert!(check_xml_status(ok_xml).is_ok());
        assert!(matches!(
            BinaryInform::parse(ok_xml),
            Err(Error::InvalidResponse(_))
        ));
    }
}
