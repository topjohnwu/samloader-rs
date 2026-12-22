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

//! Regional FUS servers and Samsung's IP lookup.

use crate::http::{HttpClient, HttpMethod, HttpRequest, HttpResponse, ensure_success};
use crate::{Error, Result};
use futures::io::AsyncReadExt;

const GATEWAY: &str = "https://neofusgate.samsung.com.cn/api/ipaddr";
const MAX_RESPONSE: u64 = 64 * 1024;
// The lowercase literal selects China; a missing country code does not.
const UNKNOWN_COUNTRY_CODE: &str = "unknown";

/// A pair of FUS control and firmware download origins, independent of the device CSC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FusRoute {
    /// Samsung's global service.
    Global,
    /// Samsung's mainland China service.
    China,
}

impl FusRoute {
    pub(crate) fn control_origin(self) -> &'static str {
        match self {
            Self::Global => "https://neofussvr.sslcs.cdngc.net",
            Self::China => "https://cnfussvr.sslcs.cdngc.net",
        }
    }

    pub(crate) fn download_origin(self) -> &'static str {
        match self {
            Self::Global => "https://cloud-neofussvr.samsungmobile.com",
            Self::China => "https://cloud-cnfussvr.sslcs.cdngc.net",
        }
    }

    /// Asks Samsung to select a service based on the caller's public IP.
    /// Use a separate HTTP client to keep this lookup independent of session cookies.
    pub async fn detect(client: &impl HttpClient) -> Result<Self> {
        let response = client
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: GATEWAY,
                headers: &[
                    ("Content-Type", "text/html; charset=UTF-8"),
                    ("X-FUS-Protocol-Ver", "2.0"),
                    (
                        "Authorization",
                        r#"FUS nonce="", signature="", nc="", type="", realm="""#,
                    ),
                ],
                body: None,
            })
            .await?;
        let mut xml = String::new();
        ensure_success(response)?
            .into_reader()
            .take(MAX_RESPONSE + 1)
            .read_to_string(&mut xml)
            .await?;
        if xml.len() as u64 > MAX_RESPONSE {
            return Err(Error::InvalidResponse(format!(
                "IP lookup data exceeds {} KiB",
                MAX_RESPONSE / 1024
            )));
        }
        Self::from_gateway_xml(&xml)
    }

    fn from_gateway_xml(xml: &str) -> Result<Self> {
        let invalid = || Error::InvalidResponse("malformed or missing IP lookup data".into());
        let doc = roxmltree::Document::parse(xml).map_err(|_| invalid())?;
        let root = doc.root_element();
        if root.tag_name().name() != "FUS_SNCD_IP" {
            return Err(invalid());
        }
        // Only direct children describe the IP. CN_LOCALCODE is a separate CSC list.
        let field = |name: &str| {
            root.children()
                .find(|node| node.has_tag_name(name))
                .and_then(|node| node.text())
                .unwrap_or("")
                .trim()
        };
        let target = field("TARGET_SERVER");
        let country = field("COUNTRY_CODE");
        if target.eq_ignore_ascii_case("cnfus")
            || country.eq_ignore_ascii_case("CN")
            || country == UNKNOWN_COUNTRY_CODE
        {
            Ok(Self::China)
        } else if !target.is_empty() || !country.is_empty() {
            Ok(Self::Global)
        } else {
            Err(invalid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{MockClient, MockResponse};
    use futures::executor::block_on;

    #[test]
    fn test_service_country_detection() {
        for (target, country, expected) in [
            ("CNFUS", "US", FusRoute::China),
            ("neofus", " cn ", FusRoute::China),
            ("", "unknown", FusRoute::China),
            ("neofus", "UNKNOWN", FusRoute::Global),
            ("neofus", "", FusRoute::Global),
            ("neofus", "US", FusRoute::Global),
        ] {
            let xml = format!(
                "<FUS_SNCD_IP><TARGET_SERVER>{target}</TARGET_SERVER>
                <COUNTRY_CODE>{country}</COUNTRY_CODE></FUS_SNCD_IP>"
            );
            assert_eq!(FusRoute::from_gateway_xml(&xml).unwrap(), expected);
        }
    }

    #[test]
    fn test_gateway_lookup() {
        let china = "<FUS_SNCD_IP><COUNTRY_CODE>CN</COUNTRY_CODE></FUS_SNCD_IP>";
        for (status, body, expected) in [
            (200, china.to_owned(), Some(FusRoute::China)),
            (503, china.to_owned(), None),
            (200, "<FUS_SNCD_IP/>".into(), None),
            (200, "<FUS_SNCD_IP><COUNTRY_CODE>CN".into(), None),
            (
                200,
                format!("{china}{}", " ".repeat(MAX_RESPONSE as usize)),
                None,
            ),
        ] {
            let client = MockClient::from_handler(move |req| {
                assert_eq!(req.method, HttpMethod::Get);
                assert_eq!(req.url, "https://neofusgate.samsung.com.cn/api/ipaddr");
                assert!(req.body.is_none());
                let response = MockResponse::with_status(status, body.as_bytes().to_vec());
                Box::pin(async move { Ok(response) })
            });
            assert_eq!(block_on(FusRoute::detect(&client)).ok(), expected);
        }
    }
}
