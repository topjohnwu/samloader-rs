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

//! FUS API client, version history queries, and authenticated [`DownloadSession`].

use crate::compat::MaybeSend;
use crate::data::DataSource;
use crate::decrypt::{AlignedRange, DecryptReader, decryptor, unpadded_block_len};
use crate::error::{Error, HttpError, Result};
#[cfg(not(target_arch = "wasm32"))]
use crate::http::ReqwestClient;
use crate::http::{HttpClient, HttpMethod, HttpRequest, HttpResponse, ensure_success};
use crate::{FusRoute, auth, xml};
use futures::io::{AsyncRead, AsyncReadExt};
use futures::lock::Mutex as AsyncMutex;
use std::io;
use std::ops::RangeBounds;
use std::sync::Mutex;
use xml::{BinaryInform, VersionInfo};

// Older Web and Android relays only accept this HTTP download origin.
const GLOBAL_HTTP_DOWNLOAD_ORIGIN: &str = "http://cloud-neofussvr.samsungmobile.com";
const FUS_USER_AGENT: &str = "SMART 2.0";

/// Queries and fetches the standard firmware `version.xml` document for the specified
/// device model and region.
async fn fetch_version_xml(
    client: &impl HttpClient,
    model: &str,
    region: &str,
) -> Result<VersionInfo> {
    let version_url =
        format!("https://fota-cloud-dn.ospserver.net:443/firmware/{region}/{model}/version.xml");
    let headers = [("User-Agent", "Kies2.0_FUS")];
    let resp = client
        .send(HttpRequest {
            method: HttpMethod::Get,
            url: &version_url,
            headers: &headers,
            body: None,
        })
        .await?;

    let not_found = || Error::FirmwareNotFound {
        model: model.to_owned(),
        region: region.to_owned(),
    };
    match resp.status() {
        404 => return Err(not_found()),
        403 => {
            if let Ok(body) = resp.into_text().await
                && xml::is_s3_not_found_xml(&body)
            {
                return Err(not_found());
            }
            return Err(HttpError::Status(403).into());
        }
        _ => {}
    }

    let version_xml = ensure_success(resp)?.into_text().await?;
    xml::parse_version_xml(&version_xml)
}

/// Fetches the historical list of released firmware versions for the target model and region
/// through the `SmartHistory.do` endpoint.
async fn fetch_smart_history(
    client: &impl HttpClient,
    origin: &str,
    model: &str,
    region: &str,
) -> Result<VersionInfo> {
    let auth_val = auth::format_history_auth_header(model);
    let req_xml = xml::history_req_xml(model, region);
    let headers = [
        ("Authorization", auth_val.as_str()),
        ("User-Agent", FUS_USER_AGENT),
    ];

    let resp = client
        .send(HttpRequest {
            method: HttpMethod::Post,
            url: &format!("{origin}/SmartHistory.do"),
            headers: &headers,
            body: Some(req_xml.as_bytes()),
        })
        .await?;
    let xml = ensure_success(resp)?.into_text().await?;

    xml::parse_history_xml(&xml)
}

/// Authentication token state. The download GET signs every request with
/// `nonce`/`auth`; these expire, so they live behind a lock and are shared
/// by reference across all download tasks (which only read them) and the
/// occasional reauthentication (which rewrites them). See [`FusClient`] and
/// [`DownloadSession`].
#[derive(Default)]
struct AuthState {
    auth: String,
    nonce: String,
}

impl AuthState {
    fn auth_header(&self) -> String {
        auth::format_auth_header(&self.nonce, &self.auth)
    }
}

/// Client coordinating API communication and security authentication
/// with the Samsung Firmware Update Server (FUS).
pub struct FusClient<C> {
    client: C,
    route: Option<FusRoute>,
    auth_state: Mutex<AuthState>,
    /// Serializes authenticated FUS control-plane RPCs across
    /// `ensure_nonce -> build XML (<LOGIC_CHECK>) -> POST -> nonce rotation`.
    rpc_lock: AsyncMutex<()>,
}

#[cfg(not(target_arch = "wasm32"))]
impl FusClient<ReqwestClient> {
    /// Creates a new `FusClient` using the default `ReqwestClient`.
    ///
    /// No network request is performed until an authenticated endpoint is called.
    pub fn new() -> Result<Self> {
        Ok(Self::with_client(ReqwestClient::new()?))
    }
}

impl<C: HttpClient> FusClient<C> {
    /// Creates a new `FusClient` backed by `client` without performing network I/O.
    pub fn with_client(client: C) -> Self {
        Self {
            client,
            route: None,
            auth_state: Mutex::new(AuthState::default()),
            rpc_lock: AsyncMutex::new(()),
        }
    }

    /// Selects paired HTTPS FUS and download servers before opening a session.
    /// Without an explicit route, the original global HTTP download URL is
    /// retained for compatibility with existing relays.
    pub fn with_route(mut self, route: FusRoute) -> Self {
        if self.route != Some(route) {
            // Nonces are scoped to the server that issued them.
            self.auth_state = Mutex::new(AuthState::default());
            self.route = Some(route);
        }
        self
    }

    fn control_origin(&self) -> &'static str {
        self.route.unwrap_or(FusRoute::Global).control_origin()
    }

    async fn generate_nonce_locked(&self) -> Result<String> {
        let resp = self
            .make_req("NF_SmartDownloadGenerateNonce.do", "")
            .await?;
        let nonce = resp
            .header("nonce")
            .filter(|n| !n.is_empty())
            .ok_or_else(|| {
                Error::InvalidResponse("missing nonce header in GenerateNonce response".into())
            })?;
        Ok(nonce.to_owned())
    }

    async fn ensure_nonce_locked(&self) -> Result<String> {
        let existing = {
            let state = self.auth_state.lock().unwrap();
            (!state.nonce.is_empty()).then(|| state.nonce.clone())
        };
        if let Some(nonce) = existing {
            return Ok(nonce);
        }
        self.generate_nonce_locked().await
    }

    /// Fetches the historical list of released firmware versions for the target model and region,
    /// reusing this client's underlying HTTP transport.
    pub async fn fetch_history(&self, model: &str, region: &str) -> Result<VersionInfo> {
        match fetch_smart_history(&self.client, self.control_origin(), model, region).await {
            Ok(info) => Ok(info),
            Err(_) => fetch_version_xml(&self.client, model, region).await,
        }
    }

    /// Queries the server for firmware binary metadata matching the requested model, region, and version.
    pub async fn fetch_binary_info(
        &self,
        model: &str,
        region: &str,
        version: &str,
    ) -> Result<BinaryInform> {
        let fw = xml::normalize_version(version);
        let resp = {
            let _guard = self.rpc_lock.lock().await;
            let nonce = self.ensure_nonce_locked().await?;
            let req_xml = xml::binary_inform_req_xml(model, region, &fw, &nonce);
            self.make_req("NF_SmartDownloadBinaryInform.do", &req_xml)
                .await?
        };
        let xml = resp.into_text().await?;
        BinaryInform::parse(&xml)
    }

    async fn make_req(
        &self,
        path: &str,
        data: &str,
    ) -> std::result::Result<C::Response, HttpError> {
        let url = format!("{}/{path}", self.control_origin());
        let auth_val = self.auth_state.lock().unwrap().auth_header();
        let headers = [
            ("Authorization", auth_val.as_str()),
            ("User-Agent", FUS_USER_AGENT),
        ];

        let resp = ensure_success(
            self.client
                .send(HttpRequest {
                    method: HttpMethod::Post,
                    url: &url,
                    headers: &headers,
                    body: Some(data.as_bytes()),
                })
                .await?,
        )?;

        if let Some(nonce) = resp.header("nonce").filter(|n| !n.is_empty()) {
            let mut state = self.auth_state.lock().unwrap();
            if nonce != state.nonce {
                state.nonce = nonce.to_string();
                state.auth = auth::decrypt_nonce(&state.nonce);
            }
        }

        Ok(resp)
    }

    async fn send_init_download_locked(&self, info: &BinaryInform) -> Result<C::Response> {
        let nonce = self.ensure_nonce_locked().await?;
        let init_xml = xml::binary_init_req_xml(
            &info.filename,
            &nonce,
            &info.version,
            &info.model_type,
            &info.region,
        );
        Ok(self
            .make_req("NF_SmartDownloadBinaryInitForMass.do", &init_xml)
            .await?)
    }

    async fn send_init_download(&self, info: &BinaryInform) -> Result<()> {
        let resp = {
            let _guard = self.rpc_lock.lock().await;
            self.send_init_download_locked(info).await?
        };
        let xml = resp.into_text().await?;
        xml::check_xml_status(&xml)
    }

    /// Requests a download authorization ticket from FUS for `info`, probes the
    /// final AES block to determine the exact unpadded payload length, and consumes
    /// this client into an active [`DownloadSession`].
    pub async fn init_download(self, info: BinaryInform) -> Result<DownloadSession<C>> {
        self.send_init_download(&info).await?;
        let mut session = DownloadSession {
            client: self,
            info,
            decrypted_size: 0,
            reauth_gen: AsyncMutex::new(0),
        };
        session.decrypted_size = session.probe_decrypted_size().await?;
        Ok(session)
    }
}

/// Active firmware download session holding an authenticated [`FusClient`]
/// and the resolved [`BinaryInform`] metadata.
pub struct DownloadSession<C> {
    client: FusClient<C>,
    info: BinaryInform,
    decrypted_size: u64,
    /// Reauthentication generation counter. It also serves as the lock that
    /// serializes reauth: a token expiry observed by many download tasks at
    /// once triggers a single refresh, and the rest reuse its result.
    reauth_gen: AsyncMutex<u64>,
}

impl<C> DownloadSession<C> {
    /// Returns the resolved firmware metadata for this download session.
    pub fn info(&self) -> &BinaryInform {
        &self.info
    }
}

impl<C: HttpClient> DownloadSession<C> {
    async fn probe_decrypted_size(&self) -> Result<u64> {
        let enc_size = self.info.size;
        if enc_size == 0 {
            return Ok(0);
        }
        if !enc_size.is_multiple_of(16) {
            return Err(Error::InvalidResponse(format!(
                "encrypted binary size ({enc_size}) is not a multiple of 16 bytes"
            )));
        }

        let resp = self
            .fetch_range_once(Some(enc_size - 16), Some(enc_size - 1))
            .await?;
        let mut block = [0u8; 16];
        resp.into_reader().read_exact(&mut block).await?;

        let mut dec = decryptor(&self.info.key);
        dec.decrypt_in_place(&mut block);

        let pad = 16 - unpadded_block_len(&block);
        Ok(enc_size - pad as u64)
    }

    async fn fetch_range_once(
        &self,
        start: Option<u64>,
        end: Option<u64>,
    ) -> std::result::Result<C::Response, HttpError> {
        let auth_val = self.client.auth_state.lock().unwrap().auth_header();
        let range_val = match (start, end) {
            (Some(s), Some(e)) => Some(format!("bytes={s}-{e}")),
            (None, Some(e)) => Some(format!("bytes=0-{e}")),
            (Some(s), None) => Some(format!("bytes={s}-")),
            (None, None) => None,
        };

        let mut headers = [
            ("Authorization", auth_val.as_str()),
            ("User-Agent", FUS_USER_AGENT),
            ("Range", ""),
        ];
        let headers = if let Some(range) = &range_val {
            headers[2].1 = range.as_str();
            &headers[..]
        } else {
            &headers[..2]
        };

        let origin = self
            .client
            .route
            .map_or(GLOBAL_HTTP_DOWNLOAD_ORIGIN, FusRoute::download_origin);
        let url = format!(
            "{origin}/NF_SmartDownloadBinaryForMass.do?file={}{}",
            self.info.path, self.info.filename
        );
        let resp = self
            .client
            .client
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: &url,
                headers,
                body: None,
            })
            .await?;

        let resp = ensure_success(resp)?;
        if self.client.route.is_some() {
            validate_download_response(&resp, start, end, self.info.size)?;
        } else if start.is_some_and(|s| s > 0) && resp.status() != 206 {
            // Older relays may not expose Content-Range, but must honor offsets.
            return Err(HttpError::Status(resp.status()));
        }
        Ok(resp)
    }

    /// Re-establish an expired session, rewriting the shared `nonce`/`auth`.
    async fn reauthenticate(&self, gen_seen: u64) {
        let mut generation = self.reauth_gen.lock().await;
        if *generation != gen_seen {
            return;
        }
        let init_resp = {
            let _guard = self.client.rpc_lock.lock().await;
            if self.client.generate_nonce_locked().await.is_err() {
                return;
            }
            match self.client.send_init_download_locked(&self.info).await {
                Ok(resp) => resp,
                Err(_) => return,
            }
        };
        if let Ok(xml) = init_resp.into_text().await
            && xml::check_xml_status(&xml).is_ok()
        {
            *generation += 1;
        }
    }
}

// Check the encrypted offsets before passing any bytes to the decryptor. A CDN
// can return a cached 206 for the wrong slice, even for a request without Range.
fn validate_download_response(
    resp: &impl HttpResponse,
    start: Option<u64>,
    end: Option<u64>,
    size: u64,
) -> std::result::Result<(), HttpError> {
    if start.is_none() && end.is_none() {
        return match resp.status() {
            200 => Ok(()),
            status => Err(HttpError::Status(status)),
        };
    }
    let first = start.unwrap_or(0);
    let last = end.unwrap_or(size - 1);
    let header = resp.header("Content-Range");
    if resp.status() != 206 || header.and_then(parse_content_range) != Some((first, last, size)) {
        return Err(HttpError::InvalidContentRange(format!(
            "expected HTTP 206 bytes {first}-{last}/{size}, got HTTP {} {}",
            resp.status(),
            header.unwrap_or("without Content-Range")
        )));
    }
    Ok(())
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (unit, range) = value.trim().split_once(' ')?;
    // HTTP byte positions are unsigned decimal digits; u64::from_str also accepts '+'.
    if !unit.eq_ignore_ascii_case("bytes") || range.contains('+') {
        return None;
    }
    let (bounds, size) = range.trim_start().split_once('/')?;
    let (first, last) = bounds.split_once('-')?;
    Some((first.parse().ok()?, last.parse().ok()?, size.parse().ok()?))
}

fn http_error_to_io(err: HttpError) -> io::Error {
    let kind = match &err {
        HttpError::Status(404) => io::ErrorKind::NotFound,
        HttpError::Status(403) => io::ErrorKind::PermissionDenied,
        HttpError::Status(400 | 416) => io::ErrorKind::InvalidInput,
        HttpError::Status(401 | 408 | 429 | 500..=599) => io::ErrorKind::Other,
        HttpError::Status(_) | HttpError::InvalidContentRange(_) => io::ErrorKind::InvalidData,
        HttpError::Backend(_) => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

impl<C: HttpClient> DataSource for DownloadSession<C> {
    fn size(&self) -> u64 {
        self.decrypted_size
    }

    async fn fetch_range(
        &self,
        range: impl RangeBounds<u64> + MaybeSend,
    ) -> io::Result<impl AsyncRead + MaybeSend + Unpin> {
        let aligned = AlignedRange::new(range, self.decrypted_size, self.info.size);
        if aligned.dec_remaining == 0 {
            return Ok(DecryptReader::empty());
        }

        let gen_used = *self.reauth_gen.lock().await;

        let resp = match self
            .fetch_range_once(aligned.http_start, aligned.http_end)
            .await
        {
            // The China CDN also returns 403 for expired download tickets.
            Err(HttpError::Status(status))
                if status == 401
                    || (status == 403 && self.client.route == Some(FusRoute::China)) =>
            {
                self.reauthenticate(gen_used).await;
                self.fetch_range_once(aligned.http_start, aligned.http_end)
                    .await
                    .map_err(http_error_to_io)?
            }
            other => other.map_err(http_error_to_io)?,
        };

        Ok(DecryptReader::new(
            resp.into_reader(),
            decryptor(&self.info.key),
            aligned,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::tests::{TEST_KEY, encrypt_pkcs7};
    use crate::http::{MockClient, MockResponse};
    use crate::test_util::parse_http_range;
    use futures::executor::block_on;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const GLOBAL_FUS: &str = "https://neofussvr.sslcs.cdngc.net/";
    const CHINA_FUS: &str = "https://cnfussvr.sslcs.cdngc.net/";
    const CHINA_CDN: &str = "https://cloud-cnfussvr.sslcs.cdngc.net/";

    async fn session_from_mock(
        client: MockClient,
        info: BinaryInform,
    ) -> Result<DownloadSession<MockClient>> {
        let mut session = DownloadSession {
            client: FusClient::with_client(client),
            info,
            decrypted_size: 0,
            reauth_gen: AsyncMutex::new(0),
        };
        session.decrypted_size = session.probe_decrypted_size().await?;
        Ok(session)
    }

    fn range_mock(
        ciphertext: Arc<Vec<u8>>,
        requests: Arc<Mutex<Vec<Option<String>>>>,
    ) -> MockClient {
        MockClient::from_handler(move |req| {
            let data = Arc::clone(&ciphertext);
            let range_hdr = req.header("Range").map(str::to_owned);
            requests.lock().unwrap().push(range_hdr.clone());
            let (s, e) = parse_http_range(range_hdr.as_deref(), data.len());
            let is_partial = range_hdr.is_some();
            Box::pin(async move {
                let slice = data[s..e].to_vec();
                Ok(if is_partial {
                    MockResponse::partial_bytes(slice)
                } else {
                    MockResponse::ok_bytes(slice)
                })
            })
        })
    }

    #[test]
    fn test_fus_client_handshake_inform_init_and_history_fallback() {
        for (route, control, download) in [
            (
                None,
                GLOBAL_FUS,
                "http://cloud-neofussvr.samsungmobile.com/",
            ),
            (
                Some(FusRoute::Global),
                GLOBAL_FUS,
                "https://cloud-neofussvr.samsungmobile.com/",
            ),
            (Some(FusRoute::China), CHINA_FUS, CHINA_CDN),
        ] {
            check_handshake(route, control, download);
        }
    }

    fn check_handshake(route: Option<FusRoute>, control: &'static str, download: &'static str) {
        let plaintext: Vec<u8> = (0..43_u8).map(|i| i.wrapping_mul(3)).collect();
        let ciphertext = Arc::new(encrypt_pkcs7(&plaintext));
        let enc_len = ciphertext.len();

        let inform_xml = format!(
            r#"<FUSMsg><FUSBody>
                <Results><Status>200</Status></Results>
                <Put>
                    <BINARY_NAME><Data>SM-S931U1_1_20240101000000_abcdefghij_fac.zip.enc4</Data></BINARY_NAME>
                    <BINARY_BYTE_SIZE><Data>{enc_len}</Data></BINARY_BYTE_SIZE>
                    <BINARY_LOCAL_CODE><Data>XAA</Data></BINARY_LOCAL_CODE>
                    <BINARY_SW_VERSION><Data>S931U1UEU1AWF1/S931U1OYM1AWF1/S931U1UEU1AWF1/S931U1UEU1AWF1</Data></BINARY_SW_VERSION>
                    <DEVICE_MODEL_TYPE><Data>9</Data></DEVICE_MODEL_TYPE>
                    <MODEL_PATH><Data>/neofus/9/</Data></MODEL_PATH>
                    <LOGIC_VALUE_FACTORY><Data>1234567890abcdef</Data></LOGIC_VALUE_FACTORY>
                </Put>
            </FUSBody></FUSMsg>"#
        );

        let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_auth_clone = Arc::clone(&seen_auth);
        let data = Arc::clone(&ciphertext);

        let client = MockClient::from_handler(move |req| {
            let auth_hdr = req.header("Authorization").unwrap_or_default().to_owned();
            seen_auth_clone.lock().unwrap().push(auth_hdr);
            if req.method == HttpMethod::Post {
                assert!(req.url.starts_with(control), "{}", req.url);
            }

            if req.url.contains("NF_SmartDownloadGenerateNonce.do") {
                return Box::pin(async {
                    Ok(MockResponse::ok_bytes(Vec::new()).with_header("nonce", "INITNONCE1234567"))
                });
            }
            if req.url.contains("NF_SmartDownloadBinaryInform.do") {
                let body = inform_xml.as_bytes().to_vec();
                return Box::pin(async move {
                    Ok(MockResponse::ok_bytes(body).with_header("nonce", "ROTATEDNONCE1234"))
                });
            }
            if req.url.contains("NF_SmartDownloadBinaryInitForMass.do") {
                let ok =
                    b"<FUSMsg><FUSBody><Results><Status>200</Status></Results></FUSBody></FUSMsg>"
                        .to_vec();
                return Box::pin(async move { Ok(MockResponse::ok_bytes(ok)) });
            }
            if req.url.contains("SmartHistory.do") {
                return Box::pin(async { Err(HttpError::Status(503)) });
            }
            if req.url.contains("version.xml") {
                let xml = b"<versioninfo><firmware><version><latest>A/B/C</latest></version></firmware></versioninfo>".to_vec();
                return Box::pin(async move { Ok(MockResponse::ok_bytes(xml)) });
            }
            assert!(req.url.starts_with(download), "{}", req.url);
            // Simulate a cache replaying the tail probe for subsequent reads.
            let response = MockResponse::partial_bytes(data[enc_len - 16..].to_vec())
                .with_header("Content-Range", "bytes 32-47/48");
            Box::pin(async move { Ok(response) })
        });

        block_on(async {
            let mut fus = FusClient::with_client(client);
            if let Some(route) = route {
                fus = fus.with_route(route);
            }
            assert!(seen_auth.lock().unwrap().is_empty());

            // SmartHistory.do fails with 503 -> falls back cleanly to version.xml without GenerateNonce
            let hist = fus.fetch_history("SM-S931U1", "XAA").await.unwrap();
            assert_eq!(hist.latest, "A/B/C/A");
            assert_eq!(seen_auth.lock().unwrap().len(), 2);

            let info = fus
                .fetch_binary_info(
                    "SM-S931U1",
                    "XAA",
                    "S931U1UEU1AWF1/S931U1OYM1AWF1/S931U1UEU1AWF1",
                )
                .await
                .unwrap();
            assert_eq!(info.encrypted_size(), enc_len as u64);

            // Replace key with TEST_KEY so the probed ciphertext decrypts to valid PKCS#7 padding
            let mut info = info;
            info.key = TEST_KEY;
            let session = fus.init_download(info).await.unwrap();
            assert_eq!(
                session.info().version(),
                "S931U1UEU1AWF1/S931U1OYM1AWF1/S931U1UEU1AWF1/S931U1UEU1AWF1"
            );
            assert_eq!(session.info().encrypted_size(), enc_len as u64);
            assert_eq!(session.size(), 43);
            if route.is_some() {
                for err in [
                    session.fetch_range(0..8).await.err().unwrap(),
                    session.fetch().await.err().unwrap(),
                ] {
                    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                }
            }

            // Verify nonce rotation occurred between GenerateNonce -> BinaryInform -> BinaryInitForMass
            let auths = seen_auth.lock().unwrap();
            assert!(auths.iter().any(|h| h.contains("INITNONCE1234567")));
            assert!(auths.iter().any(|h| h.contains("ROTATEDNONCE1234")));
        });
    }

    #[test]
    fn test_lazy_nonce_serialization_and_validation() {
        let inform_xml = r#"<FUSMsg><FUSBody>
            <Results><Status>S00</Status></Results>
            <Put>
                <BINARY_NAME><Data>SM-S931U1_1_20240101000000_abcdefghij_fac.zip.enc4</Data></BINARY_NAME>
                <BINARY_BYTE_SIZE><Data>0</Data></BINARY_BYTE_SIZE>
                <BINARY_LOCAL_CODE><Data>XAA</Data></BINARY_LOCAL_CODE>
                <BINARY_MODEL_NAME><Data>SM-S931U1</Data></BINARY_MODEL_NAME>
                <BINARY_SW_VERSION><Data>A/B/C/A</Data></BINARY_SW_VERSION>
                <DEVICE_MODEL_TYPE><Data>9</Data></DEVICE_MODEL_TYPE>
                <MODEL_PATH><Data>/neofus/9/</Data></MODEL_PATH>
                <LOGIC_VALUE_FACTORY><Data>1234567890abcdef</Data></LOGIC_VALUE_FACTORY>
            </Put>
        </FUSBody></FUSMsg>"#;

        const INIT_NONCE: &str = "0000000000000000";
        const ROTATED_NONCE: &str = "1111111111111111";
        let init_auth = auth::format_auth_header(INIT_NONCE, &auth::decrypt_nonce(INIT_NONCE));
        let rotated_auth =
            auth::format_auth_header(ROTATED_NONCE, &auth::decrypt_nonce(ROTATED_NONCE));

        let nonce_calls = Arc::new(AtomicUsize::new(0));
        let inform_calls = Arc::new(AtomicUsize::new(0));
        let nc = Arc::clone(&nonce_calls);
        let ic = Arc::clone(&inform_calls);

        let dedup_client = MockClient::from_handler(move |req| {
            if req.url.contains("NF_SmartDownloadGenerateNonce.do") {
                nc.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async {
                    let mut yielded = false;
                    futures::future::poll_fn(move |cx| {
                        if !yielded {
                            yielded = true;
                            cx.waker().wake_by_ref();
                            std::task::Poll::Pending
                        } else {
                            std::task::Poll::Ready(Ok(
                                MockResponse::ok_bytes(Vec::new()).with_header("nonce", INIT_NONCE)
                            ))
                        }
                    })
                    .await
                });
            }
            let seq = ic.fetch_add(1, Ordering::SeqCst);
            let auth_hdr = req.header("Authorization").unwrap_or_default().to_owned();
            let req_body = std::str::from_utf8(req.body.unwrap_or_default())
                .unwrap()
                .to_owned();
            // Concurrent requests must serialize so `<LOGIC_CHECK>` and `Authorization`
            // observe the exact same nonce even across nonce rotation.
            let body = inform_xml.as_bytes().to_vec();
            if seq == 0 {
                assert_eq!(auth_hdr, init_auth);
                assert!(
                    req_body.contains("<LOGIC_CHECK><Data>AAAAAAAAAAAAAAAA</Data></LOGIC_CHECK>")
                );
                return Box::pin(async move {
                    let mut yielded = false;
                    futures::future::poll_fn(move |cx| {
                        if !yielded {
                            yielded = true;
                            cx.waker().wake_by_ref();
                            std::task::Poll::Pending
                        } else {
                            std::task::Poll::Ready(Ok(MockResponse::ok_bytes(body.clone())
                                .with_header("nonce", ROTATED_NONCE)))
                        }
                    })
                    .await
                });
            }
            assert_eq!(auth_hdr, rotated_auth);
            assert!(req_body.contains("<LOGIC_CHECK><Data>////////////////</Data></LOGIC_CHECK>"));
            Box::pin(async move { Ok(MockResponse::ok_bytes(body)) })
        });

        block_on(async {
            let fus = FusClient::with_client(dedup_client);
            assert_eq!(nonce_calls.load(Ordering::SeqCst), 0);

            let (r1, r2) = futures::join!(
                fus.fetch_binary_info("SM-S931U1", "XAA", "A/B/C"),
                fus.fetch_binary_info("SM-S931U1", "XAA", "A/B/C"),
            );
            r1.unwrap();
            r2.unwrap();
            assert_eq!(nonce_calls.load(Ordering::SeqCst), 1);
            assert_eq!(inform_calls.load(Ordering::SeqCst), 2);

            // Changing servers must discard the rotated nonce from the first server.
            let switched = fus.with_route(FusRoute::China);
            assert_eq!(switched.ensure_nonce_locked().await.unwrap(), INIT_NONCE);
            assert_eq!(nonce_calls.load(Ordering::SeqCst), 2);

            // Absent or empty `nonce` header on GenerateNonce is rejected before BinaryInform
            for empty_val in [None, Some("")] {
                let bad_nonce = FusClient::with_client(MockClient::from_handler(move |req| {
                    if req.url.contains("NF_SmartDownloadGenerateNonce.do") {
                        return Box::pin(async move {
                            let resp = MockResponse::ok_bytes(Vec::new());
                            Ok(match empty_val {
                                Some(v) => resp.with_header("nonce", v),
                                None => resp,
                            })
                        });
                    }
                    Box::pin(async { unreachable!("must fail before BinaryInform") })
                }));
                let err = bad_nonce
                    .fetch_binary_info("SM-S931U1", "XAA", "A/B/C")
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::InvalidResponse(_)));
            }
        });
    }

    #[test]
    fn test_download_session_data_source() {
        let plaintext: Vec<u8> = (0..75_u8).map(|i| i.wrapping_mul(5)).collect();
        let ciphertext = Arc::new(encrypt_pkcs7(&plaintext));
        assert_eq!(ciphertext.len(), 80);

        let info = BinaryInform {
            version: "T/T/T/T".into(),
            filename: "test.zip.enc4".into(),
            path: "/t/".into(),
            size: ciphertext.len() as u64,
            key: TEST_KEY,
            model_type: "SM-TEST".into(),
            region: "XAA".into(),
        };

        let requests = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let client = range_mock(Arc::clone(&ciphertext), Arc::clone(&requests));

        block_on(async {
            // Probing the last 16 bytes resolves exact unpadded length (75 of 80)
            let session = session_from_mock(client, info).await.unwrap();
            assert_eq!(session.size(), 75);
            assert_eq!(
                requests.lock().unwrap().as_slice(),
                &[Some("bytes=64-79".to_string())]
            );
            requests.lock().unwrap().clear();

            // Full 16-byte PKCS#7 padding block (48 plain + 16 pad = 64 encrypted)
            let aligned_plain: Vec<u8> = (0..48_u8).map(|i| i + 20).collect();
            let aligned_cipher = Arc::new(encrypt_pkcs7(&aligned_plain));
            let aligned_reqs = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
            let aligned_info = BinaryInform {
                size: aligned_cipher.len() as u64,
                ..session.info.clone()
            };
            let aligned_session = session_from_mock(
                range_mock(aligned_cipher, Arc::clone(&aligned_reqs)),
                aligned_info,
            )
            .await
            .unwrap();
            assert_eq!(aligned_session.size(), 48);
            aligned_reqs.lock().unwrap().clear();
            let mut aligned_out = Vec::new();
            aligned_session
                .fetch()
                .await
                .unwrap()
                .read_to_end(&mut aligned_out)
                .await
                .unwrap();
            assert_eq!(aligned_out, aligned_plain);
            assert_eq!(
                aligned_reqs.lock().unwrap().as_slice(),
                &[Some("bytes=0-47".to_string())]
            );

            // Empty session makes zero HTTP requests even during probe
            let empty_info = BinaryInform {
                size: 0,
                ..session.info.clone()
            };
            let empty_session = session_from_mock(
                MockClient::from_handler(|_| {
                    Box::pin(async { unreachable!("must not issue HTTP request") })
                }),
                empty_info,
            )
            .await
            .unwrap();
            assert_eq!(empty_session.size(), 0);

            // Empty/out-of-bounds ranges (including inside PKCS#7 padding) make zero HTTP requests
            let mut empty_out = Vec::new();
            session
                .fetch_range(0..0)
                .await
                .unwrap()
                .read_to_end(&mut empty_out)
                .await
                .unwrap();
            session
                .fetch_range(75..)
                .await
                .unwrap()
                .read_to_end(&mut empty_out)
                .await
                .unwrap();
            assert!(empty_out.is_empty());
            assert!(requests.lock().unwrap().is_empty());

            // Unaligned read_at issues aligned 16-byte range HTTP request
            let mut sub = [0u8; 30];
            assert_eq!(session.read_at(&mut sub, 19).await.unwrap(), 30);
            assert_eq!(&sub, &plaintext[19..49]);
            assert_eq!(
                requests.lock().unwrap().as_slice(),
                &[Some("bytes=16-63".to_string())]
            );

            // Straddling tail via read_at returns exact remaining plaintext
            let mut tail = [0u8; 32];
            assert_eq!(session.read_at(&mut tail, 64).await.unwrap(), 11);
            assert_eq!(&tail[..11], &plaintext[64..]);

            // Full fetch() omits Range header and strips PKCS#7 padding
            requests.lock().unwrap().clear();
            let mut full = Vec::new();
            session
                .fetch()
                .await
                .unwrap()
                .read_to_end(&mut full)
                .await
                .unwrap();
            assert_eq!(full, plaintext);
            assert_eq!(requests.lock().unwrap().as_slice(), &[None]);

            // Server ignoring Range (returning 200 OK for non-zero offset) is rejected
            let bad_200_session = session_from_mock(
                MockClient::from_handler(|_| {
                    Box::pin(async { Ok(MockResponse::ok_bytes(vec![0; 80])) })
                }),
                session.info.clone(),
            )
            .await;
            assert!(matches!(
                bad_200_session,
                Err(Error::Http(HttpError::Status(200)))
            ));

            // HTTP status mapping to io::ErrorKind while preserving inner HttpError
            for (status, expected_kind, non_zero_range) in [
                (404, io::ErrorKind::NotFound, false),
                (403, io::ErrorKind::PermissionDenied, false),
                (400, io::ErrorKind::InvalidInput, false),
                (416, io::ErrorKind::InvalidInput, false),
                (200, io::ErrorKind::InvalidData, true),
                (503, io::ErrorKind::Other, false),
            ] {
                let probed = Arc::new(AtomicBool::new(false));
                let tail_block = ciphertext[64..80].to_vec();
                let err_session = session_from_mock(
                    MockClient::from_handler(move |_| {
                        if !probed.swap(true, Ordering::Relaxed) {
                            let b = tail_block.clone();
                            Box::pin(async move { Ok(MockResponse::partial_bytes(b)) })
                        } else {
                            Box::pin(
                                async move { Ok(MockResponse::with_status(status, Vec::new())) },
                            )
                        }
                    }),
                    session.info.clone(),
                )
                .await
                .unwrap();
                let err = if non_zero_range {
                    err_session.fetch_range(16..32).await.err().unwrap()
                } else {
                    err_session.fetch().await.err().unwrap()
                };
                assert_eq!(err.kind(), expected_kind, "status={status}");
                let inner = err
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<HttpError>())
                    .expect("HttpError preserved");
                assert!(matches!(inner, HttpError::Status(s) if *s == status));
            }
        });
    }

    #[test]
    fn test_download_response_ranges() {
        let full = MockResponse::ok_bytes(Vec::new());
        validate_download_response(&full, None, None, 48).unwrap();
        let tail =
            MockResponse::partial_bytes(Vec::new()).with_header("Content-Range", "Bytes 32-47/48");
        validate_download_response(&tail, Some(32), None, 48).unwrap();

        for (status, header) in [
            (200, Some("bytes 0-15/48")),
            (206, None),
            (206, Some("bytes 1-15/48")),
            (206, Some("bytes 0-31/48")),
            (206, Some("bytes 0-15/64")),
            (206, Some("bytes +0-15/48")),
        ] {
            let mut resp = MockResponse::with_status(status, Vec::new());
            if let Some(value) = header {
                resp = resp.with_header("Content-Range", value);
            }
            assert!(matches!(
                validate_download_response(&resp, None, Some(15), 48),
                Err(HttpError::InvalidContentRange(_))
            ));
        }
    }

    #[test]
    fn test_download_session_reauth_and_invalid_size() {
        let plaintext: Vec<u8> = (0..43_u8).map(|i| i.wrapping_mul(7)).collect();
        let ciphertext = Arc::new(encrypt_pkcs7(&plaintext));
        let base_info = BinaryInform {
            version: "T/T/T/T".into(),
            filename: "SM-S931U1_1_20240101000000_abcdefghij_fac.zip.enc4".into(),
            path: "/t/".into(),
            size: ciphertext.len() as u64,
            key: TEST_KEY,
            model_type: "SM-TEST".into(),
            region: "XAA".into(),
        };

        block_on(async {
            // Non-multiple-of-16 encrypted size is rejected during probe
            let bad_info = BinaryInform {
                size: 17,
                ..base_info.clone()
            };
            let err = session_from_mock(
                MockClient::from_handler(|_| {
                    Box::pin(async { unreachable!("must reject invalid size before HTTP") })
                }),
                bad_info,
            )
            .await
            .err()
            .unwrap();
            assert!(matches!(err, Error::InvalidResponse(_)));
        });

        let check_reauth = async |route: FusRoute, status: u16, denied_attempts: Option<usize>| {
            let fresh_nonce = "NEWNONCE12345678";
            let expected_auth_hdr =
                auth::format_auth_header(fresh_nonce, &auth::decrypt_nonce(fresh_nonce));
            let nonce_calls = Arc::new(AtomicUsize::new(0));
            let init_calls = Arc::new(AtomicUsize::new(0));
            let rejections = Arc::new(AtomicUsize::new(0));
            let probe_done = AtomicBool::new(false);
            let data = Arc::clone(&ciphertext);
            let nc = Arc::clone(&nonce_calls);
            let ic = Arc::clone(&init_calls);
            let rejected = Arc::clone(&rejections);

            let client = MockClient::from_handler(move |req| {
                if req.method == HttpMethod::Post {
                    assert!(req.url.starts_with(route.control_origin()));
                }
                if req.url.contains("NF_SmartDownloadGenerateNonce.do") {
                    let nonce = if nc.fetch_add(1, Ordering::SeqCst) == 0 {
                        "INITNONCE1234567"
                    } else {
                        fresh_nonce
                    };
                    return Box::pin(async move {
                        Ok(MockResponse::ok_bytes(Vec::new()).with_header("nonce", nonce))
                    });
                }
                if req.url.contains("NF_SmartDownloadBinaryInitForMass.do") {
                    ic.fetch_add(1, Ordering::SeqCst);
                    let ok_xml = b"<FUSMsg><FUSBody><Results><Status>200</Status></Results></FUSBody></FUSMsg>".to_vec();
                    return Box::pin(async move { Ok(MockResponse::ok_bytes(ok_xml)) });
                }

                assert!(req.url.starts_with(route.download_origin()));
                let is_probe = !probe_done.swap(true, Ordering::SeqCst);
                let auth_hdr = req.header("Authorization").unwrap_or_default();
                if !is_probe && (denied_attempts.is_some() || auth_hdr != expected_auth_hdr) {
                    let attempt = rejected.fetch_add(1, Ordering::SeqCst);
                    assert!(attempt < denied_attempts.unwrap_or(2), "unexpected retry");
                    // Let both reads send the expired ticket before either refreshes it.
                    let mut yielded = false;
                    return Box::pin(futures::future::poll_fn(move |cx| {
                        if yielded {
                            return std::task::Poll::Ready(Err(HttpError::Status(status)));
                        }
                        yielded = true;
                        cx.waker().wake_by_ref();
                        std::task::Poll::Pending
                    }));
                }

                let (s, e) = parse_http_range(req.header("Range"), data.len());
                let response = MockResponse::partial_bytes(data[s..e].to_vec()).with_header(
                    "Content-Range",
                    format!("Bytes {s}-{}/{}", e - 1, data.len()),
                );
                Box::pin(async move { Ok(response) })
            });

            let session = FusClient::with_client(client)
                .with_route(route)
                .init_download(base_info.clone())
                .await
                .unwrap();
            assert_eq!(session.size(), 43);

            if let Some(attempts) = denied_attempts {
                let err = session.fetch_range(0..20).await.err().unwrap();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(rejections.load(Ordering::SeqCst), attempts);
                assert_eq!(init_calls.load(Ordering::SeqCst), attempts);
                return;
            }

            let (r1, r2) = futures::join!(session.fetch_range(0..20), session.fetch_range(20..43));
            let mut out1 = Vec::new();
            let mut out2 = Vec::new();
            r1.unwrap().read_to_end(&mut out1).await.unwrap();
            r2.unwrap().read_to_end(&mut out2).await.unwrap();
            assert_eq!(out1, &plaintext[..20]);
            assert_eq!(out2, &plaintext[20..]);
            // One initial handshake and only one refresh across both reads.
            assert_eq!(rejections.load(Ordering::SeqCst), 2);
            assert_eq!(nonce_calls.load(Ordering::SeqCst), 2);
            assert_eq!(init_calls.load(Ordering::SeqCst), 2);
        };

        block_on(async {
            check_reauth(FusRoute::Global, 401, None).await;
            check_reauth(FusRoute::China, 401, None).await;
            check_reauth(FusRoute::China, 403, None).await;
            // A persistent 403 gets one attempt on Global and one retry in China.
            check_reauth(FusRoute::Global, 403, Some(1)).await;
            check_reauth(FusRoute::China, 403, Some(2)).await;
        });
    }

    #[test]
    fn test_fetch_history_not_found_vs_cdn_403() {
        block_on(async {
            let s3_client = MockClient::from_handler(|req| {
                if req.url.contains("SmartHistory.do") {
                    let empty_history = br#"<?xml version="1.0" encoding="UTF-8"?><FUSMsg><FUSBody><Results><Status></Status></Results><Put><CmdID>1</CmdID></Put></FUSBody></FUSMsg>"#.to_vec();
                    return Box::pin(async move { Ok(MockResponse::ok_bytes(empty_history)) });
                }
                let s3_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>"#.to_vec();
                Box::pin(async move { Ok(MockResponse::with_status(403, s3_xml)) })
            });
            let err = FusClient::with_client(s3_client)
                .fetch_history("SM-968B", "BRI")
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                Error::FirmwareNotFound { ref model, ref region }
                    if model == "SM-968B" && region == "BRI"
            ));

            let not_found_client = MockClient::from_handler(|req| {
                if req.url.contains("SmartHistory.do") {
                    return Box::pin(async { Err(HttpError::Status(503)) });
                }
                Box::pin(async { Ok(MockResponse::with_status(404, Vec::new())) })
            });
            let err = FusClient::with_client(not_found_client)
                .fetch_history("SM-968B", "BRI")
                .await
                .unwrap_err();
            assert!(matches!(err, Error::FirmwareNotFound { .. }));

            let cdn_403_client = MockClient::from_handler(|req| {
                if req.url.contains("SmartHistory.do") {
                    return Box::pin(async { Err(HttpError::Status(503)) });
                }
                let html = b"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD></HTML>".to_vec();
                Box::pin(async move { Ok(MockResponse::with_status(403, html)) })
            });
            let err = FusClient::with_client(cdn_403_client)
                .fetch_history("SM-S931U1", "XAA")
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Http(HttpError::Status(403))));
        });
    }
}
