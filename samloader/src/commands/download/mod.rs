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

mod part;
mod progress;

use super::route::{self, CLIENT_INIT_ERR, HISTORY_ERR};
use crate::cli::{CdnMode, DownloadArgs};
use part::{PartFile, PartObserver, part_path_for};
use progress::{CliObserver, FileLabel, TransferProgress};
use samloader_fus::futures::future::try_join_all;
use samloader_fus::http::{HttpClient, ReqwestClient};
use samloader_fus::{
    BinaryInform, DownloadSession, FusClient, FusRoute, OdinComponent, ParallelDataSource,
    Resumable, TransferStart, ZipArchive, ZipEntry,
};
use std::error::Error;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

const VERSION_LABEL: &str = "Firmware Version";
const FILE_COMPLETE_MSG: &str = "File already exists and is complete";

fn is_complete(path: &Path, size_bounds: RangeInclusive<u64>) -> bool {
    !part_path_for(path).exists()
        && path
            .metadata()
            .is_ok_and(|meta| meta.is_file() && size_bounds.contains(&meta.len()))
}

struct CancelGuard {
    rx: watch::Receiver<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl CancelGuard {
    fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = tx.send(true);
            }
        });
        Self { rx, task }
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn raw_path(args: &DownloadArgs, info: &BinaryInform) -> PathBuf {
    let zip_name = info.decrypted_filename();
    match (&args.out_file, &args.out_dir) {
        (Some(name), _) => PathBuf::from(name),
        (None, Some(dir)) => PathBuf::from(dir).join(zip_name),
        (None, None) => PathBuf::from(zip_name),
    }
}

async fn start_session<C: HttpClient>(
    client: FusClient<C>,
    args: &DownloadArgs,
    version: &mut Option<String>,
) -> Result<Option<DownloadSession<C>>, Box<dyn Error>> {
    let version = match version {
        Some(v) => v,
        None => version.insert(
            client
                .fetch_history(&args.fus.model, &args.fus.region)
                .await
                .map_err(|e| format!("{HISTORY_ERR}: {e}"))?
                .latest,
        ),
    };
    let info = client
        .fetch_binary_info(&args.fus.model, &args.fus.region, version)
        .await
        .map_err(|e| format!("Failed to fetch binary info: {e}"))?;

    // A complete raw ZIP doesn't need a download ticket or a CDN tail probe.
    if args.no_extract && !args.force {
        let path = raw_path(args, &info);
        if is_complete(&path, info.decrypted_size_bounds()) {
            println!("{VERSION_LABEL}: {}", info.version());
            println!("{FILE_COMPLETE_MSG}: {}", path.display());
            return Ok(None);
        }
    }

    let session = client
        .init_download(info)
        .await
        .map_err(|e| format!("Failed to initialize download: {e}"))?;
    Ok(Some(session))
}

async fn select_session<C: HttpClient>(
    args: &DownloadArgs,
    route: FusRoute,
    mut new_client: impl FnMut() -> samloader_fus::Result<FusClient<C>>,
) -> Result<Option<DownloadSession<C>>, Box<dyn Error>> {
    let mut version = args.version.clone();
    let mut client = |route| {
        new_client()
            .map(|client| client.with_route(route))
            .map_err(|e| format!("{CLIENT_INIT_ERR}: {e}"))
    };
    match start_session(client(route)?, args, &mut version).await {
        Err(err) if args.fus.cdn == CdnMode::Auto && route == FusRoute::China => {
            // Reuse only the build, never the old client's cookies, nonce or ticket.
            eprintln!("China FUS setup failed ({err}); retrying with global FUS");
            start_session(client(FusRoute::Global)?, args, &mut version).await
        }
        result => result,
    }
}

fn select_entries<'a>(
    entries: &'a [ZipEntry],
    select: &[OdinComponent],
) -> Result<Vec<&'a ZipEntry>, String> {
    if select.is_empty() {
        return Ok(entries.iter().collect());
    }

    let mut list = Vec::new();
    for (i, &component) in select.iter().enumerate() {
        if select[..i].contains(&component) {
            continue;
        }
        let before = list.len();
        list.extend(entries.iter().filter(|e| e.component() == Some(component)));
        if list.len() == before {
            let avail: Vec<_> = OdinComponent::ALL
                .iter()
                .copied()
                .filter(|&c| entries.iter().any(|e| e.component() == Some(c)))
                .map(OdinComponent::key)
                .collect();
            let avail_list = if avail.is_empty() {
                "none".to_string()
            } else {
                avail.join(", ")
            };
            return Err(format!(
                "Component '{}' not found in firmware archive (available: {avail_list})",
                component.key()
            ));
        }
    }
    Ok(list)
}

async fn transfer_file<S: Resumable>(
    source: &S,
    final_path: PathBuf,
    checksum: [u8; 16],
    force: bool,
    observer: &CliObserver,
    label: Option<FileLabel<'_>>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    if *cancel_rx.borrow() {
        return Err("Download interrupted".into());
    }

    struct CliPartObserver<'a> {
        observer: &'a CliObserver,
        label: Option<FileLabel<'a>>,
        target_size: u64,
        source_size: u64,
        progress: Option<TransferProgress<'a>>,
    }

    impl PartObserver for CliPartObserver<'_> {
        fn on_start(&mut self, start: TransferStart) {
            let (resumed_wire, resumed_out, restarted) = match start {
                TransferStart::Fresh => (0, 0, false),
                TransferStart::Restarted => (0, 0, true),
                TransferStart::Resumed {
                    output_offset,
                    source_offset,
                } => (source_offset, output_offset, false),
                _ => (0, 0, false),
            };
            self.progress = Some(self.observer.start_transfer(
                self.label,
                self.target_size,
                self.source_size.saturating_sub(resumed_wire),
                resumed_out,
                restarted,
            ));
        }

        fn on_written(&mut self, bytes: u64) {
            if let Some(progress) = &self.progress {
                progress.inc_written(bytes);
            }
        }
    }

    let part = PartFile::open(final_path, force)?;
    let mut part_observer = CliPartObserver {
        observer,
        label,
        target_size: source.output_size(),
        source_size: source.source_size(),
        progress: None,
    };

    let res = part.transfer_from(source, checksum, cancel_rx.clone(), &mut part_observer);
    let progress = part_observer.progress.take();

    match res {
        Ok(()) => {
            if let Some(progress) = progress {
                progress.finish();
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::Interrupted && *cancel_rx.borrow() => {
            if let Some(progress) = progress {
                progress.interrupt();
            }
            Err("Download interrupted".into())
        }
        Err(e) => {
            if let Some(progress) = progress {
                progress.abandon();
            }
            Err(format!("Download failed: {e}").into())
        }
    }
}

async fn download_raw(
    session: DownloadSession<ReqwestClient>,
    args: &DownloadArgs,
    concurrency: usize,
    checksum: [u8; 16],
    observer: Arc<CliObserver>,
) -> Result<(), Box<dyn Error>> {
    let final_path = raw_path(args, session.info());
    println!(
        "Downloading {} to {}",
        session.info().filename(),
        final_path.display()
    );

    let parallel =
        ParallelDataSource::new(session, concurrency).with_observer(Arc::clone(&observer));
    let mut cancel = CancelGuard::new();

    transfer_file(
        &parallel,
        final_path,
        checksum,
        args.force,
        &observer,
        None,
        &mut cancel.rx,
    )
    .await
}

async fn download_archive(
    session: DownloadSession<ReqwestClient>,
    args: &DownloadArgs,
    concurrency: usize,
    checksum: [u8; 16],
    observer: Arc<CliObserver>,
) -> Result<(), Box<dyn Error>> {
    let out_dir = match &args.out_dir {
        Some(dir) => PathBuf::from(dir),
        None => {
            let zip_name = session.info().decrypted_filename();
            let zip_stem = zip_name
                .strip_suffix(".zip")
                .or_else(|| zip_name.strip_suffix(".ZIP"))
                .unwrap_or(zip_name);
            PathBuf::from(zip_stem)
        }
    };

    let filename = session.info().filename().to_owned();
    let parallel =
        ParallelDataSource::new(session, concurrency).with_observer(Arc::clone(&observer));
    let archive = ZipArchive::open(parallel)
        .await
        .map_err(|e| format!("Failed to open firmware archive: {e}"))?;

    let selected = select_entries(archive.entries(), &args.select)?;

    let mut to_open = Vec::new();
    for entry in selected {
        let final_path = out_dir.join(entry.name());
        let size = entry.uncompressed_size();
        if !args.force && is_complete(&final_path, size..=size) {
            println!("{FILE_COMPLETE_MSG}: {}", final_path.display());
            continue;
        }
        to_open.push((entry, final_path));
    }

    if to_open.is_empty() {
        return Ok(());
    }

    let pending = try_join_all(to_open.into_iter().map(|(entry, final_path)| {
        let archive = &archive;
        async move {
            let stream = archive
                .open_entry(entry)
                .await
                .map_err(|e| format!("Failed to open archive entry '{}': {e}", entry.name()))?;
            Ok::<_, String>((stream, final_path))
        }
    }))
    .await?;

    let total = pending.len();
    println!(
        "Downloading {filename} ({total} file(s)) to {}\n",
        out_dir.display()
    );

    let mut cancel = CancelGuard::new();
    for (index, (stream, final_path)) in pending.into_iter().enumerate() {
        let label = FileLabel {
            name: stream.entry().name(),
            index,
            total,
        };
        transfer_file(
            &stream,
            final_path,
            checksum,
            args.force,
            &observer,
            Some(label),
            &mut cancel.rx,
        )
        .await?;
    }

    Ok(())
}

/// Downloads and decrypts (and by default extracts) a firmware from Samsung's update servers.
pub(crate) async fn run(args: DownloadArgs, verbose: bool) -> Result<(), Box<dyn Error>> {
    let route = route::resolve(args.fus.cdn).await;
    if verbose {
        eprintln!("FUS route: {route:?}");
    }
    let Some(session) = select_session(&args, route, FusClient::new).await? else {
        return Ok(());
    };
    let info = session.info();
    println!("{VERSION_LABEL}: {}", info.version());

    let concurrency = args.threads.max(1).min(usize::MAX as u64) as usize;
    let checksum = info.fingerprint();
    let observer = Arc::new(CliObserver::new(verbose));

    if args.no_extract {
        download_raw(session, &args, concurrency, checksum, observer).await
    } else {
        download_archive(session, &args, concurrency, checksum, observer).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Command};
    use clap::Parser;
    use samloader_fus::futures::executor::block_on;
    use samloader_fus::http::{HttpError, HttpRequest, ReqwestResponse};

    struct MockClient(FusRoute);

    impl HttpClient for MockClient {
        type Response = ReqwestResponse;

        async fn send(&self, req: HttpRequest<'_>) -> Result<Self::Response, HttpError> {
            let origin = match self.0 {
                FusRoute::China => "https://cnfussvr.sslcs.cdngc.net/",
                FusRoute::Global => "https://neofussvr.sslcs.cdngc.net/",
            };
            assert!(req.url.starts_with(origin), "unexpected URL: {}", req.url);
            Err(HttpError::Status(403))
        }
    }

    #[test]
    fn test_auto_china_session_fallback() {
        use FusRoute::{China, Global};
        let args = ["samloader", "download", "-m", "SM-TEST", "-r", "XAA"];
        for (mode, routes) in [
            ("auto", &[China, Global][..]),
            ("auto", &[Global]),
            ("cn", &[China]),
        ] {
            let cli = Cli::try_parse_from(args.into_iter().chain(["--cdn", mode, "-v", "A/B/C"]))
                .unwrap();
            let Command::Download(args) = cli.command else {
                unreachable!()
            };
            let mut attempts = routes.iter();
            let result = block_on(select_session(&args, routes[0], || {
                let &route = attempts.next().expect("unexpected retry");
                Ok(FusClient::with_client(MockClient(route)))
            }));
            assert_eq!(attempts.len(), 0, "missing retry");
            let err = result.err().unwrap();
            assert!(err.to_string().contains("HTTP status 403"), "{err}");
        }
    }

    fn build_empty_zip(names: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &name in names {
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len() as u16;
            let local_offset = out.len() as u32;

            // Local File Header (30 bytes + name)
            out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes());
            out.extend_from_slice(&[0u8; 20]); // flags, method=STORE, time/date, crc, sizes
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(name_bytes);

            // Central Directory File Header (46 bytes + name)
            cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            cd.extend_from_slice(&20_u16.to_le_bytes());
            cd.extend_from_slice(&20_u16.to_le_bytes());
            cd.extend_from_slice(&[0u8; 20]); // flags, method=STORE, time/date, crc, sizes
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&[0u8; 12]); // extra, comment, disk, attrs
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of Central Directory (22 bytes)
        let count = names.len() as u16;
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    #[test]
    fn test_select_entries_order_dedup_and_missing_error() {
        let zip = build_empty_zip(&[
            "BL_test.tar.md5",
            "AP_test.tar.md5",
            "HOME_CSC_test.tar.md5",
            "SS_DL.dll",
        ]);
        let archive = block_on(ZipArchive::open(zip)).unwrap();
        let entries = archive.entries();

        // Empty selection returns all entries in archive order.
        let all: Vec<_> = select_entries(entries, &[])
            .unwrap()
            .into_iter()
            .map(ZipEntry::name)
            .collect();
        assert_eq!(
            all,
            [
                "BL_test.tar.md5",
                "AP_test.tar.md5",
                "HOME_CSC_test.tar.md5",
                "SS_DL.dll"
            ]
        );

        // Explicit selection preserves requested order and deduplicates repeated keys.
        let picked: Vec<_> = select_entries(
            entries,
            &[
                OdinComponent::HomeCsc,
                OdinComponent::Bl,
                OdinComponent::HomeCsc,
            ],
        )
        .unwrap()
        .into_iter()
        .map(ZipEntry::name)
        .collect();
        assert_eq!(picked, ["HOME_CSC_test.tar.md5", "BL_test.tar.md5"]);

        // Missing component returns a descriptive error listing available components.
        let err = select_entries(entries, &[OdinComponent::Cp]).unwrap_err();
        assert!(err.contains("'cp'"), "err={err}");
        assert!(err.contains("bl, ap, home_csc"), "err={err}");
    }

    #[test]
    fn test_is_complete_respects_active_part_file() {
        let dir = std::env::temp_dir().join(format!(
            "samloader-download-complete-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let file = dir.join("fw.zip");
        std::fs::write(&file, vec![0u8; 100]).unwrap();
        assert!(is_complete(&file, 90..=100));
        assert!(!is_complete(&file, 101..=200));

        // Presence of a sibling `.part` file means an interrupted `--force` download
        // is still in progress and must not be skipped as complete.
        let part = part_path_for(&file);
        std::fs::write(&part, b"in-progress").unwrap();
        assert!(!is_complete(&file, 90..=100));

        std::fs::remove_file(&part).unwrap();
        assert!(is_complete(&file, 90..=100));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
