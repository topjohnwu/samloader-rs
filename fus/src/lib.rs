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

//! Crate for interacting with Samsung Firmware Update Server (FUS) to query
//! and download device firmware binaries.

#![deny(missing_docs)]

mod auth;
mod checkpoint;
#[doc(hidden)]
pub mod compat;
mod data;
mod decoder;
mod decrypt;
mod error;
mod fusclient;
mod http;
mod odin;
mod parallel;
mod resumable;
#[cfg(test)]
mod test_util;
mod transfer;
mod xml;
mod zip;

// General-purpose data & resumable transfer building blocks
pub use data::DataSource;
pub use parallel::{ParallelDataSource, TransferObserver, TransferWarning};
pub use resumable::Resumable;
pub use transfer::{PartSink, TransferConfig, TransferError, TransferStart, transfer_resumable};

// Domain implementers
pub use error::{Error, HttpError, Result};
pub use fusclient::{DownloadSession, FusClient, fetch_history};
pub use http::{HttpClient, HttpMethod, HttpRequest, HttpResponse};
#[cfg(not(target_arch = "wasm32"))]
pub use http::{ReqwestClient, ReqwestResponse};
pub use odin::OdinComponent;
pub use xml::{BinaryInform, VersionInfo};
pub use zip::{ZipArchive, ZipEntry, ZipEntryStream};

// Re-export public dependencies to avoid type mismatch and SemVer issues in public APIs.
pub use futures;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
