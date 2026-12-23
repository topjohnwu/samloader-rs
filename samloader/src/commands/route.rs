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

//! CLI policy for selecting a FUS service before opening a session.

use crate::cli::CdnMode;
use samloader_fus::{FusRoute, http::ReqwestClient};
use std::time::Duration;
use tokio::time::timeout;

pub(super) const CLIENT_INIT_ERR: &str = "Failed to initialize FUS client";
pub(super) const HISTORY_ERR: &str = "Failed to fetch version info";

pub(super) async fn resolve(mode: CdnMode) -> FusRoute {
    select(mode, async {
        // Keep the gateway request separate from the FUS session's cookies.
        FusRoute::detect(&ReqwestClient::new()?).await
    })
    .await
}

async fn select(
    mode: CdnMode,
    lookup: impl Future<Output = samloader_fus::Result<FusRoute>>,
) -> FusRoute {
    match mode {
        CdnMode::Global => FusRoute::Global,
        CdnMode::Cn => FusRoute::China,
        CdnMode::Auto => {
            match timeout(Duration::from_secs(4), lookup).await {
                Ok(Ok(route)) => return route,
                Ok(Err(err)) => {
                    eprintln!("Samsung region lookup failed ({err}); using global FUS")
                }
                Err(_) => eprintln!("Samsung region lookup timed out; using global FUS"),
            }
            FusRoute::Global
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samloader_fus::futures::executor::block_on;

    #[test]
    fn test_explicit_routes_skip_gateway() {
        for (mode, expected) in [
            (CdnMode::Global, FusRoute::Global),
            (CdnMode::Cn, FusRoute::China),
        ] {
            let lookup = async { panic!("unexpected IP lookup") };
            assert_eq!(block_on(select(mode, lookup)), expected);
        }
    }

    #[test]
    fn test_auto_route_and_fallback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            for route in [FusRoute::China, FusRoute::Global] {
                assert_eq!(select(CdnMode::Auto, async { Ok(route) }).await, route);
            }
            let failed = async { Err(samloader_fus::Error::InvalidResponse("bad gateway".into())) };
            assert_eq!(select(CdnMode::Auto, failed).await, FusRoute::Global);
        });
    }
}
