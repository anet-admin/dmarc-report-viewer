use crate::config::Configuration;
use crate::dns_client_cached::DnsClientCached;
use crate::insights::{DomainStatus, Filter, Insights, Sender, SenderList};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

/// Maximum number of IPs for which host names are requested
const MAX_LOOKUPS: usize = 500;

/// Maximum time to wait for host names. Slower results are still cached for the next request.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Deserialize)]
pub struct InsightsFilters {
    /// Unix timestamp in seconds.
    /// If set, reports ending before this are excluded.
    after: Option<i64>,

    /// Unix timestamp in seconds.
    /// If set, reports beginning after this are excluded.
    before: Option<i64>,

    /// Domain to be filtered. Other domains will be ignored.
    domain: Option<String>,

    /// If true, the host names of senders without a verified name are looked up.
    /// This can take a few seconds.
    #[serde(default)]
    host_names: bool,
}

#[derive(Serialize)]
struct InsightsResponse {
    /// Status of all domains matching the filters
    domains: Vec<DomainStatus>,
    /// Senders matching the filters
    senders: Vec<Sender>,
    /// Domains from all reports (unfiltered)
    all_domains: BTreeSet<String>,
}

pub async fn handler(
    State(state): State<Arc<RwLock<AppState>>>,
    Extension(config): Extension<Configuration>,
    Query(filters): Query<InsightsFilters>,
) -> impl IntoResponse {
    let filter = Filter {
        after: filters.after,
        before: filters.before,
        domain: filters.domain.map(|domain| domain.to_lowercase()),
    };
    let known = SenderList::new(&config.known_senders);
    let ignored = SenderList::new(&config.ignored_senders);

    // Do not keep the state locked during the slow DNS lookups!
    let (mut insights, all_domains, dns_client) = {
        let state = state.read().await;
        let reports = state.dmarc_reports.values().map(|rwi| &rwi.report);
        let all_domains = reports
            .clone()
            .map(|report| report.policy_published.domain.to_lowercase())
            .collect();
        let insights = Insights::new(reports, &filter, &known, &ignored);
        (insights, all_domains, state.dns_client.clone())
    };

    let host_names = if filters.host_names {
        lookup_host_names(insights.unnamed_ips(), dns_client).await
    } else {
        HashMap::new()
    };
    Json(InsightsResponse {
        domains: std::mem::take(&mut insights.domains),
        senders: insights.into_senders(&host_names),
        all_domains,
    })
}

async fn lookup_host_names(
    ips: Vec<IpAddr>,
    dns_client: Arc<DnsClientCached>,
) -> HashMap<IpAddr, String> {
    let mut lookups = JoinSet::new();
    for ip in ips.into_iter().take(MAX_LOOKUPS) {
        let dns_client = dns_client.clone();
        lookups.spawn(async move { (ip, dns_client.host_from_ip(ip).await) });
    }

    let mut host_names = HashMap::new();
    let deadline = Instant::now() + LOOKUP_TIMEOUT;
    while let Ok(Some(result)) = timeout_at(deadline, lookups.join_next()).await {
        if let Ok((ip, Ok(Some(host_name)))) = result {
            host_names.insert(ip, host_name);
        }
    }
    lookups.detach_all();
    host_names
}
