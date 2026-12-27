//! Contracts for built-in direct-IP learning (`direct-learner:` config).
//!
//! When a routed flow resolves to `DIRECT` with a real destination IP, the
//! tunnel notifies the optional [`DirectLearnerSink`] via a non-blocking hook.
//! The implementation in `meow-app` filters out private/CN/excluded targets,
//! batches updates into nftables timeout sets, persists NDJSON records
//! compatible with `domestic-direct-learned.json`, and exposes a live snapshot
//! for `GET /direct-learner`.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Default TTL for learned nftables elements (14 days, matching existing learner).
pub const DEFAULT_TTL_SECS: u64 = 14 * 24 * 60 * 60;

fn default_nft_bin() -> String {
    "/usr/sbin/nft".to_string()
}

fn default_nft_table() -> String {
    "fw4".to_string()
}

fn default_set_v4() -> String {
    "direct4_ws".to_string()
}

fn default_set_v6() -> String {
    "direct6_ws".to_string()
}

fn default_ttl_secs() -> u64 {
    DEFAULT_TTL_SECS
}

fn default_true() -> bool {
    true
}

/// Configuration for the built-in direct-IP learner (`direct-learner:` block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DirectLearnerConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_nft_bin")]
    pub nft_bin: String,
    #[serde(default = "default_nft_table")]
    pub nft_table: String,
    #[serde(default = "default_set_v4")]
    pub set_v4: String,
    #[serde(default = "default_set_v6")]
    pub set_v6: String,
    #[serde(default)]
    pub cn4_path: Option<String>,
    #[serde(default)]
    pub cn6_path: Option<String>,
    #[serde(default)]
    pub store_path: Option<String>,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_true")]
    pub only_tproxy: bool,
    #[serde(default)]
    pub ignore_match_rule: bool,
    #[serde(default)]
    pub exclude_domains: Vec<String>,
}

impl Default for DirectLearnerConfig {
    fn default() -> Self {
        Self {
            enable: false,
            nft_bin: default_nft_bin(),
            nft_table: default_nft_table(),
            set_v4: default_set_v4(),
            set_v6: default_set_v6(),
            cn4_path: None,
            cn6_path: None,
            store_path: None,
            ttl_secs: DEFAULT_TTL_SECS,
            only_tproxy: true,
            ignore_match_rule: false,
            exclude_domains: Vec::new(),
        }
    }
}

/// One persisted / reported learned IP record.
/// Uses the compact NDJSON field names (`s`, `i`, `e`, `h`) compatible with
/// `/etc/openclash/custom/domestic-direct-learned.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectLearnerEntry {
    pub s: String,
    pub i: String,
    pub e: u64,
    #[serde(default)]
    pub h: String,
}

/// Read-only status snapshot returned by `GET /direct-learner`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectLearnerSnapshot {
    pub enabled: bool,
    pub v4_count: usize,
    pub v6_count: usize,
    pub learned_total: u64,
    pub excluded_total: u64,
    pub nft_errors: u64,
    pub recent: Vec<DirectLearnerEntry>,
}

/// Non-blocking sink installed on [`meow_tunnel::Tunnel`].
pub trait DirectLearnerSink: Send + Sync {
    /// Observe a `DIRECT`-routed flow. Implementations must never block the
    /// caller's hot path.
    fn observe(&self, ip: IpAddr, host: &str, rule_name: &str, is_tproxy: bool);

    /// Return a point-in-time snapshot for the REST API.
    fn snapshot(&self) -> DirectLearnerSnapshot;
}
