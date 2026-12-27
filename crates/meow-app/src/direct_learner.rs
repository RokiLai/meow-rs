//! Event-driven built-in direct-IP learner for Linux nftables routers.
//!
//! Replaces external WebSocket `/connections` polling with a non-blocking hook
//! fed directly by [`meow_tunnel::Tunnel`] whenever a flow resolves to `DIRECT`.
//! Preserves full compatibility with `domestic-direct-learned.json` (NDJSON)
//! and `inet fw4` timeout sets (`direct4_ws` / `direct6_ws`).

use meow_common::{
    DirectLearnerConfig, DirectLearnerEntry, DirectLearnerSink, DirectLearnerSnapshot,
};
use meow_trie::DomainTrie;
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const CHANNEL_CAPACITY: usize = 512;
const RECENT_LIMIT: usize = 50;
const BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct LearnerEvent {
    ip: IpAddr,
    host: String,
    rule_name: String,
    is_tproxy: bool,
}

#[derive(Debug, Clone)]
struct LearnedRecord {
    set: String,
    expires: u64,
    host: String,
}

#[derive(Debug, Default)]
struct CidrRanges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl CidrRanges {
    fn from_files(cn4_path: Option<&str>, cn6_path: Option<&str>) -> Self {
        let mut ranges = Self::default();
        if let Some(path) = cn4_path {
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    for line in content.lines() {
                        if let Some(r) = parse_v4_cidr(line) {
                            ranges.v4.push(r);
                        }
                    }
                    merge_ranges_u32(&mut ranges.v4);
                }
                Err(e) => warn!("direct-learner: failed to read cn4 file '{}': {}", path, e),
            }
        }
        if let Some(path) = cn6_path {
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    for line in content.lines() {
                        if let Some(r) = parse_v6_cidr(line) {
                            ranges.v6.push(r);
                        }
                    }
                    merge_ranges_u128(&mut ranges.v6);
                }
                Err(e) => warn!("direct-learner: failed to read cn6 file '{}': {}", path, e),
            }
        }
        ranges
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                let idx = self.v4.partition_point(|&(start, _)| start <= n);
                idx > 0 && n <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.contains(IpAddr::V4(mapped));
                }
                let n = u128::from(v6);
                let idx = self.v6.partition_point(|&(start, _)| start <= n);
                idx > 0 && n <= self.v6[idx - 1].1
            }
        }
    }
}

fn parse_v4_cidr(raw: &str) -> Option<(u32, u32)> {
    let s = raw.split('#').next()?.trim();
    if s.is_empty() {
        return None;
    }
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u32>().ok()?),
        None => (s, 32),
    };
    if prefix_len > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn parse_v6_cidr(raw: &str) -> Option<(u128, u128)> {
    let s = raw.split('#').next()?.trim();
    if s.is_empty() {
        return None;
    }
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u32>().ok()?),
        None => (s, 128),
    };
    if prefix_len > 128 {
        return None;
    }
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix_len)
    };
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn merge_ranges_u32(ranges: &mut Vec<(u32, u32)>) {
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable();
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (s, e) = ranges[read];
        if s <= ranges[write].1.saturating_add(1) {
            ranges[write].1 = ranges[write].1.max(e);
        } else {
            write += 1;
            ranges[write] = (s, e);
        }
    }
    ranges.truncate(write + 1);
}

fn merge_ranges_u128(ranges: &mut Vec<(u128, u128)>) {
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable();
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (s, e) = ranges[read];
        if s <= ranges[write].1.saturating_add(1) {
            ranges[write].1 = ranges[write].1.max(e);
        } else {
            write += 1;
            ranges[write] = (s, e);
        }
    }
    ranges.truncate(write + 1);
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// True only for publicly routable unicast IPs outside Fake-IP / CGNAT / RFC1918.
pub fn is_learnable_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
            {
                return false;
            }
            // Exclude 0.0.0.0/8, CGNAT 100.64.0.0/10, Fake-IP/benchmark 198.18.0.0/15, reserved >=240.
            if a == 0 || (a == 100 && (64..=127).contains(&b)) || (a == 198 && (18..=19).contains(&b)) || a >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // Exclude ULA fc00::/7, link-local fe80::/10, documentation 2001:db8::/32.
            if (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 == 0x2001 && v6.segments()[1] == 0x0db8)
            {
                return false;
            }
            true
        }
    }
}

fn build_exclude_trie(patterns: &[String]) -> DomainTrie<()> {
    let mut trie: DomainTrie<()> = DomainTrie::new();
    for raw in patterns {
        let pat = raw.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat.starts_with("+.") || pat.starts_with("*.") || pat.starts_with('.') {
            trie.insert(&pat, ());
        } else {
            // Plain domain like `gvt2.com` excludes both apex and subdomains.
            let suffix = format!("+.{pat}");
            trie.insert(&suffix, ());
        }
    }
    trie.seal();
    trie
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct LearnerState {
    records: HashMap<IpAddr, LearnedRecord>,
    recent: VecDeque<DirectLearnerEntry>,
}

/// Built-in event-driven direct-IP learner.
pub struct DirectLearner {
    config: DirectLearnerConfig,
    cn_ranges: CidrRanges,
    exclude_trie: DomainTrie<()>,
    tx: mpsc::Sender<LearnerEvent>,
    state: Arc<RwLock<LearnerState>>,
    learned_total: Arc<AtomicU64>,
    excluded_total: Arc<AtomicU64>,
    nft_errors: Arc<AtomicU64>,
}

impl DirectLearner {
    /// Start the learner, load any persisted NDJSON entries, restore unexpired
    /// ones into nftables, and spawn the background batch-flusher task.
    pub fn start(config: DirectLearnerConfig) -> Arc<Self> {
        let cn_ranges =
            CidrRanges::from_files(config.cn4_path.as_deref(), config.cn6_path.as_deref());
        let exclude_trie = build_exclude_trie(&config.exclude_domains);
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let state = Arc::new(RwLock::new(LearnerState {
            records: HashMap::new(),
            recent: VecDeque::with_capacity(RECENT_LIMIT),
        }));
        let learned_total = Arc::new(AtomicU64::new(0));
        let excluded_total = Arc::new(AtomicU64::new(0));
        let nft_errors = Arc::new(AtomicU64::new(0));

        let learner = Arc::new(Self {
            config: config.clone(),
            cn_ranges,
            exclude_trie,
            tx,
            state: Arc::clone(&state),
            learned_total: Arc::clone(&learned_total),
            excluded_total: Arc::clone(&excluded_total),
            nft_errors: Arc::clone(&nft_errors),
        });

        // Load persisted records before spawning background loop.
        let restored = learner.load_store();
        if !restored.is_empty() {
            let now = now_unix_secs();
            let batch: Vec<(IpAddr, String, u64)> = restored
                .into_iter()
                .filter_map(|(ip, rec)| {
                    let rem = rec.expires.saturating_sub(now);
                    (rem > 0).then_some((ip, rec.set, rem))
                })
                .collect();
            if !batch.is_empty() {
                info!(
                    "direct-learner: restoring {} persisted direct IPs into nftables",
                    batch.len()
                );
                if let Err(e) = apply_nft_batch(&learner.config, &batch) {
                    warn!("direct-learner: initial nftables restore failed: {}", e);
                    learner.nft_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let worker = Arc::clone(&learner);
        tokio::spawn(async move {
            worker.run_worker(rx).await;
        });

        info!(
            "direct-learner: enabled (table={}, sets={}/{}, cn4_ranges={}, cn6_ranges={}, excludes={})",
            learner.config.nft_table,
            learner.config.set_v4,
            learner.config.set_v6,
            learner.cn_ranges.v4.len(),
            learner.cn_ranges.v6.len(),
            learner.config.exclude_domains.len(),
        );
        learner
    }

    fn is_excluded(&self, ip: IpAddr, host: &str, rule_name: &str, is_tproxy: bool) -> bool {
        if self.config.only_tproxy && !is_tproxy {
            return true;
        }
        if self.config.ignore_match_rule && rule_name.eq_ignore_ascii_case("MATCH") {
            return true;
        }
        let ip = canonical_ip(ip);
        if !is_learnable_ip(ip) {
            return true;
        }
        if self.cn_ranges.contains(ip) {
            return true;
        }
        let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !host_norm.is_empty() && self.exclude_trie.search(&host_norm).is_some() {
            return true;
        }
        false
    }

    fn load_store(&self) -> Vec<(IpAddr, LearnedRecord)> {
        let Some(path) = self.config.store_path.as_deref() else {
            return Vec::new();
        };
        let Ok(content) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        let now = now_unix_secs();
        let mut loaded = Vec::new();
        let mut st = self.state.write();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<DirectLearnerEntry>(trimmed) else {
                continue;
            };
            if entry.e <= now {
                continue;
            }
            let Ok(ip) = entry.i.parse::<IpAddr>() else {
                continue;
            };
            let ip = canonical_ip(ip);
            if !is_learnable_ip(ip) || self.cn_ranges.contains(ip) {
                continue;
            }
            let host_norm = entry.h.trim().trim_end_matches('.').to_ascii_lowercase();
            if !host_norm.is_empty() && self.exclude_trie.search(&host_norm).is_some() {
                continue;
            }
            let rec = LearnedRecord {
                set: entry.s.clone(),
                expires: entry.e,
                host: entry.h.clone(),
            };
            st.records.insert(ip, rec.clone());
            loaded.push((ip, rec));
        }
        loaded
    }

    fn save_store(&self) {
        let Some(path) = self.config.store_path.as_deref() else {
            return;
        };
        let now = now_unix_secs();
        let entries: Vec<DirectLearnerEntry> = {
            let mut st = self.state.write();
            st.records.retain(|_, rec| rec.expires > now);
            st.records
                .iter()
                .map(|(ip, rec)| DirectLearnerEntry {
                    s: rec.set.clone(),
                    i: ip.to_string(),
                    e: rec.expires,
                    h: rec.host.clone(),
                })
                .collect()
        };
        let tmp_path = format!("{path}.tmp");
        let write_result = (|| -> std::io::Result<()> {
            if let Some(parent) = Path::new(path).parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::File::create(&tmp_path)?;
            for entry in &entries {
                serde_json::to_writer(&mut file, entry)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                file.write_all(b"\n")?;
            }
            file.sync_all()?;
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(e) = write_result {
            warn!("direct-learner: failed to persist store '{}': {}", path, e);
        }
    }

    async fn run_worker(self: Arc<Self>, mut rx: mpsc::Receiver<LearnerEvent>) {
        let mut pending: HashMap<IpAddr, (String, u64)> = HashMap::new();
        let mut ticker = tokio::time::interval(BATCH_FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_ev = rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    self.handle_event(ev, &mut pending);
                }
                _ = ticker.tick() => {
                    if !pending.is_empty() {
                        let batch: Vec<(IpAddr, String, u64)> = pending
                            .drain()
                            .map(|(ip, (set, ttl))| (ip, set, ttl))
                            .collect();
                        let cfg = self.config.clone();
                        let res = tokio::task::spawn_blocking(move || apply_nft_batch(&cfg, &batch)).await;
                        match res {
                            Ok(Ok(())) => {
                                let this = Arc::clone(&self);
                                let _ = tokio::task::spawn_blocking(move || this.save_store()).await;
                            }
                            Ok(Err(e)) => {
                                warn!("direct-learner: nft batch update failed: {}", e);
                                self.nft_errors.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => {
                                warn!("direct-learner: nft task join error: {}", e);
                                self.nft_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_event(&self, ev: LearnerEvent, pending: &mut HashMap<IpAddr, (String, u64)>) {
        let ip = canonical_ip(ev.ip);
        if self.is_excluded(ip, &ev.host, &ev.rule_name, ev.is_tproxy) {
            self.excluded_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = now_unix_secs();
        let ttl = self.config.ttl_secs.max(60);
        let new_expires = now.saturating_add(ttl);
        let set_name = match ip {
            IpAddr::V4(_) => self.config.set_v4.clone(),
            IpAddr::V6(_) => self.config.set_v6.clone(),
        };

        let mut st = self.state.write();
        if let Some(existing) = st.records.get(&ip) {
            // Avoid churning nftables/disk for already-fresh entries (>75% TTL left).
            let refresh_threshold = now.saturating_add(ttl * 3 / 4);
            if existing.expires > refresh_threshold {
                return;
            }
        }
        let host = if !ev.host.is_empty() {
            ev.host
        } else {
            st.records
                .get(&ip)
                .map(|r| r.host.clone())
                .unwrap_or_default()
        };
        st.records.insert(
            ip,
            LearnedRecord {
                set: set_name.clone(),
                expires: new_expires,
                host: host.clone(),
            },
        );
        if st.recent.len() >= RECENT_LIMIT {
            st.recent.pop_front();
        }
        st.recent.push_back(DirectLearnerEntry {
            s: set_name.clone(),
            i: ip.to_string(),
            e: new_expires,
            h: host,
        });
        drop(st);

        self.learned_total.fetch_add(1, Ordering::Relaxed);
        pending.insert(ip, (set_name, ttl));
        debug!("direct-learner: queued {} for nft set", ip);
    }
}

impl DirectLearnerSink for DirectLearner {
    fn observe(&self, ip: IpAddr, host: &str, rule_name: &str, is_tproxy: bool) {
        let _ = self.tx.try_send(LearnerEvent {
            ip,
            host: host.to_string(),
            rule_name: rule_name.to_string(),
            is_tproxy,
        });
    }

    fn snapshot(&self) -> DirectLearnerSnapshot {
        let now = now_unix_secs();
        let st = self.state.read();
        let mut v4_count = 0usize;
        let mut v6_count = 0usize;
        for (ip, rec) in &st.records {
            if rec.expires > now {
                match ip {
                    IpAddr::V4(_) => v4_count += 1,
                    IpAddr::V6(_) => v6_count += 1,
                }
            }
        }
        DirectLearnerSnapshot {
            enabled: true,
            v4_count,
            v6_count,
            learned_total: self.learned_total.load(Ordering::Relaxed),
            excluded_total: self.excluded_total.load(Ordering::Relaxed),
            nft_errors: self.nft_errors.load(Ordering::Relaxed),
            recent: st.recent.iter().rev().cloned().collect(),
        }
    }
}

fn format_nft_batch(table: &str, batch: &[(IpAddr, String, u64)]) -> String {
    let mut script = String::new();
    for (ip, set_name, ttl) in batch {
        script.push_str(&format!(
            "add element inet {} {} {{ {} timeout {}s }}\n",
            table, set_name, ip, ttl
        ));
    }
    script
}

fn apply_nft_batch(
    config: &DirectLearnerConfig,
    batch: &[(IpAddr, String, u64)],
) -> std::io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let script = format_nft_batch(&config.nft_table, batch);
    let mut child = Command::new(&config.nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("nft exited with {}: {}", output.status, stderr.trim()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn learnable_ip_filters_private_fakeip_and_cgnat() {
        assert!(!is_learnable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_learnable_ip("192.168.31.1".parse().unwrap()));
        assert!(!is_learnable_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_learnable_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_learnable_ip("198.18.0.22".parse().unwrap()));
        assert!(!is_learnable_ip("fe80::1".parse().unwrap()));
        assert!(!is_learnable_ip("fc00::1".parse().unwrap()));

        assert!(is_learnable_ip("43.109.131.21".parse().unwrap()));
        assert!(is_learnable_ip("2606:b740:1:20::102".parse().unwrap()));
    }

    #[test]
    fn cidr_ranges_binary_search_and_merge() {
        let dir = tempfile::tempdir().unwrap();
        let cn4 = dir.path().join("cn4.txt");
        let cn6 = dir.path().join("cn6.txt");
        std::fs::write(&cn4, "# comment\n1.0.1.0/24\n1.0.2.0/24\n223.5.5.0/24\n").unwrap();
        std::fs::write(&cn6, "2400:3200::/32\n").unwrap();

        let ranges = CidrRanges::from_files(cn4.to_str(), cn6.to_str());
        assert!(ranges.contains("1.0.1.5".parse().unwrap()));
        assert!(ranges.contains("1.0.2.250".parse().unwrap()));
        assert!(ranges.contains("223.5.5.5".parse().unwrap()));
        assert!(!ranges.contains("8.8.8.8".parse().unwrap()));
        assert!(ranges.contains("2400:3200::1".parse().unwrap()));
        assert!(!ranges.contains("2606:4700::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn learner_excludes_domains_and_batches_nft_and_ndjson() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("learned.json");
        let nft_log = dir.path().join("nft.log");
        let mock_nft = dir.path().join("mock-nft.sh");
        std::fs::write(
            &mock_nft,
            format!("#!/bin/sh\ncat >> {}\n", nft_log.display()),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&mock_nft).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_nft, perms).unwrap();

        let cfg = DirectLearnerConfig {
            enable: true,
            nft_bin: mock_nft.to_string_lossy().into_owned(),
            nft_table: "fw4".to_string(),
            set_v4: "direct4_ws".to_string(),
            set_v6: "direct6_ws".to_string(),
            cn4_path: None,
            cn6_path: None,
            store_path: Some(store.to_string_lossy().into_owned()),
            ttl_secs: 3600,
            only_tproxy: true,
            ignore_match_rule: false,
            exclude_domains: vec!["gvt2.com".to_string(), "googleapis.com".to_string()],
        };

        let learner = DirectLearner::start(cfg);
        // Excluded by domain:
        learner.observe("142.250.1.1".parse().unwrap(), "beacons.gvt2.com", "GEOSITE", true);
        // Excluded by non-tproxy:
        learner.observe("43.109.131.21".parse().unwrap(), "example.cn", "GEOSITE", false);
        // Excluded by Fake-IP:
        learner.observe("198.18.0.5".parse().unwrap(), "example.cn", "GEOSITE", true);
        // Learnable IPv4 & IPv6:
        learner.observe("43.109.131.21".parse().unwrap(), "sns-v10.rednotecdn.com", "GEOSITE", true);
        learner.observe("2603:1061:14:143::1".parse().unwrap(), "c.msn.cn", "GEOSITE", true);

        tokio::time::sleep(Duration::from_millis(1300)).await;

        let snap = learner.snapshot();
        assert!(snap.enabled);
        assert_eq!(snap.v4_count, 1);
        assert_eq!(snap.v6_count, 1);
        assert_eq!(snap.learned_total, 2);
        assert_eq!(snap.excluded_total, 3);
        assert_eq!(snap.nft_errors, 0);

        let nft_out = std::fs::read_to_string(&nft_log).unwrap();
        assert!(nft_out.contains("add element inet fw4 direct4_ws { 43.109.131.21 timeout 3600s }"));
        assert!(nft_out.contains("add element inet fw4 direct6_ws { 2603:1061:14:143::1 timeout 3600s }"));

        let persisted = std::fs::read_to_string(&store).unwrap();
        assert!(persisted.contains("\"i\":\"43.109.131.21\""));
        assert!(persisted.contains("\"h\":\"sns-v10.rednotecdn.com\""));
    }
}
