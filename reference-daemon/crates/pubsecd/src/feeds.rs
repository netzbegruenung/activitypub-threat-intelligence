//! Local feeds: public block lists downloaded by this node.
//!
//! Every list acts as one trusted operator `feed:<name>` with its own weight
//! in the quorum. Entries live in their own table, never in `evidence`, so
//! they cannot be published, synchronised or relayed to peers.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{bail, Context};
use chrono::Utc;
use pubsec_core::normalize::{self, NormError, NormPolicy};
use pubsec_core::protocol::FeedInfo;
use pubsec_core::ObservableType;

use crate::client;
use crate::config::Feed;
use crate::db;
use crate::state::{AppState, Shared};

/// Larger lists are rejected as a whole: the engine loads every entry on
/// each recompute.
const MAX_ENTRIES: usize = 100_000;
/// Longest wait before a failed download is tried again.
const RETRY_SECS: u64 = 900;

/// Operator id under which a feed counts.
pub fn operator(name: &str) -> String {
    format!("feed:{name}")
}

#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    pub entries: BTreeSet<(ObservableType, String)>,
    /// Valid values that the local policy does not accept, e.g. private
    /// ranges or prefixes that are too short.
    pub skipped: usize,
    /// Lines that are not an observable at all.
    pub invalid: usize,
}

/// Parse a list with one IP address, prefix or domain per line. `#` and `;`
/// start a comment; further columns are ignored.
pub fn parse_list(text: &str, policy: &NormPolicy) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default();
        let mut columns = line.split_whitespace();
        let Some(value) = columns.next() else {
            continue;
        };
        // "start end" ranges: listing only the start would be wrong.
        if columns.next().is_some_and(|c| c.parse::<IpAddr>().is_ok()) {
            out.invalid += 1;
            continue;
        }
        match normalize::normalise(value, None, policy) {
            Ok(entry) => {
                out.entries.insert(entry);
            }
            Err(NormError::PrefixTooShort { .. } | NormError::SpecialPurpose(_)) => {
                out.skipped += 1
            }
            Err(_) => out.invalid += 1,
        }
    }
    out
}

/// Download a feed and replace its stored entries. On any error the previous
/// entries stay; they expire with the Sighting TTL of the behaviour.
/// Returns the number of entries.
pub async fn refresh(state: &AppState, feed: &Feed) -> anyhow::Result<usize> {
    let result = download(state, feed).await;
    let mut errors = state.feed_errors.lock().unwrap_or_else(|e| e.into_inner());
    match &result {
        Ok(_) => errors.remove(&feed.name),
        Err(e) => errors.insert(feed.name.clone(), format!("{e:#}")),
    };
    result
}

async fn download(state: &AppState, feed: &Feed) -> anyhow::Result<usize> {
    let fetched = Utc::now();
    let text = client::get_text(state, feed.url.as_str()).await?;
    let mut policy = state.cfg.norm_policy();
    policy.min_v4_prefix = feed.min_v4_prefix.unwrap_or(policy.min_v4_prefix);
    policy.min_v6_prefix = feed.min_v6_prefix.unwrap_or(policy.min_v6_prefix);
    let Parsed {
        entries,
        skipped,
        invalid,
    } = parse_list(&text, &policy);
    let n = entries.len();
    if n == 0 {
        bail!("no usable entries ({skipped} skipped, {invalid} invalid lines)");
    }
    if invalid > n + skipped {
        bail!("not a list: {invalid} invalid lines, {n} entries");
    }
    if n > MAX_ENTRIES {
        bail!("{n} entries, at most {MAX_ENTRIES} are supported");
    }
    let (name, url) = (feed.name.clone(), feed.url.to_string());
    state
        .db
        .call(move |c| db::replace_feed(c, &name, &url, fetched, &entries))
        .await?;
    state.recompute.notify_one();
    tracing::info!(feed = %feed.name, entries = n, skipped, invalid, "feed updated");
    Ok(n)
}

/// State of the configured feeds, for the control socket.
pub async fn status(state: &AppState) -> anyhow::Result<Vec<FeedInfo>> {
    let mut stored = state.db.call(|c| db::feed_stats(c)).await?;
    let errors = state.feed_errors.lock().unwrap_or_else(|e| e.into_inner());
    Ok(state
        .cfg
        .feed
        .iter()
        .map(|f| {
            let (fetched, entries) = stored.remove(&f.name).unzip();
            FeedInfo {
                name: f.name.clone(),
                behavior: f.behavior,
                weight: f.weight,
                entries: entries.unwrap_or(0),
                fetched,
                last_error: errors.get(&f.name).cloned(),
            }
        })
        .collect())
}

/// Drop stored lists that are no longer configured under this name and URL.
pub async fn prune(state: &AppState) -> anyhow::Result<()> {
    let keep: Vec<(String, String)> = state
        .cfg
        .feed
        .iter()
        .map(|f| (f.name.clone(), f.url.to_string()))
        .collect();
    state.db.call(move |c| db::prune_feeds(c, &keep)).await
}

/// Keep one feed up to date. A restart does not download it again before it
/// is due.
pub async fn feed_loop(state: Shared, feed: Feed) {
    let interval = Duration::from_secs(feed.interval_secs);
    let name = feed.name.clone();
    let last = state
        .db
        .call(move |c| db::feed_fetched(c, &name))
        .await
        .unwrap_or_default();
    if let Some(last) = last {
        let age = (Utc::now() - last).to_std().unwrap_or_default();
        tokio::time::sleep(interval.saturating_sub(age)).await;
    }
    loop {
        let wait = match refresh(&state, &feed).await {
            Ok(_) => interval,
            Err(e) => {
                tracing::warn!(feed = %feed.name, "feed not updated, keeping the last list: {e:#}");
                interval.min(Duration::from_secs(RETRY_SECS))
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// Start the download task of every configured feed.
pub async fn run(state: Shared) {
    if let Err(e) = prune(&state).await.context("removing old feeds") {
        tracing::error!("{e:#}");
    }
    let mut tasks = tokio::task::JoinSet::new();
    for feed in state.cfg.feed.clone() {
        tasks.spawn(feed_loop(state.clone(), feed));
    }
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> (Vec<String>, usize, usize) {
        let p = parse_list(text, &NormPolicy::default());
        (
            p.entries.into_iter().map(|(_, v)| v).collect(),
            p.skipped,
            p.invalid,
        )
    }

    #[test]
    fn plain_list_with_comments() {
        let text = "# blocklist\r\n; also a comment\r\n\r\n45.13.7.9\r\n 45.13.7.10 # noisy\r\n45.13.7.9\r\n2A00:1450:4001::1\r\n";
        assert_eq!(
            parse(text),
            (
                vec![
                    "45.13.7.10".into(),
                    "45.13.7.9".into(),
                    "2a00:1450:4001::1".into()
                ],
                0,
                0
            )
        );
    }

    #[test]
    fn extra_columns_are_ignored() {
        // IPsum (value, number of lists) and Spamhaus DROP (prefix ; id).
        assert_eq!(
            parse("45.13.7.9\t9\n45.13.8.0/24 ; SBL1\n45.13.9.0/24;SBL2\n").0,
            ["45.13.7.9", "45.13.8.0/24", "45.13.9.0/24"]
        );
    }

    #[test]
    fn address_ranges_are_not_read_as_single_addresses() {
        // DShield: start, end, prefix length.
        assert_eq!(
            parse("45.13.7.0\t45.13.7.255\t24\t1234\n45.13.7.1-45.13.7.9\n"),
            (vec![], 0, 2)
        );
    }

    #[test]
    fn values_outside_the_policy_are_skipped() {
        // Lists such as FireHOL level 1 contain private ranges.
        assert_eq!(
            parse("10.0.0.0/8\n192.168.1.1\n100.64.0.1\n45.0.0.0/8\n0.0.0.0/0\n45.13.7.9\n"),
            (vec!["45.13.7.9".into()], 5, 0)
        );
    }

    #[test]
    fn garbage_is_counted_as_invalid() {
        assert_eq!(parse("<html>\n45.13.7.999\n45.13.7.9\n").2, 2);
    }
}
