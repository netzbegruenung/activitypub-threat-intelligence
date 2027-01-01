//! Local feeds: downloaded block lists that count towards the quorum but are
//! never published.

use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::{routing::get, Router};
use pubsec_core::protocol::{Reply, Request};
use pubsecd::config::Config;
use pubsecd::state::AppState;
use pubsecd::{db, engine, feeds, keys::Keys};

/// A list server whose answer the test can change.
#[derive(Clone)]
struct ListServer {
    url: String,
    answer: Arc<Mutex<(u16, String)>>,
}

impl ListServer {
    async fn start(body: &str) -> Self {
        let answer = Arc::new(Mutex::new((200, body.to_string())));
        let shared = answer.clone();
        let app = Router::new().route(
            "/list.txt",
            get(move || async move {
                let (status, body) = shared.lock().unwrap().clone();
                (StatusCode::from_u16(status).unwrap(), body)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.txt", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, answer }
    }

    fn set(&self, status: u16, body: &str) {
        *self.answer.lock().unwrap() = (status, body.to_string());
    }
}

fn state(dir: &Path, feeds: &str) -> AppState {
    let cfg = Config::parse(&format!(
        r#"
[instance]
base_url = "http://127.0.0.1:1"
organization = "Org"
[storage]
database = "{dir}/db.sqlite"
key_file = "{dir}/key.pem"
[public]
bind = "127.0.0.1:0"
[api]
bind = "127.0.0.1:0"
[control]
socket = "{dir}/control.sock"
[federation]
allow_http = true
allow_private_addresses = true
[policy]
allowlist = ["8.8.8.8"]
{feeds}
"#,
        dir = dir.display()
    ))
    .unwrap();
    let db = db::Db::open(&cfg.storage.database).unwrap();
    let keys = Keys::load_or_generate(&cfg.storage.key_file).unwrap();
    AppState::new(cfg, db, keys).unwrap()
}

fn feed(name: &str, url: &str, extra: &str) -> String {
    format!(
        "[[feed]]\nname = \"{name}\"\nurl = \"{url}\"\nbehavior = \"ssh-bruteforce\"\n{extra}\n"
    )
}

/// Ask the running daemon for its status over the control socket.
async fn ctl_status(d: &pubsecd::Daemon) -> Reply {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let stream = tokio::net::UnixStream::connect(&d.state.cfg.control.socket)
        .await
        .unwrap();
    let (r, mut w) = stream.into_split();
    let mut line = serde_json::to_vec(&Request::Status).unwrap();
    line.push(b'\n');
    w.write_all(&line).await.unwrap();
    let reply = BufReader::new(r)
        .lines()
        .next_line()
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&reply).unwrap()
}

async fn refresh(s: &AppState, i: usize) -> anyhow::Result<usize> {
    feeds::refresh(s, &s.cfg.feed[i]).await
}

/// Values on the active list after a recompute.
async fn active(s: &AppState) -> Vec<String> {
    engine::recompute(s).await.unwrap();
    s.db.call(|c| db::list_active(c, chrono::Utc::now(), None, None, false))
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.observable_value)
        .collect()
}

async fn count(s: &AppState, table: &'static str) -> i64 {
    s.db.call(move |c| Ok(c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?))
        .await
        .unwrap()
}

#[tokio::test]
async fn feed_with_weight_k_lists_alone() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n2a00:1450:4001::1\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    assert_eq!(refresh(&s, 0).await.unwrap(), 2);
    assert_eq!(active(&s).await, ["45.13.7.9", "2a00:1450:4001::1"]);
}

#[tokio::test]
async fn default_weight_needs_a_second_source() {
    let dir = tempfile::tempdir().unwrap();
    let a = ListServer::start("45.13.7.9\n45.13.7.10\n").await;
    let b = ListServer::start("45.13.7.9\n").await;
    let s = state(
        dir.path(),
        &(feed("a", &a.url, "") + &feed("b", &b.url, "")),
    );
    refresh(&s, 0).await.unwrap();
    assert!(active(&s).await.is_empty());
    refresh(&s, 1).await.unwrap();
    assert_eq!(active(&s).await, ["45.13.7.9"]);
}

#[tokio::test]
async fn feed_entries_never_become_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    refresh(&s, 0).await.unwrap();
    assert_eq!(active(&s).await.len(), 1);
    // Everything that is published comes from these tables.
    pubsecd::publish::run_batch(&s).await.unwrap();
    for table in ["evidence", "observations", "pending_opinions", "review"] {
        assert_eq!(count(&s, table).await, 0, "{table}");
    }
}

#[tokio::test]
async fn entry_removed_by_the_provider_is_delisted() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n45.13.7.10\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    refresh(&s, 0).await.unwrap();
    srv.set(200, "45.13.7.10\n");
    refresh(&s, 0).await.unwrap();
    assert_eq!(active(&s).await, ["45.13.7.10"]);
}

#[tokio::test]
async fn failed_download_keeps_the_last_list() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    refresh(&s, 0).await.unwrap();
    for (status, body) in [
        (500, "45.13.7.10\n"),
        (302, ""),
        (200, ""),
        (200, "# nothing today\n"),
        (200, "<html>\n<body>\nDown for maintenance\n</body>\n"),
    ] {
        srv.set(status, body);
        assert!(refresh(&s, 0).await.is_err(), "{status} {body:?}");
        assert_eq!(active(&s).await, ["45.13.7.9"], "{status} {body:?}");
    }
}

#[tokio::test]
async fn list_that_is_no_longer_refreshed_expires() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    refresh(&s, 0).await.unwrap();
    // The Sighting TTL of ssh-bruteforce is one day.
    let old = db::ts(chrono::Utc::now() - chrono::TimeDelta::hours(25));
    s.db.call(move |c| Ok(c.execute("UPDATE feeds SET fetched = ?1", [old])?))
        .await
        .unwrap();
    assert!(active(&s).await.is_empty());
}

#[tokio::test]
async fn allowlist_wins_over_feeds() {
    let dir = tempfile::tempdir().unwrap();
    // The prefix is not covered by the allowlisted 8.8.8.8 but contains it.
    let srv = ListServer::start("8.8.8.8\n8.8.8.0/24\n45.13.7.0/24\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    refresh(&s, 0).await.unwrap();
    assert_eq!(active(&s).await, ["45.13.7.0/24"]);
}

#[tokio::test]
async fn short_prefixes_need_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("1.10.16.0/20 ; SBL256894\n45.13.7.0/24 ; SBL1\n").await;
    let s = state(
        dir.path(),
        &(feed("strict", &srv.url, "weight = 2")
            + &feed("drop", &srv.url, "weight = 2\nmin_v4_prefix = 16")),
    );
    refresh(&s, 0).await.unwrap();
    assert_eq!(active(&s).await, ["45.13.7.0/24"]);
    refresh(&s, 1).await.unwrap();
    assert_eq!(active(&s).await, ["1.10.16.0/20", "45.13.7.0/24"]);
}

#[tokio::test]
async fn feeds_removed_from_the_config_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    refresh(&s, 0).await.unwrap();
    assert_eq!(count(&s, "feed_entries").await, 1);

    // Kept while name and URL are unchanged, e.g. across a restart.
    let s = state(dir.path(), &feed("a", &srv.url, "weight = 2"));
    feeds::prune(&s).await.unwrap();
    assert_eq!(active(&s).await, ["45.13.7.9"]);

    let s = state(dir.path(), &feed("a", "http://127.0.0.1:1/other", ""));
    feeds::prune(&s).await.unwrap();
    assert_eq!(count(&s, "feeds").await, 0);
    assert_eq!(count(&s, "feed_entries").await, 0);
}

#[tokio::test]
async fn status_reports_every_feed() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n45.13.7.10\n").await;
    let s = state(
        dir.path(),
        &(feed("a", &srv.url, "weight = 2") + &feed("b", &srv.url, "")),
    );
    refresh(&s, 0).await.unwrap();
    let st = feeds::status(&s).await.unwrap();
    assert_eq!(st.len(), 2);
    assert_eq!(
        (st[0].name.as_str(), st[0].weight, st[0].entries),
        ("a", 2.0, 2)
    );
    assert!(st[0].fetched.is_some() && st[0].last_error.is_none());
    // Not downloaded yet.
    assert_eq!((st[1].name.as_str(), st[1].entries), ("b", 0));
    assert!(st[1].fetched.is_none() && st[1].last_error.is_none());
}

#[tokio::test]
async fn status_shows_an_error_until_the_next_success() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n").await;
    let s = state(dir.path(), &feed("a", &srv.url, ""));
    refresh(&s, 0).await.unwrap();
    let before = feeds::status(&s).await.unwrap()[0].fetched;

    srv.set(503, "");
    refresh(&s, 0).await.unwrap_err();
    let st = feeds::status(&s).await.unwrap().remove(0);
    assert!(st.last_error.unwrap().contains("503"));
    assert_eq!((st.entries, st.fetched), (1, before));

    srv.set(200, "45.13.7.9\n");
    refresh(&s, 0).await.unwrap();
    assert!(feeds::status(&s).await.unwrap()[0].last_error.is_none());
}

#[tokio::test]
async fn errors_do_not_reveal_the_url() {
    let dir = tempfile::tempdir().unwrap();
    // Nothing listens on port 1.
    let mut s = state(dir.path(), &feed("a", "http://127.0.0.1:1/?key=secret", ""));
    let err = refresh(&s, 0).await.unwrap_err();
    assert!(!format!("{err:#}").contains("secret"), "{err:#}");
    s.cfg.federation.allow_private_addresses = false;
    let err = refresh(&s, 0).await.unwrap_err();
    assert!(!format!("{err:#}").contains("secret"), "{err:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_downloads_feeds_on_start() {
    let dir = tempfile::tempdir().unwrap();
    let srv = ListServer::start("45.13.7.9\n").await;
    let cfg = state(dir.path(), &feed("a", &srv.url, "weight = 2")).cfg;
    let d = pubsecd::start(cfg).await.unwrap();
    for _ in 0..100 {
        let n = d
            .state
            .db
            .call(|c| Ok(db::list_active(c, chrono::Utc::now(), None, None, false)?.len()))
            .await
            .unwrap();
        if n == 1 {
            let Reply::Status(st) = ctl_status(&d).await else {
                panic!("no status");
            };
            assert_eq!((st.feeds[0].name.as_str(), st.feeds[0].entries), ("a", 1));
            d.shutdown();
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("feed was not loaded");
}
