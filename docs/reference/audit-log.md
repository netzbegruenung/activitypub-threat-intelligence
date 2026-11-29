# Audit log

With `[audit] enabled = true` the daemon logs every change to an observable
to stdout, next to the other log messages, so the systemd journal captures
it. Audit lines have the target `audit` and are logged at INFO regardless
of `RUST_LOG`:

```sh
journalctl -u pubsecd -g ' audit: '
```

```text
INFO audit: observation received by="api:fail2ban" agent="pubsec-fail2ban/2026.11.8" obs_type="ipv4-addr" value="45.13.7.9" behavior="ssh-bruteforce" count=12 seen="…" tlp="green"
INFO audit: evidence stored by="daemon" obs_type="ipv4-addr" value="45.13.7.9" behavior="ssh-bruteforce" evidence="Sighting" id="https://ti.example.net/objects/…" tlp="green"
INFO audit: active changed by="daemon" obs_type="ipv4-addr" value="45.13.7.9" behavior="ssh-bruteforce" changes="added,activated" active=true flagged=false suspended=false allowlisted=false expiry="…" tlp="green" support=2.0 dispute=0.0
INFO audit: allowlist added by="control:uid=1000" obs_type="ipv4-addr" value="45.13.7.9" behavior="all" id=3 scope="local" summary="our scanner"
```

## Events

| Event | When |
|---|---|
| `observation received` | A sensor pushed an observation (`POST /api/v1/observations`). `agent` is the sensor's User-Agent (e.g. `pubsec-fail2ban/…` or `pubsec-rspamd/…`), if it sent one. |
| `evidence stored`, `evidence updated` | A Sighting, ThreatIndicator or Opinion was stored or replaced by a newer copy: from a peer (inbox or pull sync) or an own Sighting from a publish batch. |
| `evidence withdrawn` | A peer withdrew evidence with `Delete` or a Tombstone. |
| `evidence purged` | Retention removed evidence that can no longer contribute (spec Section 11). |
| `allowlist added`, `allowlist extended`, `allowlist removed` | An allowlist entry was changed in the TUI, over the REST API or by resolving a review item. Published entries name their Opinion (`object`). |
| `review resolved` | A review item was dismissed, suspended or allowlisted. |
| `active changed` | A recompute changed an entry of the active list. `changes` lists `added`, `activated`/`deactivated`, `suspended`/`unsuspended`, `flagged`/`unflagged`, `expiry`, `tlp` (while listed) or `removed`; the other fields show the new state. New entries that are neither listed, suspended nor flagged are left out. |

## Who caused it

`by` names who caused the change: `api:<token name>`, `control:uid=<uid>`,
`peer:<actor id>` or `daemon`. Strings are quoted and escaped, so remote
values cannot break or forge lines. Pushed observations are logged one per
line, so busy sensors produce many lines.

## Per-token records

Independently of the audit log, the daemon records which API tokens pushed
each observable, with the last User-Agent, count and first/last seen per
token. The TUI's **Lookup** tab lists them under "Local observations (own
sensors)", together with the own Sighting they were published in. Values
only known from peers have no such rows.

## Useful queries

```sh
# Everything about one address today
journalctl -u pubsecd --since today -g 'audit: .*value="45.13.7.9"'

# What a given server reported
journalctl -u pubsecd -g 'audit: observation received by="api:web1-push"'

# What got listed or delisted
journalctl -u pubsecd -g 'audit: active changed'
```
