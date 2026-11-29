# pubsec-allowlist

`pubsec-allowlist` keeps the local or published allowlist in sync with a
hand-edited text file through the REST API (needs an `allowlist` token). The
file holds one IP address, CIDR prefix or domain per line; `#` starts a
comment and blank lines are ignored. Entries apply to all behaviours. Local
entries never expire; published entries are valid for `valid_for_days` and
renewed while the tool runs.

| Flag | Effect |
|---|---|
| `--append` | Values in the file are added; nothing is removed. |
| `--source-of-truth` | Values are added, and entries this tool created are removed once their value is no longer in the file. |
| `--once` | Reconcile once and exit, e.g. from cron. |
| `--check` | Validates the config. |

```sh
pubsec-allowlist -c /etc/pubsec-allowlist/config.toml --check
pubsec-allowlist -c /etc/pubsec-allowlist/config.toml --source-of-truth
```

The configuration format is in the
[configuration reference](../reference/configuration.md#pubsec-allowlist).
The systemd unit in the Debian package runs in `--append` mode. To make the
file the source of truth, override `ExecStart` with `systemctl edit
pubsec-allowlist`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/pubsec-allowlist --config /etc/pubsec-allowlist/config.toml --source-of-truth
```

## Behaviour

- **Reconcile:** the whole file is read every `poll_interval_secs`. A change
  is applied once the content is the same at two consecutive reads, so a
  half-written file is not used. Every `resync_interval_secs` the file is
  reconciled anyway, which restores entries removed in the TUI. Additions
  are sent before removals.
- **Present values:** a value counts as present only if an unexpired entry
  of the configured scope exists that applies to all behaviours (and, for
  published entries, has the configured TLP). A TUI entry restricted to some
  behaviours does not count, and the tool adds its own entry.
- **Ownership:** entries the tool creates carry the internal source
  `pubsec-allowlist:<path>` (`file.source`), which is never published.
  Source-of-truth mode removes only these, unless `prune_all = true`, which
  removes every entry of the scope that is not in the file. Use a distinct
  source per file if you run several instances. `file.summary` is an
  optional rationale; published entries carry it as the Opinion's
  `summary`.
- **Guards:** a missing or unreadable file changes nothing. A file without
  values removes nothing unless `allow_empty = true`, and a reconcile that
  would remove more than `max_removals` entries (default 100) removes none.
  Invalid lines are logged and skipped.
- **Domains** cover only themselves, not their subdomains (unlike
  `policy.allowlist` in the pubsecd config).
- **Rejected values** are logged when the file changes and retried at the
  next resync.
- **Outages:** if pubsecd is unreachable, the reconcile is retried with
  backoff.

## Published entries

With `file.scope = "published"` the entries are federated as
`strongly-disagree` Opinions with `file.tlp` (required; not RED).

- The token needs `allowlist` and `publish`; removals send `Delete` to
  followers.
- Activities go out with pubsecd's next publish batch, so a bulk import or a
  TLP change becomes a few activities, not one per line.
- Values must pass the checks for published evidence (no private addresses,
  prefixes of at least /24 or /48); pubsecd rejects the others.
- Entries are valid for `valid_for_days` (default 90) and are extended with
  an `Update` once they expire within `renew_before_days` (default a tenth).
- An entry with another TLP does not count: changing `file.tlp` publishes
  new entries, and in source-of-truth mode withdraws the old ones.
- An instance manages one scope; run two instances for local and published
  entries.
- Published entries suspend values in the own active list, but only local
  entries make `POST /api/v1/observations` reject a value.
