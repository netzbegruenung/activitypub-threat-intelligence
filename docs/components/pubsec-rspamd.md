# pubsec-rspamd

`pubsec-rspamd` connects Rspamd to pubsecd in both directions. It runs one
local HTTP endpoint (`[server].bind`, default `127.0.0.1:11380`):

| Path | Direction |
|---|---|
| `POST /v1/report` | A Lua plugin in Rspamd posts the result of each scanned message. IPs and, optionally, SPF-authenticated envelope-from domains that keep sending bad messages are reported to pubsecd as observations (`[ingest]`, needs a `push` token). |
| `GET /maps/<name>` | pubsecd's active list as multimap files, refreshed every `maps.interval_secs` (`[maps]`, needs a `read` token). |

| Subcommand | Effect |
|---|---|
| `run` | Serves the endpoint and runs the configured sections. |
| `maps` | Fetches the active list once and prints all maps. |
| `check` | Validates the config. |

```sh
pubsec-rspamd -c /etc/pubsec-rspamd/config.toml check
pubsec-rspamd -c /etc/pubsec-rspamd/config.toml run
```

The configuration format is in the
[configuration reference](../reference/configuration.md#pubsec-rspamd).
Keep the endpoint on loopback: the maps contain TLP-restricted data, limited
by the read token's `max_tlp`.

## Package configuration

The Debian package depends on `rspamd` and configures the integration
interactively on install. It asks for

1. the pubsecd API URL,
2. the `push` and `read` API tokens,
3. whether to report spam senders (`[ingest]`) and, if so, own relays and
   backup MX that must never be reported (`ignore_networks`),
4. whether to report envelope-from domains too (`[ingest.envelope_from]`)
   and own domains to exclude (added to `ignore_domains`), and
5. whether to score messages with the active list (`[maps]`).

Reported IPs and domains use TLP:GREEN. `/etc/pubsec-rspamd/config.toml` is
generated from the answers and managed with `ucf`, so hand edits survive
upgrades. Re-run the questions with:

```sh
dpkg-reconfigure pubsec-rspamd
```

The questions default to the settings in the installed configuration. When
upgrading from 2026.11.9 or older, which shipped `config.toml` as a conffile,
a modified configuration is kept: `ucf` shows the differences to the
generated one and keeps the installed file unless told otherwise.

The tokens are removed from the debconf database once written. The package
installs these files for Rspamd:

| File | |
|---|---|
| `/etc/rspamd/lua.local.d/pubsec.lua` | the reporter plugin (conffile) |
| `/etc/rspamd/modules.local.d/pubsec.conf` | plugin settings without the secret (conffile) |
| `/etc/rspamd/local.d/pubsec_secret.inc` | the report secret, copied from `ingest.report_secret` (generated randomly on install) whenever the package is configured; do not edit |
| `/etc/rspamd/local.d/pubsec_multimap.inc` | the `PUBSEC_BAD_*` multimap rules (conffile) |

Before Rspamd is reloaded, the package runs `rspamadm configtest`. If Rspamd
rejects its configuration because of the changes the package made, they are
taken back; in either case an invalid configuration is not reloaded.

`/etc/rspamd/local.d/pubsec.conf` stays yours for overriding the plugin
settings. Do not set `secret` there.

Rspamd is only set up to report and to use the maps while
`pubsec-rspamd check` accepts the configuration; the service is started at the
same time. After editing `config.toml` by hand, run `dpkg-reconfigure
pubsec-rspamd` so the Rspamd side follows.

The multimap rules take effect once `/etc/rspamd/local.d/multimap.conf`
includes them. If that file does not exist, the package creates it with the
include, and removes it again when `[maps]` is turned off. An existing one is
never changed; a debconf note shows the line to add or to remove:

```text
.include(try=true) "$LOCAL_CONFDIR/local.d/pubsec_multimap.inc"
```

## Ingest

1. Install the plugin and its settings (Debian paths; `CONFDIR` and
   `LOCAL_CONFDIR` are both `/etc/rspamd`). The Debian package does this
   for you:

    ```sh
    cp crates/pubsec-rspamd/rspamd/lua.local.d/pubsec.lua /etc/rspamd/lua.local.d/
    cp crates/pubsec-rspamd/rspamd/modules.local.d/pubsec.conf /etc/rspamd/modules.local.d/
    echo 'secret = "<ingest.report_secret>";' >>/etc/rspamd/local.d/pubsec.conf
    ```

    The `secret` in `local.d/pubsec.conf` must match `ingest.report_secret`
    (the Debian package writes it to `local.d/pubsec_secret.inc`). The plugin
    registers the idempotent symbol `PUBSEC_REPORT`, which runs after
    scoring. For each message with a score of at least its `min_score` it
    sends the sending IP, the envelope-from domain, the score, the action,
    the names and scores of all symbols that fired (also those with score 0)
    and whether the sender authenticated. Local senders are skipped, and
    failures never affect mail processing.

2. A message is **bad** if its score, minus the score of the symbols in
   `ignore_symbols`, is at least `min_score`. An IP that sends `min_messages`
   bad messages within `window_secs` is reported as an observation with
   `behavior` (default `smtp-spam`), `service`, `port`, `tlp` and the number
   of bad messages as `count`. While it keeps sending, it is reported again
   at most once per `report_interval_secs`.

- **Skipped senders:** authenticated users (`ignore_authenticated`),
  special-purpose addresses and `ignore_networks` (own relays, backup MX).
  pubsecd also rejects allowlisted values.
- **IPv6** senders are tracked and reported as their `ipv6_prefix` (default
  /64; pubsecd accepts /48 and longer).
- **Batching and outages:** reports are sent every `batch_interval_secs`, at
  most 1000 per request. If pubsecd is unreachable they stay queued (bounded by
  `max_queue`) and are retried with backoff. The counters are in memory only;
  `max_tracked` bounds how many IPs and domains are tracked.
- **TLP:** `ingest.tlp` and `ingest.envelope_from.tlp` set the TLP of the
  reported IPs and domains separately (see the `tlp` field of
  [push observations](../reference/rest-api.md#push-observations-scope-push)).
  Unset, pubsecd uses the behaviour's publish TLP.

### Envelope-from domains

With `[ingest.envelope_from]` the domain of the SMTP envelope sender
(`MAIL FROM`) of bad messages is reported too, as `domain-name` with its own
`behavior` (default `smtp-spam`) and `tlp`. The exact domain is reported,
never its parent. A message counts for its domain only if:

- it is bad (same rule as for IPs) and has a non-empty envelope sender
  (bounces are skipped);
- every symbol in `require_symbols` fired, by default `R_SPF_ALLOW`.
  The envelope sender can be forged freely; an SPF pass means the domain
  authorised the sending IP, so the domain owner is responsible;
- no symbol in `skip_symbols` fired, by default `FREEMAIL_ENVFROM` and
  `DISPOSABLE_ENVFROM`, which Rspamd sets for shared mail providers;
- the domain passes pubsecd's normalisation and is not in `ignore_domains`
  (which also matches subdomains).

A domain with `min_messages` such messages from at least `min_senders`
distinct senders within `window_secs` is reported, at most once per
`report_interval_secs` (both default to a day).

- **`ignore_domains`:** add your own domains and the bounce domains of mail
  service providers. Their SPF records authorise the provider's servers for
  all customers; the example config lists common ones. Rspamd's freemail
  list is incomplete (e.g. `mailbox.org` was missing in the 4.2.1 maps), so
  add the providers your users see.
- **Shared SPF:** SPF records that include large platforms let other
  customers of the platform pass SPF for the domain. Raise `min_messages`
  or `min_senders` if that is a concern, and set `local_weight` below `k`
  in pubsecd to require confirmation from peers.

!!! warning "Feedback loop"
    The symbols of the multimaps fed by `[maps]` must match
    `ignore_symbols` (default `PUBSEC_*`). Otherwise a message that is bad
    only because a peer listed its sender would be published again as your
    own Sighting.

## Maps

Add the rules of `rspamd/local.d/multimap.conf.example` (shown below) to
`/etc/rspamd/local.d/multimap.conf`, or let the Debian package include them:

| Symbol | Matches | Map (example config) |
|---|---|---|
| `PUBSEC_BAD_IP` | sending IP | `ip`: all behaviours |
| `PUBSEC_BAD_URL` | hosts of URLs in the message | `url-domains`: phishing, malware-hosting, command-and-control |
| `PUBSEC_BAD_FROM` | envelope sender domain | `sender-domains`: smtp-spam |
| `PUBSEC_BAD_HEADER_FROM` | `From` header domain | `sender-domains` |

Each `[[maps.map]]` selects entries by `kind` (`ip` or `domain`) and
behaviour. Entries flagged for review are left out unless
`include_flagged = true`.

```text
# pubsec-rspamd map url-domains
# phishing
/(^|\.)phish\.example\.com$/i
```

- **IP maps** list addresses and CIDR prefixes (radix map). **Domain maps**
  are regexp maps (`regexp = true` in multimap). A domain whose entry has
  `includeSubdomains` also matches its subdomains.
- **Behaviours** are written as a comment above each entry, because
  multimap reads a value after the key as a symbol name.
- **Caching:** responses carry `ETag`, `Last-Modified` and `Expires`.
  Unchanged maps are answered with `304`. Rspamd checks HTTP maps at most
  every `map_watch_interval` (5 minutes by default), so a change can take
  that long to reach Rspamd.
- **Outages:** if pubsecd is unreachable, the maps are rendered from the last
  fetched list, so entries still drop out at their effective expiry.

```text title="/etc/rspamd/local.d/pubsec_multimap.inc"
--8<-- "reference-daemon/crates/pubsec-rspamd/rspamd/local.d/multimap.conf.example"
```
