# pubsec-fail2ban

`pubsec-fail2ban` connects fail2ban to pubsecd in both directions:

| Subcommand | Direction |
|---|---|
| `push` | Follows the fail2ban log and sends every `Ban` / `Increase Ban` to pubsecd as an observation (needs a `push` token). |
| `pull` | Polls `GET /api/v1/active` and appends ban lines to files that fail2ban jails follow (needs a `read` token). `pull --once` updates the files once, e.g. from cron. |
| `run` | Both. |
| `check` | Validates the config. |

```sh
pubsec-fail2ban -c /etc/pubsec-fail2ban/config.toml check
pubsec-fail2ban -c /etc/pubsec-fail2ban/config.toml run
```

The configuration format is in the
[configuration reference](../reference/configuration.md#pubsec-fail2ban).

## Package configuration

The Debian package depends on `fail2ban` and configures the integration
interactively on install. It asks for

1. the pubsecd API URL,
2. the `push` and `read` API tokens,
3. whether all active IPs from pubsecd should be banned locally, and
4. which fail2ban jails to report.

The jail list offers the jails that are already enabled on the host (read from
`jail.conf` and `jail.d/`) plus the ones this package ships, and preselects the
enabled ones. `recidive` is never offered (see the feedback-loop note under
[Push](#push)). Each selected jail is written to `[push.jails.<jail>]` with a
behaviour from a built-in table; unknown jails fall back to `other`.

`/etc/pubsec-fail2ban/config.toml` is generated from the answers and managed
with `ucf`, so hand edits survive upgrades. Re-run the questions with:

```sh
dpkg-reconfigure pubsec-fail2ban
```

The tokens are removed from the debconf database once written.

Before fail2ban is reloaded, the package runs `fail2ban-client -t`. A jail
that makes fail2ban reject its configuration, typically because the log file
it reads does not exist on this host, is taken out again and named in a
warning; if the configuration is invalid for another reason, fail2ban is not
reloaded.

With bans enabled, the package installs two files: the `pubsecd-ban` jail and
`pubsec-recidive.local`, which keeps fail2ban's `recidive` jail away from the
imported bans. The `pubsecd-ban` jail blocks **all ports** for every listed
address and prefix, whatever behaviour it was listed for. Put your own
networks into `ignoreip` of `/etc/fail2ban/jail.d/pubsecd-ban.local` and into
the pubsecd allowlist, and restrict `behaviors` of the `[[pull.output]]` if
that is too broad.

## Shipped filters and jails

Besides `filter.d/pubsec.conf` (used by `pull`), the package ships filters that
match on the **access** logs, complementing the fail2ban filters that inspect
the error logs:

| Filter | Matches |
|---|---|
| `pubsec-*-scan` | Requests for files that must never be public (`.env`, `.git/`, `wp-config.php`, `phpinfo`). |
| `pubsec-*-probing` | 404 floods from scanner path lists; static files are excluded. |
| `pubsec-*-exploit` | Traversal, Log4Shell, PHP-CGI, SQLi/XSS, appliance exploits, webshell names. |
| `pubsec-*-auth-flood` | Many 401s in a short time. |

`pubsec-httpd-*` serves both Apache and nginx and assumes the **combined** log
format; `pubsec-haproxy-*` expects HAProxy's `httplog` and reads the journal
(`SYSLOG_IDENTIFIER=haproxy`). Verify a filter against your own logs before
relying on it:

```sh
fail2ban-regex /var/log/apache2/access.log /etc/fail2ban/filter.d/pubsec-httpd-scan.conf
```

Each filter keeps its exclusions (Nextcloud sync traffic, the WordPress REST
API) in a `_skip` variable at the top, so they can be overridden in a `.local`
file. The matching jails live in `/usr/share/pubsec-fail2ban/jail.d/`; the
postinst copies the selected ones into `/etc/fail2ban/jail.d/` and never
overwrites an existing file.

## Push

- **Jail mapping:** each jail is mapped to a behaviour, an optional port and
  an optional service in `[push.jails.<jail>]`. Unmapped jails are skipped
  unless `default_behavior` is set.
- **Ignored lines:** `Restore Ban` (re-applied after a fail2ban restart) is
  ignored unless `report_restored = true`. `Unban` is always ignored.
- **Batching:** bans are sent every `batch_interval_secs`, at most 1000 per
  request.
- **Resuming:** the read position (inode and offset) is saved only after
  pubsecd has accepted the batch. If pubsecd is unreachable, bans stay queued
  (bounded by `max_queue`) and are retried with backoff. On first start the
  client begins at the end of the log.
- **Log handling:** both log rotation and copy-truncate are handled.
- **Log target:** fail2ban must log to a file (`logtarget = /var/log/fail2ban.log`),
  not to syslog or the journal.

!!! warning "Feedback loop"
    Put the jails fed by `pull` (e.g. `pubsecd-ban`) into
    `push.ignore_jails`. Otherwise bans imported from peers would be
    published again as your own Sightings.

    fail2ban's `recidive` jail bans what other jails banned repeatedly,
    including the pull jail. It is therefore never reported, even if it is
    mapped or `default_behavior` is set. Also install
    `jail.d/pubsec-recidive.local`: without it `recidive` bans an address
    that peers list several times a day for a week, far beyond its effective
    expiry.

## Pull

1. Install the filter and the jail (the Debian package does this for you;
   see [Package configuration](#package-configuration)):

    ```sh
    cp crates/pubsec-fail2ban/fail2ban/filter.d/pubsec.conf /etc/fail2ban/filter.d/
    cp crates/pubsec-fail2ban/fail2ban/jail.d/pubsecd-ban.local /etc/fail2ban/jail.d/
    cp crates/pubsec-fail2ban/fail2ban/jail.d/pubsec-recidive.local /etc/fail2ban/jail.d/
    ```

    The jail blocks all ports for every address and prefix in the file. Set
    `ignoreip` in it for your own networks before enabling it.

2. Each `[[pull.output]]` selects entries by behaviour, IP type and
   (optionally) port, and appends lines such as:

    ```text
    2026-10-03 16:05:59 pubsec-ban 45.13.7.9 behavior=ssh-bruteforce expires=2026-10-04T14:05:55Z
    ```

    CIDR prefixes are written as-is; the filter uses `<SUBNET>`, which needs
    fail2ban ≥ 0.10. Domains are never written.

3. Check that the filter matches the file:

    ```sh
    fail2ban-regex /var/log/pubsec-fail2ban/ssh.log /etc/fail2ban/filter.d/pubsec.conf
    ```

### How bans follow the effective expiry

fail2ban bans for a fixed `bantime`, so the connector approximates each
entry's effective expiry:

- An IP is written when it becomes active.
- It is written again every `refresh_secs` while it stays active.
- Once it expires or is suspended (for example by an allowlist entry), it is
  no longer written, and fail2ban unbans it after at most one `bantime`.

Use `maxretry = 1` and `bantime > refresh_secs + interval_secs`. The
defaults are 1800 + 300 s, with `bantime = 3600`.

If pubsecd is unreachable, nothing is written, so existing bans simply run out.
Files are rotated to `.1` when they exceed `max_size_bytes`.

### The shipped ban jail

```ini title="/etc/fail2ban/jail.d/pubsecd-ban.local"
--8<-- "reference-daemon/crates/pubsec-fail2ban/fail2ban/jail.d/pubsecd-ban.local"
```

```ini title="/etc/fail2ban/filter.d/pubsec.conf"
--8<-- "reference-daemon/crates/pubsec-fail2ban/fail2ban/filter.d/pubsec.conf"
```
