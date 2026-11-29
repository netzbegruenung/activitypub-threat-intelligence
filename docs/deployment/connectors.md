# Connectors

Connectors feed observations into `pubsecd` and bring the active list back to
the place where it is enforced. Install them on the server where the
software they connect to runs: fail2ban, Rspamd, a web server.

Have the API tokens ready before installing; see
[Create API tokens](pubsecd.md#6-create-api-tokens). Use the internal API URL
of your `pubsecd`: `http://127.0.0.1:8081` on the same host, or the private
address on [other servers](multi-server.md).

## fail2ban

```sh
apt install -y pubsec-fail2ban
```

The package depends on `fail2ban` and asks:

| Question | What to answer |
|---|---|
| URL of the pubsecd REST API | `http://127.0.0.1:8081` or the private address |
| Token with the `push` scope | the secret from `pubsec-tui` |
| Token with the `read` scope | the secret from `pubsec-tui` |
| Ban all active IPs from pubsecd? | **Yes** to block what peers report; **No** to only report |
| fail2ban jails to report | the jails that are enabled on this host are preselected; `pubsec-*` entries add the shipped web server jails |

The configuration is written to `/etc/pubsec-fail2ban/config.toml` and
managed with `ucf`, so hand edits survive upgrades. Ask the questions again
with:

```sh
dpkg-reconfigure pubsec-fail2ban
```

Before fail2ban is reloaded, the package runs `fail2ban-client -t`. A jail
that breaks fail2ban's configuration, typically because its log file doesn't
exist on this host, is taken out again and named in a warning.

### Before you enable banning

The `pubsecd-ban` jail blocks **all ports** for every listed address and
prefix. Make sure peers can never lock you out:

```ini title="/etc/fail2ban/jail.d/pubsecd-ban.local"
[pubsecd-ban]
# your office, VPN and management networks
ignoreip = 127.0.0.1/8 ::1 198.51.100.0/24 2001:db8:42::/48
```

Add the same networks to the pubsecd allowlist. Then:

```sh
fail2ban-client -t && systemctl reload fail2ban
```

### fail2ban must log to a file

`pubsec-fail2ban push` follows fail2ban's log file. Debian's default is
`/var/log/fail2ban.log`. If you changed it to syslog or the journal, set it
back:

```ini title="/etc/fail2ban/fail2ban.local"
[DEFAULT]
logtarget = /var/log/fail2ban.log
```

### Check

```sh
pubsec-fail2ban -c /etc/pubsec-fail2ban/config.toml check
systemctl status pubsec-fail2ban
fail2ban-client status pubsecd-ban
```

Details on jail mapping, the shipped filters and how bans follow the
effective expiry: [pubsec-fail2ban](../components/pubsec-fail2ban.md).

## Rspamd

```sh
apt install -y pubsec-rspamd
```

The package depends on `rspamd` and asks:

| Question | What to answer |
|---|---|
| URL of the pubsecd REST API | as above |
| `push` and `read` tokens | the secrets from `pubsec-tui` |
| Report spam senders? | **Yes**, and list your own relays and backup MX, which must never be reported |
| Report envelope-from domains too? | Only if you are comfortable with it; list your own domains to exclude |
| Score messages with the active list? | **Yes** to add the `PUBSEC_BAD_*` symbols |

The package installs the reporter plugin and the multimap rules, generates a
random shared secret and runs `rspamadm configtest` before reloading Rspamd.
If `/etc/rspamd/local.d/multimap.conf` already exists, it isn't changed; add
this line yourself:

```text
.include(try=true) "$LOCAL_CONFDIR/local.d/pubsec_multimap.inc"
```

Reported IPs and domains use TLP:GREEN. After editing
`/etc/pubsec-rspamd/config.toml` by hand, run
`dpkg-reconfigure pubsec-rspamd` so the Rspamd side follows.

Details: [pubsec-rspamd](../components/pubsec-rspamd.md).

## Allowlist file

```sh
apt install -y pubsec-allowlist
```

Create a token with scope `allowlist` and edit the config:

```toml title="/etc/pubsec-allowlist/config.toml"
[pubsecd]
url = "http://127.0.0.1:8081"
token = "pubsec_…"

[file]
path = "/etc/pubsecd/allowlist.txt"
scope = "local"
```

```text title="/etc/pubsecd/allowlist.txt"
# Office and VPN
198.51.100.0/24
2001:db8:42::/48
# Monitoring
monitoring.example.net
```

```sh
pubsec-allowlist -c /etc/pubsec-allowlist/config.toml --check
systemctl start pubsec-allowlist
```

Details, including source-of-truth mode and published entries:
[pubsec-allowlist](../components/pubsec-allowlist.md).

## Threat map

```sh
apt install -y pubsec-dashboard
```

1. Create a `read` token. Its `max_tlp` decides what reaches the page.
2. Download a country database, e.g.
   [DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
   (CC BY 4.0), to `/var/lib/pubsec-dashboard/dbip-country-lite.mmdb`.
3. Put the token into `/etc/pubsec-dashboard/config.toml` and check it:

    ```sh
    pubsec-dashboard --config /etc/pubsec-dashboard/config.toml --check
    systemctl start pubsec-dashboard.service   # render once now
    systemctl start pubsec-dashboard.timer     # then every 15 minutes
    ```

4. Serve `/var/www/pubsec-dashboard` with your web server, **internally**
   unless the token's `max_tlp` is `clear` and `show_observables = false`:

    ```nginx
    server {
        listen 443 ssl;
        server_name map.internal.example.net;
        root /var/www/pubsec-dashboard;
        allow 198.51.100.0/24;
        deny all;
    }
    ```

Details: [pubsec-dashboard](../components/pubsec-dashboard.md).
