# Configure pubsecd

`apt install pubsecd` puts the example configuration at
`/etc/pubsecd/config.toml`. The service is enabled but not started until you
replace the placeholders.

The file holds bootstrap settings and policy **defaults**. Everything you
later change in `pubsec-tui` (trust, weights, `k`/T/M, TLP, tokens) is stored
in the database and takes precedence over the file. The full annotated file is
in the [configuration reference](../reference/configuration.md#pubsecd).

## 1. Identity

```toml title="/etc/pubsecd/config.toml"
[instance]
base_url     = "https://ti.example.net"   # the host behind your reverse proxy
username     = "feed"                     # handle: feed@ti.example.net
name         = "Example Org threat feed"  # display name of the actor
organization = "Example Org"              # Organization actor at <base_url>/org
contact      = "abuse@example.net"        # for removal requests (spec Section 11)
```

- `base_url` must be `https`. Choose it carefully: peers store your actor URL
  and key, so changing it later turns you into a new node.
- `username` may only contain `A-Z a-z 0-9 _ -`.
- `contact` is published. Use a role address that someone reads: the spec
  expects you to handle requests to remove an address.

## 2. Listeners

The defaults suit a single-server layout:

```toml
[public]
bind = "127.0.0.1:8080"   # behind the reverse proxy

[api]
bind = "127.0.0.1:8081"   # REST API for connectors, never public

[control]
socket = "/run/pubsecd/control.sock"
mode = "0660"
allowed_uids = []
allowed_gids = []
```

If connectors on other servers need the API, bind it to a private or VPN
address instead, e.g. `bind = "10.0.0.10:8081"`, and restrict it in the
firewall. See [Several servers](multi-server.md).

The control socket is only for `pubsec-tui`. Root and the `pubsecd` user are
always allowed. See [Admin access without root](#admin-access-without-root).

## 3. Publishing and policy defaults

These decide what you share and when something gets listed. The defaults are
reasonable to start with:

```toml
[publish]
batch_interval_secs = 300          # observations are batched into Sightings
default_tlp = "green"              # followers only
manually_approves_followers = true # you approve who receives TLP:GREEN

[policy]
default_k = 2       # summed operator weight needed to list an observable
local_weight = 2    # your own sensors; equal to k = they can list alone
allowlist = [ "1.1.1.1", "8.8.8.8", "9.9.9.9" ]  # never listed, domains cover subdomains
retention_days = 30
```

- Set `local_weight = 1` if your own sensors should need confirmation from at
  least one trusted peer before anything is listed.
- Set `default_tlp = "clear"` if you want your evidence to count on the
  public hub. TLP:CLEAR evidence is public; see [TLP](../concepts.md#tlp).
- Add your own networks, your upstream resolvers, your monitoring and the
  hosts of the peers you federate with to `policy.allowlist`. Federation peers
  are **not** allowlisted automatically.

[Federation and trust](federation.md) explains how to choose these values.

## 4. Audit log (recommended)

```toml
[audit]
enabled = true
```

With this, every change to an observable is logged to the journal with who
caused it. See [Audit log](../reference/audit-log.md).

## 5. Check and start

```sh
pubsecd --config /etc/pubsecd/config.toml --check
systemctl enable --now pubsecd
systemctl status pubsecd
journalctl -u pubsecd -f
```

On first start, the daemon creates the database
`/var/lib/pubsecd/pubsecd.sqlite` and the actor key
`/var/lib/pubsecd/actor.pem`, both with mode 0600.

`pubsecd` doesn't reload its configuration on `SIGHUP`. After editing
`config.toml`, run `--check` and then `systemctl restart pubsecd`.

Now verify the public side as described in
[Reverse proxy and TLS](reverse-proxy.md#verify), and the internal API:

```sh
curl -s http://127.0.0.1:8081/api/v1/health
# {"status":"ok"}
```

## 6. Create API tokens

Connectors authenticate with bearer tokens that you create in `pubsec-tui`.
Create one token per connector and server, with the smallest scope it needs:

```sh
pubsec-tui
```

On the **Tokens** tab, press ++a++, enter a name such as `mail1-fail2ban-push`,
pick the scopes and the `max_tlp`, and copy the secret. It's shown **once**;
the daemon only stores its SHA-512 hash.

| Connector | Scopes | Suggested `max_tlp` |
|---|---|---|
| `pubsec-fail2ban` | one token `push`, one token `read` | `amber` (or what may reach your firewall) |
| `pubsec-rspamd` | one token `push`, one token `read` | `amber` |
| `pubsec-allowlist` | `allowlist` (+ `publish` for published entries) | n/a |
| `pubsec-dashboard` | `read` | the TLP of the people who can open the page |
| `pubsec-statsd` | `read` | `green` (or `clear`) |

Edit scopes later with ++e++, rotate a secret with ++n++, delete with ++d++. The
tab also shows when each token was last used. All tokens are described in
[REST API → API tokens](../reference/rest-api.md#api-tokens).

!!! tip "Create the tokens before installing the connectors"
    `pubsec-fail2ban` and `pubsec-rspamd` ask for their tokens during
    installation. If you install them first, leave the token questions empty
    and run `dpkg-reconfigure <package>` afterwards.

## Admin access without root

`pubsec-tui` connects to the control socket as the calling user. The daemon
checks the caller with `SO_PEERCRED` and accepts root, the `pubsecd` user,
and the uids in `allowed_uids` or primary gids in `allowed_gids`. To let an
administrator use the TUI without `sudo`:

```sh
adduser alice pubsecd           # access to /run/pubsecd and the socket (0660)
id -u alice                     # e.g. 1001
```

```toml
[control]
allowed_uids = [1001]
```

Then restart `pubsecd` and have the user log in again. Every change made over
the socket is logged in the audit log as `control:uid=<uid>`.

## Logging

`pubsecd` logs to stdout, which ends up in the journal. Set the level with
`RUST_LOG` in a drop-in:

```sh
systemctl edit pubsecd
```

```ini
[Service]
Environment=RUST_LOG=pubsecd=debug
```
