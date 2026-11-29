# Running a hub

A single `pubsecd` can act as a **hub**: a node that any other AP-TI node can
connect to without manual peer management. It ingests only TLP:CLEAR
evidence, and its aggregate statistics are published through
[`pubsec-statsd`](../components/pubsec-statsd.md).

Most operators don't need their own hub; the project runs one at
`stats.pubsec.net`. Run your own if you coordinate a community, for example
the members of an association or a sector.

## How it works

A participant connects by following the hub's actor (`feed@<hub host>`). Once
the follow is accepted (immediately with `manually_approves_followers =
false`, otherwise when an administrator approves it), the hub:

1. **follows it back** (`[federation] auto_follow_back = true`), so the
   participant's evidence reaches the hub over the usual inbox delivery and
   pull sync;
2. **ingests only TLP:CLEAR** (`[federation] max_ingest_tlp = "clear"`). More
   restrictive objects are dropped and counted as `tlpFiltered`;
3. **trusts the connected node's operator** (`[policy] auto_trust_followers =
   true`, at weight `auto_trust_weight`, default 1), so its CLEAR evidence
   counts toward the quorum `k`. An operator that already has a policy, set
   in `[[policy.operator]]` or with the TUI, keeps it: auto-trust never
   overrides an administrator's decision. Only one operator per registrable
   domain is trusted automatically. A node whose domain already hosts a node
   of another automatically trusted operator is followed back but not
   trusted (logged as `auto-trust skipped`), until an administrator trusts
   it by hand.

When the node disconnects (it sends `Undo{Follow}`, or an administrator
rejects its follow), the hub undoes its automatic follow-back and removes the
automatic trust of the node's operator once no other automatically followed
node of that operator remains. Follows and policies set by an administrator
are left alone. Evidence already received stays stored until it expires, but
no longer counts once its operator is untrusted.

With the default `k = 2` and `auto_trust_weight = 1`, an observable becomes
active only when nodes of **two** distinct operators report it. The hub
publishes nothing of its own because it runs no sensors; its value is the
aggregate active list. Because it ingests and trusts only TLP:CLEAR, its
active list and timeline contain TLP:CLEAR entries only.

### Trust model

!!! warning "Operators are self-declared"
    The quorum sums weight per *operator*, so two nodes of one operator count
    once. But an operator is either a verified `operator` Organization
    document or the node's registrable domain. Several Organization
    documents for nodes on one registrable domain get automatic trust only
    once, but anyone can use several domains and so present as several
    operators. A single party can therefore still meet `k = 2` and list an
    observable on its own.

    Treat the hub's active list as "reported by feeds of at least `k`
    self-declared operators", not as a verdict.

## Set up the hub on Debian

The layout uses two host names: `ti.example.net` for the hub's ActivityPub
endpoints, and `stats.example.net` for the public statistics page.

### 1. pubsecd in hub mode

Install `pubsecd` and set up the [reverse proxy](reverse-proxy.md) for
`ti.example.net` as for any node. Then enable hub mode:

```toml title="/etc/pubsecd/config.toml"
[instance]
base_url = "https://ti.example.net"
username = "feed"
name = "Example community hub"
organization = "Example community"
contact = "abuse@example.net"

[federation]
auto_follow_back = true
max_ingest_tlp = "clear"

[publish]
manually_approves_followers = false

[policy]
default_k = 2
auto_trust_followers = true
auto_trust_weight = 1
```

```sh
pubsecd --config /etc/pubsecd/config.toml --check
systemctl restart pubsecd
```

### 2. pubsec-statsd

```sh
apt install -y pubsec-statsd
```

Create a `read` token with `max_tlp = green` in `pubsec-tui`. On a hub,
`green` and `clear` give the same figures, because the hub ingests TLP:CLEAR
only. Put it into the config:

```toml title="/etc/pubsec-statsd/config.toml"
[pubsecd]
url = "http://127.0.0.1:8081"
read_token = "pubsec_…"

[server]
title = "Example community hub"
output_dir = "/var/lib/pubsec-statsd/public"
```

```sh
pubsec-statsd -c /etc/pubsec-statsd/config.toml check
pubsec-statsd -c /etc/pubsec-statsd/config.toml summary
systemctl start pubsec-statsd
```

By default `pubsec-statsd` opens no port. After every poll it writes
`index.html` and `nodes.json` to `output_dir`, which your web server serves.

### 3. Serve the statistics page

=== "nginx"

    ```nginx
    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        server_name stats.example.net;
        ssl_certificate     /etc/letsencrypt/live/stats.example.net/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/stats.example.net/privkey.pem;

        root /var/lib/pubsec-statsd/public;
        add_header Cache-Control "no-cache" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "no-referrer" always;
        add_header X-Frame-Options "DENY" always;
    }
    ```

=== "Caddy"

    ```caddy
    stats.example.net {
        root * /var/lib/pubsec-statsd/public
        file_server
        encode zstd gzip
        header Cache-Control "no-cache"
        header X-Content-Type-Options "nosniff"
        header Referrer-Policy "no-referrer"
        header X-Frame-Options "DENY"
    }
    ```

=== "Apache"

    ```apache
    <VirtualHost *:443>
        ServerName stats.example.net
        SSLEngine on
        SSLCertificateFile    /etc/letsencrypt/live/stats.example.net/fullchain.pem
        SSLCertificateKeyFile /etc/letsencrypt/live/stats.example.net/privkey.pem

        DocumentRoot /var/lib/pubsec-statsd/public
        <Directory /var/lib/pubsec-statsd/public>
            Require all granted
        </Directory>
        Header always set Cache-Control "no-cache"
        Header always set X-Content-Type-Options "nosniff"
        Header always set Referrer-Policy "no-referrer"
        Header always set X-Frame-Options "DENY"
    </VirtualHost>
    ```

=== "HAProxy"

    HAProxy doesn't serve files. Run `pubsec-statsd` in
    [server mode](../components/pubsec-statsd.md#server-mode) instead, with
    `bind = "127.0.0.1:8082"` and `trust_forwarded_for = true`, and route the
    host to it:

    ```haproxy
    frontend https
        # … as for the hub, plus:
        use_backend statsd if { req.hdr(host),field(1,:) -i stats.example.net }

    backend statsd
        server statsd 127.0.0.1:8082 check
    ```

The state directory `/var/lib/pubsec-statsd` is created with mode 0755, so
the web server user can read the public files.

### 4. Announce it

Participants connect by following `feed@ti.example.net`. The page at
`https://stats.example.net/` shows counts and distributions only; no
individual IP, prefix or domain is ever published. `nodes.json` lists the
connected nodes.

## Docker

A compose file for the same setup, with Caddy, is described in
[Docker → Public hub](docker.md#public-hub-pubsec-statsd).
