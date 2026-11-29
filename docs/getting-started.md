# Getting started

This is the quick install from [pubsec.net](https://pubsec.net): one node with
the fail2ban connector, connected to the public hub. For a production setup
with TLS, tokens, trust settings and hardening, follow
[Deployment on Debian](deployment/index.md) instead.

Supported: Debian 12 (bookworm) and 13 (trixie), amd64.

## 1. Add the repository

```sh
sudo apt install -y curl ca-certificates

curl -fsSL https://repo.pubsec.net/pubsec-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/pubsec-archive-keyring.gpg > /dev/null

sudo tee /etc/apt/sources.list.d/pubsec.sources > /dev/null <<'EOF'
Types: deb
URIs: https://repo.pubsec.net/debian
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/pubsec-archive-keyring.gpg
EOF

sudo apt update
```

## 2. Install the daemon and a connector

```sh
sudo apt install -y pubsecd pubsec-fail2ban
```

`pubsec-fail2ban` asks some questions during installation, including two API
tokens. You can't create the tokens before `pubsecd` is running, so leave them
empty for now and run `sudo dpkg-reconfigure pubsec-fail2ban` after step 4.

## 3. Tell it who you are

```sh
sudo nano /etc/pubsecd/config.toml
```

Set at least these, then let a reverse proxy terminate TLS for `base_url` and
forward the `Host` header unchanged (see
[Reverse proxy and TLS](deployment/reverse-proxy.md)):

```toml
[instance]
base_url     = "https://ti.example.net"
username     = "feed"
name         = "Example Org threat feed"
organization = "Example Org"
contact      = "abuse@example.net"
```

```sh
sudo systemctl enable --now pubsecd
```

## 4. Create tokens for the connector

```sh
sudo pubsec-tui
```

On the **Tokens** tab, press ++a++ twice: once for a token with scope `push`
and once for a token with scope `read`. Each secret is shown only once. Then
enter them into the connector:

```sh
sudo dpkg-reconfigure pubsec-fail2ban
sudo systemctl enable --now pubsec-fail2ban
```

## 5. Connect to the public hub

The hub at `stats.pubsec.net` accepts any node, ingests TLP:CLEAR evidence
only and publishes [aggregate statistics](https://stats.pubsec.net/). Follow
it from the terminal UI: press ++a++ on the **Following** tab and enter

```text
feed@stats.pubsec.net
```

Publish at TLP:CLEAR if you want your evidence to count on the hub. Anything
more restrictive is dropped there. The hub publishes nothing of its own.

## Next steps

- [Federation and trust](deployment/federation.md): follow partners and
  decide how much their evidence counts.
- [Connectors](deployment/connectors.md): add Rspamd, an allowlist file or a
  threat map.
- [Hardening](deployment/hardening.md): make sure peers can never lock you
  out.
