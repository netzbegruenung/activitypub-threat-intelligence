# Docker

Compose setup for `pubsecd`, `pubsec-fail2ban` and `fail2ban`, and an example
public hub with `pubsec-statsd` behind Caddy. The images are built locally
from the released binaries.

```sh
cp .env.example .env
cp config/pubsecd.example.toml config/pubsecd.toml        # set [instance]
cp config/pubsec-fail2ban.example.toml config/pubsec-fail2ban.toml
docker compose build
docker compose up -d
```

The full guide is in the documentation:
**<https://netzbegruenung.github.io/activitypub-threat-intelligence/deployment/docker/>**
(source: [`../../docs/deployment/docker.md`](../../docs/deployment/docker.md)).
