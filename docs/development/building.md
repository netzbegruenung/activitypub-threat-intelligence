# Building

Requires Rust ≥ 1.85. SQLite is built in (`rusqlite` with the `bundled`
feature).

```sh
cd reference-daemon
cargo build --release
cp config.example.toml /etc/pubsecd/config.toml   # then edit it
./target/release/pubsecd --config /etc/pubsecd/config.toml --check
./target/release/pubsecd --config /etc/pubsecd/config.toml
./target/release/pubsec-tui --socket /run/pubsecd/control.sock
```

Logging uses `RUST_LOG`, e.g. `RUST_LOG=pubsecd=debug`.

For local experiments without TLS, set `federation.allow_http = true` and
`federation.allow_private_addresses = true`, and
`policy.allow_documentation_ranges = true` to use addresses from RFC 5737.
Never use these settings in production.

## Debian packages

Every release ships amd64 `.deb` packages for `pubsecd` (which also contains
`pubsec-tui`), `pubsec-fail2ban`, `pubsec-rspamd`, `pubsec-statsd`,
`pubsec-allowlist` and `pubsec-dashboard`. Each one installs the binary, a
systemd unit and the default configuration as a conffile under
`/etc/<name>/config.toml` (mode 0640, group of the service user, where it
holds an API token), plus the fail2ban filter and the Rspamd drop-ins where
applicable. `pubsec-fail2ban` and `pubsec-rspamd` instead generate their
configuration from questions asked at install time. The units are enabled
but not started, because the shipped configuration still contains
placeholders.

To build them from a checkout, compile the workspace first and then run
`packaging/build-deb.sh`:

```sh
cargo build --workspace --release
packaging/build-deb.sh v2026.11.3 target/release ./dist
```

The argument only names the package; the version the binaries report comes
from `version` in the workspace `Cargo.toml`.

## Releases

1. Bump `version` in `[workspace.package]` of `reference-daemon/Cargo.toml`.
   The release pipeline refuses a tag that does not match it.
2. Merge to `main`.
3. Tag the merge commit `vYYYY.MM.N` and push the tag.

The release workflow then runs the tests, builds all binaries and Debian
packages, bundles the example configs, fail2ban and Rspamd files into
`pubsecd-config-<tag>.tar.gz`, writes `SHA256SUMS` and creates the GitHub
release. The tagged commit must be part of `main`.
