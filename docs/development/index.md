# Development

| Page | Contents |
|---|---|
| [Building](building.md) | Build the workspace, run it locally, build Debian packages, cut a release |
| [Tests](testing.md) | What the unit, integration and end-to-end tests cover |
| [Spec to code](architecture.md) | Where each section of the specification is implemented |
| [Limitations](limitations.md) | Deliberate scope cuts of the reference implementation |
| [Documentation](documentation.md) | How this site is built and published |

## Repository layout

| Path | Contents |
|---|---|
| `docs/` | This documentation, including the [protocol specification](../reference/protocol.md) |
| `reference-daemon/` | Rust workspace of the reference implementation |
| `reference-daemon/packaging/` | `build-deb.sh`, debconf scripts and systemd units |
| `reference-daemon/docker/` | Compose setup, see [Docker](../deployment/docker.md) |
| `.github/workflows/`, `.woodpecker/` | CI: formatting, tests, documentation build and release binaries for tags of the form `vYYYY.MM.N` |
