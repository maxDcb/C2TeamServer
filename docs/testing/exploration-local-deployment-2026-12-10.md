# Local deployment skill validation — 2026-12-10

## Scope

Validated the [local deployment skill](../../.agents/skills/exploration-local-deployment/SKILL.md) with an isolated server-only prefix under `/tmp`. The existing installation and GUI client were not changed. The 0.20.0 release archive and published SHA-256 were downloaded and verified before installation. The local update source was the validated `build-codex-scratch/release-staging/Release` directory.

## Observed sequence

1. Installed the 0.20.0 bundle through `python3 packaging/exploration_install.py install --bundle ... --server-only --prefix ...`; the server was initially stopped, as documented.
2. Set an unused loopback gRPC port in the isolated configuration, started the server with its installed `exploration` launcher, and confirmed `server status` was running.
3. Queried `get_service_info` through a current MCP client and observed TeamServer revision `4ce15dc717a7f49b4a2716927c78cd72d081a495`.
4. Ran `exploration update --bundle ...` against the local staging directory. The updater restarted the previously running server. `server status` remained running; `get_service_info` then reported TeamServer revision `c9b55c293ffc30feed8e241aacb809b33503b1b8` and MCP version `0.1.0+803ec1b2d3e5`.
5. Stopped the isolated server and removed its temporary installation. The test did not launch a GUI client or refresh a Codex MCP connection; it used the in-process MCP client for the version check.

`python -m pytest packaging/tests/test_exploration_install.py -q` passed (5 tests), covering preservation of server data and credentials, release checksum rejection, and client update rollback. `quick_validate.py` accepted the new skill.

## Checkout line endings

This Linux checkout had `core.autocrlf=true`, which produced CRLF in the checked-out `install.sh`; `bash install.sh` failed at `set -euo pipefail`. The released 0.20.0 `install.sh` asset had LF line endings. The repository now marks `install.sh` as LF in `.gitattributes`, and the local-bundle instructions call the Python installer directly from a checkout.
