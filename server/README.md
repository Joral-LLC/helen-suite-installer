# Helen Linux Server Bundle (Wave 3)

Server-side companion to `Helen-Suite-Setup.exe`. Each release ships it as
`helen-server-<version>.tar.gz`, built for Ubuntu and Debian hosts running Docker Compose v2.

## Files

- `docker-compose.yml`: the stack, split into the `core` and `gpu` profiles.
- `.env.example`: every setting, with safe defaults and no secrets.
- `install-helen-server.sh`: host setup. It runs the preflight checks, creates `.env`, creates the
  data folders, validates the stack, and can register a systemd unit.

## Profiles

1. `core` (CPU only, the default):
   - `web-portal`: web Mission Control UI and API
   - `mcp-gateway`: unified MCP and Switchboard gateway
   - `mnemonic-git-hub`: bare Git storage over SSH for private and shared `MnemonicVault` vaults
   - `update-feed`: static host for the signed Windows update feed
2. `gpu` (optional, NVIDIA), started together with `core`:
   - `ollama-router`: local model router (`Ollama`)
   - `gpu-switchboard`: GPU lease controller
   - `render-daemon`: multi-GPU render scheduler

Only the `gpu` services reserve GPUs, so a `core` host needs no GPU, driver or NVIDIA toolkit.

## Install

Unpack the bundle on the Linux host, then run the installer as root from the unpacked folder:

```sh
tar -xzf helen-server-<version>.tar.gz
cd helen-server-<version>
sudo ./install-helen-server.sh --profile core --env-file /etc/helen-server/helen-server.env --install-systemd
sudo systemctl start helen-server.service
```

- Add `--dry-run` first to see every check and planned change without writing anything.
- Use `--profile gpu` on an NVIDIA workstation. The installer checks that `nvidia-smi` lists a GPU
  and that the NVIDIA Container Toolkit is installed.
- Keep the env file outside the bundle folder (as above) so later bundle versions reuse it.
- Without `--install-systemd`, the last line of the installer output is the
  `docker compose ... up -d` command that starts the stack.

Exit codes: 0 success, 1 usage error, 2 refused (a preflight or safety check failed).

## Settings and secrets

- A new env file is copied from `.env.example` with mode 600, and every
  `CHANGE_ME_GENERATED_ON_INSTALL` value is replaced with a fresh 64-character random hex secret.
- An existing env file is never overwritten or edited. The installer stops if it lacks a setting
  from `.env.example` or still holds a `CHANGE_ME` value, and it lists what to add by hand.
- Published ports bind to `HELEN_BIND_ADDRESS`, which defaults to `127.0.0.1`. To expose the stack
  to other machines, put it behind a firewall or a TLS reverse proxy before you change the address.
- Image names come from `HELEN_IMAGE_PREFIX` and `HELEN_IMAGE_TAG`. The default prefix,
  `localhost/helen`, only matches images already loaded on the host with `docker load`, so the
  stack never pulls from a public registry until you set the prefix to your own registry.

## Data

Each named volume is backed by a subfolder of `HELEN_DATA_DIR`. The default is
`/var/lib/helen/server` as root, and `${XDG_STATE_HOME:-$HOME/.local/state}/helen/server` for any
other user. The installer creates the subfolders with mode 750 and, when run as root, gives them
to `HELEN_UID:HELEN_GID`. `docker compose down -v` removes the volume definitions, but the data
in these folders stays.

`mnemonic-git-hub` reads its SSH `authorized_keys` from its own data folder
(`HELEN_DATA_DIR/mnemonic-git`).

## Image contract

The Helen service images are built from the Helen sources and are not part of this bundle. Each
image runs as the non-root `HELEN_UID:HELEN_GID` with a read-only root filesystem, keeps state
under `/data`, writes scratch files to `/tmp`, and answers `GET /healthz` over HTTP on its
container port. `mnemonic-git-hub` serves SSH on 2222 and health on 8081, which is not published.
Each image includes `curl` for the healthcheck.
