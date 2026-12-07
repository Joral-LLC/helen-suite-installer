# Helen Linux Server Bundle (Wave 3)

Server-side companion bundle to `Helen-Suite-Setup.exe`, designed to run on Ubuntu/Debian hosts via Docker Compose (`core` and optional `gpu` profiles).

## Profiles

1. `core` (CPU-only, default):
   - Web Mission Control UI and API gateway
   - Unified MCP & Switchboard host
   - Private/shared `MnemonicVault` bare Git storage over SSH
   - Signed Windows auto-update feed static host

2. `gpu` (optional NVIDIA profile):
   - Model router (`Ollama`) and GPU lease controller
   - Multi-GPU render scheduler daemon

## Planned Files

- `docker-compose.yml`: Service definitions split across `core` and `gpu` profiles.
- `install-helen-server.sh`: Idempotent Linux host setup script (`bash`, preflight checks, `.env` generation, systemd unit registration).
- `.env.example`: Documented environment variables with safe defaults and zero bundled secrets.
