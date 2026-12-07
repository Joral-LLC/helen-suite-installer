# Engineering & Release Constraints

These rules apply to every script, workflow, manifest, and installer package in this repository.

## 1. Platform & Shell Safety

- Zero PowerShell files (`.ps1`) and zero PowerShell runtime invocations anywhere in installer payloads, wrappers, CI helpers, or uninstallers.
- Windows entrypoints use standard batch wrappers (`.cmd`), compiled Inno Setup installers (`.exe`), and embedded `python.exe -I` only.
- Linux server scripts use POSIX `sh` or `bash` with `set -euo pipefail`.

## 2. Workstation & Org Independence

- Runtime paths must default to standard OS directories (`%LOCALAPPDATA%\Helen\` on Windows, `${XDG_STATE_HOME:-$HOME/.local/state}/helen` on Linux) rather than hardcoded developer drive paths.
- Never hardcode company-internal hostnames, private Git URLs, employee names, personal emails, or internal document IDs inside the public core codebase.
- Organization customization belongs strictly in an external Org Pack verified by SHA-256 checksum.

## 3. Third-Party Vendors & Credentials

- Never redistribute or bundle Anthropic (Claude), OpenAI (ChatGPT/Codex), or Google (Gemini) binaries inside installer archives.
- Never store API keys, SSH keys, OAuth tokens, `.env` secrets, or vendor credentials inside installer packages or Git history.
- The First-Run Wizard handles vendor CLI installation via official vendor commands (`winget` or vendor URLs) and user-initiated login.

## 4. Clean Install, Update & Uninstall Integrity

- Every installed file, shortcut, registry run entry, and background task must be tracked by the installer manifest and cleanly removed on uninstall (preserving user data only when explicitly selected by the user).
- Desktop updates must verify `SHA-256` manifest hashes and Ed25519 signatures before atomic swap, keeping an instant rollback pointer to the previous working version.
- Public GitHub `.exe` releases must be signed with a valid Authenticode certificate before general distribution.

## 5. Mandatory Pre-Release Gate

- Every release candidate must pass automated CI checks: unit tests, diff constraint checks, JSON schema validation, and the public-leak privacy scanner.
- The builder never grades or approves its own release: every release requires validation by a Council of Elders review, Table of Skeptics adversarial review, and fresh-context code review, plus verified clean-machine install tests.
