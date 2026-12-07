# Helen Suite Installer

Unified, public-safe installer packaging the Helen desktop workstation suite, optional add-on modules, and the companion Linux server stack from one pinned release manifest.

## Design Goals

1. Zero manual developer setup on user PCs: End users download one signed Windows installer (`Helen-Suite-Setup.exe`) built by GitHub Actions using Inno Setup, bundling an embedded Python runtime, pre-built UI, skills/rules, `MnemonicVault`, and `GutLayer`.
2. Clean separation between Core and Org Packs: The core installer defaults to local-only or user-configured endpoints under `%LOCALAPPDATA%\Helen\`. Organization-specific URLs, skill packs, and vault remotes live in an external Org Pack.
3. Guided multi-AI setup: Rather than bundling proprietary AI binaries or credentials, a first-run wizard detects Claude, ChatGPT/Codex, and Gemini CLIs on the PC, offers official install paths (`winget` / vendor downloads), walks users through signing into their own accounts, and wires MCP configs automatically.

## Repository Layout

- `ARCHITECTURE-3-WAVE.md`: Complete blueprint covering Wave 1 (Desktop Core + `MnemonicVault` + `GutLayer`), Wave 2 (Optional Modules), Wave 3 (Linux Server Bundle), Org Pack isolation, and release gates.
- `CONSTRAINTS.md`: Engineering, security, privacy, and review rules enforced before any commit or release.
- `manifest.example.json`: Schema example pinning upstream commits, module metadata, and external Org Pack verification hashes.
- `server/README.md`: Overview of the Linux Docker server stack (`core` and `gpu` profiles).
