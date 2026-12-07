# Helen Suite 3-Wave Installer Architecture

All three waves share one repository, one versioned release manifest (`manifest.json`), one runtime path convention (`%LOCALAPPDATA%\Helen\`), and one GitHub Actions release pipeline.

## Wave 1: Core Windows Desktop (`Helen-Suite-Setup.exe`)

Built in GitHub Actions (`windows-latest`) with Inno Setup and uploaded to GitHub Releases on each signed version tag (`vX.Y.Z`).

### Bundled Core Components

- Launcher + Switchbox Host + Pre-Built UI: Compiled in CI so users never install Node.js or build tools.
- Embedded Python Runtime + Pinned Wheels: Isolated private Python (`python.exe -I`) so users never manage global Python versions.
- Shared Operating Layer: Core skills shelf, rules engine, and seat sync utility targeting `%LOCALAPPDATA%\Helen\` by default.
- MnemonicVault: Client runtime, MCP server, and session lifecycle hooks initialized with per-user local storage or user-specified remote vault.
- GutLayer: Zero-dependency right-brain MCP server backed by local SQLite state under `%LOCALAPPDATA%\Helen\State\`.

### First-Run Setup Wizard

- Mode Selection: Choose `Local-Only` (no server required) or `Connect to Server` (enter server host/URL or load an external Org Pack).
- AI Seat Detection & Wiring: Detects existing Claude, ChatGPT/Codex, and Gemini CLIs, provides official `winget`/vendor install actions for missing tools, prompts the user to sign into their own vendor accounts, and registers Helen, `MnemonicVault`, and `GutLayer` MCP entries into each enabled seat.

## Wave 2: Optional Module Checkboxes

Wave 2 adds manifest-defined optional packs presented as checkboxes during installation (and manageable post-install via add/remove):

- `3d-engine`: 3D scene and render client adapters.
- `2d-engine`: 2D asset and vector workflow adapters.
- `cad-bridge`: Parametric CAD MCP bridge.
- `expense-reporter`: Receipt and trip reporting desktop helper.
- `task-driver`: Local task and planning companion.

Each optional module ships as a versioned archive with a `SHA-256` checksum and dedicated install/uninstall entries so adding or removing a module never corrupts Core Wave 1.

## Wave 3: Linux Server Bundle (`server/`)

Released alongside the Windows `.exe` as `helen-server-<version>.tar.gz`, providing a reproducible deployment for self-hosted teams:

- **`core` profile (CPU-only):** Web portal, Unified MCP & Switchboard Gateway, bare Git vault storage for `MnemonicVault`, and signed desktop update feed hosting.
- **`gpu` profile (optional NVIDIA):** Local LLM router (`Ollama`), multi-GPU mode switchboard, and multi-GPU render daemon (`helen-renderd`).

## Core vs. Org Pack Boundary & CI Privacy Gate

1. Public core code must never contain internal hostnames, private workstation paths, employee names, private team identifiers, or credentials.
2. Organization defaults (hosted endpoints, team skill packs, shared vault presets) live outside the public repo in an optional private Org Pack loaded by URL or local zip + checksum.
3. Every commit and release workflow runs an automated leak-scanner before packaging; any private-string match or secret fails the build.

## Phase-Gate Verification & Pre-Release Sign-Off

1. G0 (Blueprint & Constraints Lock): Public-safe repo scaffold, schema, leak scanner rules, zero private leaks.
2. G1 (Wave 1 End-to-End): Clean install, First-Run Wizard, MCP wiring, and clean uninstall in a fresh Windows Sandbox with no Node.js or Python pre-installed.
3. G2 (Wave 2 Modules): Independent install/upgrade/remove of optional modules without breaking Wave 1 core state.
4. G3 (Wave 3 Server): Fresh Linux container/VM boot of `core` profile via `docker compose up -d` passing health checks, plus Windows desktop client connection test.
5. G4 (Release Sign-Off): Builder never grades own work. Release requires sign-off from Council of Elders, Table of Skeptics, fresh-context adversarial code review, passing leak-scanner checks, and Windows code signing.
