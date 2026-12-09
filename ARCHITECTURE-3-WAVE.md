# Helen Suite 3-Wave Installer Architecture

All three waves share one repository, one versioned release manifest (`manifest.json`) and one
GitHub Actions pipeline (`.github/workflows/release.yml`). The project is alpha; `README.md`
states what is released and what is not.

## Wave 1: Core Windows desktop (`Helen-Suite-Setup.exe`)

GitHub Actions builds it on `windows-latest` with Inno Setup. Every `v*` tag produces a draft
GitHub release. CI signs the installer with Authenticode only when the signing secrets are set,
and a person publishes the draft only after the gates below.

The installer is per-user: it installs into `%LOCALAPPDATA%\Helen\Suite` without administrator
rights and keeps user data in `%LOCALAPPDATA%\Helen\Suite\State`. The default is the `Suite`
subfolder because a standalone Helen Launcher install keeps its files in
`%LOCALAPPDATA%\Helen\Launcher`, and a coworker PC may already have one.

Launcher folder guard: Windows folder names ignore case, so if a user picks
`%LOCALAPPDATA%\Helen` by hand, `{app}\launcher` is also the `Launcher` folder of a standalone
launcher install. Before copying any file, `PrepareToInstall` in `helen-suite.iss` refuses to
install over a link there, or over a non-empty folder without a Helen Suite marker
(`{app}\.helen-suite-owned` or `launcher\.helen-owned`). A launcher folder that Windows will not
list (access denied or any other error, also one that fails after its `.` and `..` entries) is
refused as well and never counts as empty.

### Bundled core components

These are built outside this repository and arrive in one payload archive whose SHA-256 the
release job checks before opening it.

- Launcher and Switchbox host, with the UI pre-built, so users never install Node.js.
- Embedded Python runtime with pinned wheels, always started as `python.exe -I -B`.
- Shared operating layer: skills shelf, rules engine and seat sync utility.
- MnemonicVault: client runtime, MCP server and session hooks, with a local vault or a server vault.
- GutLayer: MCP sidecar with SQLite state under `%LOCALAPPDATA%\Helen\Suite\State\gut-layer\`.

### First-Run Wizard

- Mode: `Local-Only` (no server) or `Server`, which needs an `https://` server URL typed in or
  taken from an Org Pack.
- Org Pack: loaded from an `https://` URL or a local file and checked against its SHA-256 before
  it is parsed (format in `README.md`).
- AI seats: detects the Claude Code, Codex and Gemini CLIs, prints the vendors' official install
  steps for missing ones, and merges the `helen`, `mnemonic` and `gut` MCP server entries into
  each selected seat config. Claude Code entries go only into the top-level `mcpServers` map, of
  one or more config folders (`--claude-config-dir`). The uninstaller runs the wizard with
  `--unwire` to remove them, from Claude Code project maps too.
- Names: the MCP server keys are `helen`, `mnemonic` and `gut`. The install folders stay
  `launcher\`, `mnemonic-vault\` and `gut-layer\`. This install's own entries under the alpha
  keys `mnemonic-vault` and `gut-layer` are folded into the new keys. An entry another tool wrote
  under any of these keys is never overwritten, and `--replace-existing` takes over only an entry
  another Helen install wrote.
- MCP lifecycle: an Org Pack `mcp-lifecycle.json` (`helen.mcp-lifecycle/1`) can retire or
  replace named legacy entries that match a concrete signature. The rules are a preview unless
  `--apply-lifecycle` is given. An applied run keeps every removed entry in a quarantine file,
  and `--restore-lifecycle` undoes it (format in `README.md`).

## Wave 2: Optional modules

Manifest-defined packs, offered as checkboxes during setup and managed afterwards with
`installer/windows/module_manager.py`:

- `3d-engine`: 3D scene and render client adapters.
- `2d-engine`: 2D asset and vector workflow adapters.
- `cad-bridge`: Parametric CAD MCP bridge.
- `expense-reporter`: Receipt and trip reporting desktop helper.
- `task-driver`: Local task and planning companion.

Each module ships as a versioned zip whose SHA-256 is in the release manifest. The module manager
checks that digest before unpacking, swaps the module folder in with renames, rolls back on
failure, and tracks every module in `State\installed-modules.json`. Uninstall runs `remove-all`,
which removes tracked modules only, so Wave 1 core files are never touched.

## Wave 3: Linux server bundle (`server/`)

Released next to the Windows installer as `helen-server-<version>.tar.gz`:

- `core` profile (CPU only): web portal, unified MCP and Switchboard gateway, bare Git vault
  storage for `MnemonicVault` over SSH, and a static host for the desktop update feed.
- `gpu` profile (optional, NVIDIA): local LLM router (`Ollama`), GPU lease switchboard and
  multi-GPU render daemon.

`server/install-helen-server.sh` prepares the host and can register a systemd unit; it never
starts the stack. The service images are built outside this repository against the image contract
in `server/README.md`.

## Desktop to server bridge (Wave 1 to Wave 3)

Every Wave 3 port binds to `127.0.0.1` by default, and the services speak plain HTTP inside the
host. Desktops reach the server through a TLS reverse proxy that the server operator runs on the
same host:

```text
Desktop (Wave 1)                              Server host (Wave 3)
wizard serverUrl     https://helen...  -->  TLS proxy :443  -->  127.0.0.1:8080  web-portal
MCP client           HTTPS + bearer    -->  TLS proxy :443  -->  127.0.0.1:8765  mcp-gateway
MnemonicVault Git    SSH, port 2222    -->  TCP forward     -->  127.0.0.1:2222  mnemonic-git-hub
```

1. HTTPS server URL. The wizard accepts only `https://` (plain `http://` only for a localhost
   test server with `--allow-insecure-local`), with no user name, password, query string or
   fragment. It stores the URL in `State\helen-config.json` and in the MnemonicVault settings.
   The server's `HELEN_PUBLIC_BASE_URL` must name the same address.
2. Bearer token. `mcp-gateway` requires `HELEN_MCP_GATEWAY_TOKEN` as a bearer token. The server
   installer generates the token. The wizard never stores tokens, so the token reaches desktop MCP
   clients through the organization's own secret channel; this repository has no token handoff.
3. SSH on port 2222. MnemonicVault vaults sync with `mnemonic-git-hub` over SSH, which encrypts
   the session itself and so bypasses the TLS proxy. A TCP forward exposes it only to the
   desktops that need it. Public keys go in `HELEN_SSH_AUTH_DIR/authorized_keys` (default
   `/etc/helen/ssh/authorized_keys`). Root owns that folder, which sits outside the data folder
   and is mounted read-only into `mnemonic-git-hub`.

This repository holds the wizard's URL checks from point 1 and, on the server side, the loopback
binding, the token generation and the key file location. The proxy configuration belongs to the
server operator (an example is in `server/README.md`). The MnemonicVault client is part of the
desktop payload, and the services that check the token and the keys live in the images. Only gate
G3 proves the whole path end to end.

## Core vs. Org Pack boundary

1. Public core code never contains internal host names, private workstation paths, employee
   names, private team identifiers or credentials.
2. Organization defaults live outside this repository in an optional Org Pack, loaded by
   `https://` URL or local file and checked against a SHA-256 that the release manifest can pin.
3. `tools/privacy_leak_scan.py` enforces point 1 in CI, as described below.

## Checks and gates

### Automated in this repository

CI runs these on every pull request, every push to `main` and every `v*` tag. Any failure stops
the job.

- The unittest suites in `tests/`.
- `tools/privacy_leak_scan.py` over the tree. Tag builds pass `--require-denylist`, so a missing
  private denylist fails the release.
- `tools/validate_manifest.py manifest.json`.
- `build_release.py layout`, then a smoke build from a stand-in payload, with the installer
  compiled when Inno Setup is available. A smoke build is never published.
- Tag builds only: the real payload from its pinned archive, the release pins, the
  `build_release.py --release` gate, a leak scan of the staged payload and of the release files
  (the embedded Python runtime's stock files are exempted only through a hash-bound
  `--vendor-baseline` file whose SHA-256 is pinned as `embeddedPython.baselineSha256`),
  `validate_manifest.py --strict-release`, the installer compile, Authenticode signing when the
  secrets are set, `SHA256SUMS.txt` with `verify`, and a draft GitHub release.

Before each commit, maintainers also run a diff constraint check that blocks suppressed lint or
type checks, skipped tests, stubs and leaked tokens. CI does not run that check.

### External and sandbox gates

These run outside the repository, and none has passed yet.

1. G1, Wave 1 end to end: clean install, First-Run Wizard, MCP wiring and clean uninstall in a
   fresh Windows Sandbox with no Node.js or Python installed.
2. G2, Wave 2 modules: each module installs, upgrades and is removed on its own without breaking
   Wave 1.
3. G3, Wave 3 server: a fresh Linux VM with the real images starts the `core` profile through
   `helen-server.service`, passes its health checks, and a Windows desktop connects through the
   TLS proxy with the HTTPS server URL, the bearer token and SSH on port 2222.
4. Image builds: the seven service images are built and tested against the image contract.
5. Update-feed signing: planned, not built. The update feed will carry Ed25519 signatures that
   desktops verify before an update is applied. Until then, release integrity rests on
   `SHA256SUMS.txt`, the digests in the release manifest and the Authenticode signature.
6. G4, release sign-off: the builder never grades their own work. A release needs a Council of
   Elders review, a Table of Skeptics adversarial review, a fresh-context code review, clean leak
   scans and an Authenticode-signed installer. Only then does a person publish the draft.
