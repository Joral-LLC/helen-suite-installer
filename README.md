# Helen Suite Installer

Packaging for the Helen desktop suite on Windows, its optional add-on modules, and the companion
Linux server stack, all pinned by one release manifest.

## Status: alpha (`0.1.0-alpha.1`)

This project is alpha software, and no release has been published yet.

- `manifest.json` carries `"version": "0.1.0"` on `"channel": "alpha"`. The release job refuses a
  tag that differs from the manifest version, so set the version to `0.1.0-alpha.1` before you
  tag `v0.1.0-alpha.1`.
- A tag build produces a draft GitHub release. A person publishes it only after the review gate
  in `CONSTRAINTS.md` section 5, and only when the installer is Authenticode-signed.
- The clean-machine gates G1, G2 and G3 in `ARCHITECTURE-3-WAVE.md` have not run yet.
- The desktop payload (launcher, UI, MnemonicVault, GutLayer, embedded Python) and the server
  images are built outside this repository. This repository checks and packages them.

## What it builds

1. `Helen-Suite-Setup.exe` (Wave 1), a per-user Inno Setup installer into
   `%LOCALAPPDATA%\Helen\Suite` that needs no administrator rights. It bundles an embedded Python
   runtime and the pre-built Helen components, so users install neither Node.js nor Python.
2. Optional module archives (Wave 2), each with a SHA-256 in the release manifest, which
   `module_manager.py` installs, upgrades and removes without touching Wave 1.
3. `helen-server-<version>.tar.gz` (Wave 3), a Docker Compose stack with a `core` profile and an
   optional NVIDIA `gpu` profile. See `server/README.md`.

After install, the First-Run Wizard sets up Local-Only or Server mode, can load an Org Pack, and
adds the `helen`, `mnemonic` and `gut` MCP server entries to the Claude Code, Codex and Gemini
CLI configs it finds. It never bundles or downloads those CLIs and never stores API keys or
tokens; users install them from the vendors and sign in to their own accounts.

The MCP server keys are short, but the install folders keep their component names:

| MCP server key | Install folder | Entry point |
|---|---|---|
| `helen` | `launcher\` | `launcher\mcp_server.py` |
| `mnemonic` | `mnemonic-vault\` | `mnemonic-vault\mcp_server.py` |
| `gut` | `gut-layer\` | `gut-layer\mcp_server.py` |

Alpha builds wired the keys `mnemonic-vault` and `gut-layer`. The wizard folds an entry under an
old key into its new key, and `--unwire` removes it, but only when the entry is this install's
own: it carries `HELEN_WIRED_BY`, and its program, script and `HELEN_HOME` all point into this
install folder. An entry under an old key that another tool wrote is never touched.

### AI seat options

- `--claude-config-dir DIR` can be repeated to wire, or unwire, several Claude Code config
  folders. Each folder must exist on a local disk, and no folder on the way to it may be a link
  or junction. Without the option the wizard uses `CLAUDE_CONFIG_DIR`, or your home folder.
  Setup records each seat config in `State\helen-config.json`, and `--unwire` (which the
  uninstaller runs without this option) also cleans every Claude Code folder recorded there.
- Setup writes Claude Code entries only to the top-level `mcpServers` map. It never adds entries
  to a project's `projects.<path>.mcpServers` map. When a project map defines its own `helen`,
  `mnemonic` or `gut` entry, the wizard leaves it and warns you, because Claude Code uses that
  entry in that project. `--unwire` removes this install's own entries from the top-level map
  and from every project map.
- `--replace-existing` takes over a `helen`, `mnemonic` or `gut` entry only when another Helen
  install wrote it. An entry Helen did not write is never overwritten blindly, not even with this
  option. To retire or replace one, use an MCP lifecycle rule (see the Org Packs section).

## Repository layout

```text
.
├── LICENSE                         MIT license
├── README.md                       this file
├── ARCHITECTURE-3-WAVE.md          the three waves, the desktop-server bridge, release gates
├── CONSTRAINTS.md                  rules every change and release must meet
├── manifest.json                   release manifest (schema helen.installer.manifest/1)
├── manifest.example.json           the same schema with example values
├── .gitattributes                  line endings (LF for .md .py .sh .yml .json, CRLF for .cmd .iss)
├── .gitignore                      build outputs, real env files, keys and local Org Packs
├── .github/
│   └── workflows/release.yml       CI checks, smoke build, tag builds that create draft releases
├── installer/
│   └── windows/
│       ├── helen-suite.iss         Inno Setup script for Helen-Suite-Setup.exe
│       ├── build_release.py        stages the payload, builds archives, manifest and checksums
│       ├── first_run_wizard.py     First-Run Wizard (mode, Org Pack, AI seat wiring, unwire)
│       ├── Run-First-Run-Wizard.cmd  starts the wizard with the embedded Python
│       └── module_manager.py       installs, upgrades and removes Wave 2 modules
├── server/
│   ├── docker-compose.yml          Wave 3 stack (core and gpu profiles)
│   ├── .env.example                every server setting; secrets left empty on purpose
│   ├── install-helen-server.sh     host preflight, env file, data folders, systemd unit
│   └── README.md                   server install, upgrade, backup and uninstall guide
├── tools/
│   ├── privacy_leak_scan.py        public leak scanner (hosts, paths, names, secrets)
│   └── validate_manifest.py        manifest schema and release-rule checker
└── tests/                          unittest suites for every tool above
```

## Maintainer commands

Run these from the repository root with Python 3.14. Each tool exits 0 when clean.

```sh
# Unit tests (the server bundle tests need bash 4.4 or newer; on Windows, Git Bash)
python -I -B -m unittest discover -s tests -v

# Public leak scan of the work tree, and of what the next commit holds
python -I -B tools/privacy_leak_scan.py
python -I -B tools/privacy_leak_scan.py --staged

# Release manifest checks (add --strict-release for a release manifest)
python -I -B tools/validate_manifest.py manifest.json

# Payload layout, then a smoke build from a stand-in payload (for pipeline tests only)
python -I -B installer/windows/build_release.py layout
python -I -B installer/windows/build_release.py smoke-payload --dest build/smoke/input
python -I -B installer/windows/build_release.py build --input build/smoke/input --out build/smoke/out
python -I -B installer/windows/build_release.py verify --dist build/smoke/out/dist
```

`build_release.py build --release` is the release gate. It refuses a smoke payload and any
placeholder left in the manifest. `.github/workflows/release.yml` shows the full release order,
from payload download to the draft release.

The leak scanner also reads a private denylist that is kept outside the repository (`--denylist
FILE`, or the per-user default file). Tag builds pass `--require-denylist`, so a release fails
when that list is missing.

The stock embedded Python runtime carries build paths, GUIDs and sample addresses that the scanner
reports. `build_release.py build --vendor-baseline FILE` passes a `helen.vendor-baseline/1` file
to the staged payload scan. The scan then exempts only listed files whose SHA-256 matches, and
only for the rules each file lists. Pin the SHA-256 of the baseline file itself as
`runtime.embeddedPython.baselineSha256` in `manifest.json` or the pins file; `--release` requires
that pin.

## Org Packs

An Org Pack holds one organization's defaults, kept out of this public repository. The wizard
loads it from an `https://` URL or a local file, and checks its SHA-256 before it parses a byte:

```sh
python -I -B first_run_wizard.py --mode server --org-pack https://packs.example.com/org-pack.zip --org-pack-sha256 <64 hex>
```

A pack is either a single `org-pack.json` file or a `.zip` with `org-pack.json` at its root. The
wizard copies the pack into `<install root>\State\org-pack\<first 16 hex of the SHA-256>`.

`org-pack.json` schema:

| Key | Type | Meaning |
|---|---|---|
| `serverUrl` | string, optional | Default Helen server URL for Server mode. It must be `https://`, with no user name, password, query string or fragment. A `--server-url` given to the wizard takes precedence. |

The wizard reads no other key today and ignores unknown keys. A clean public example:

```json
{
  "serverUrl": "https://helen.example.com"
}
```

Never put tokens, passwords, keys or internal host names in an Org Pack that leaves your
organization. The pack is stored unencrypted on each desktop.

The `orgPack` block of `manifest.json` is the release policy for packs:

| Key | Type | Meaning |
|---|---|---|
| `required` | boolean | `true` makes the wizard refuse to finish without a pack. |
| `sourceUrl` | `https://` string or `null` | Default pack URL; a pack the user passes must match it. |
| `sha256` | 64 hex characters or `null` | Pinned digest; a pack the user passes must match it. |

Limits: 64 MiB per pack, 256 MiB unpacked and 5,000 zip entries. The wizard refuses a download
that is redirected away from `https://` or to another host, a local pack on a network share, and
zip entries that would land outside the target folder or fail their CRC check.

### MCP lifecycle rules (`mcp-lifecycle.json`)

A `.zip` Org Pack can carry `mcp-lifecycle.json` at its root to retire or replace named legacy MCP
entries in the AI seat configs. The pack's SHA-256 covers this file. Without a pack, pass a local
file with `--lifecycle-rules FILE`. That file gets the same checks as a local pack: no network
share, no link or junction on the way, at most 1 MiB. A run may use only one of the two sources.

```json
{
  "schema": "helen.mcp-lifecycle/1",
  "protectedNames": ["example-cad-bridge"],
  "protectedPathFragments": ["dev-sandbox-runtime/"],
  "rules": [
    {
      "id": "retire-legacy-relay",
      "action": "retire",
      "serverName": "legacy-relay",
      "scopes": ["claude-top", "claude-project", "codex", "gemini"],
      "match": { "argsContains": "legacy-relay/server.js" },
      "requiredSuccessor": "helen",
      "reason": "Helen now serves what legacy-relay did"
    }
  ]
}
```

| Key | Meaning |
|---|---|
| `protectedNames` | Server keys, compared without regard to case. A protected entry is never modified, replaced or retired, and `--replace-existing` cannot take it over. |
| `protectedPathFragments` | Text compared with forward slashes and without regard to case against the entry's `cwd`, `command`, every `args` item, and `cwd` joined with each relative `command` or argument. A matching entry is protected. |
| `rules[].id` | Unique, non-empty. |
| `rules[].action` | `retire` removes the matched entry. `replace` removes it so the wizard writes its own entry under that key, so its `serverName` must be `helen`, `mnemonic` or `gut`. In the `claude-project` scope, `replace` removes the project entry that hides Helen's top-level entry. |
| `rules[].serverName` | The exact server key, compared without regard to case. |
| `rules[].scopes` | Optional subset of `claude-top`, `claude-project`, `codex` and `gemini`. The default is all four. |
| `rules[].match` | Required, with at least one of `commandContains`, `argsContains`, `urlEquals`, `urlPrefixes` (a list) or `envContains` (an object of variable names and text). Every matcher named must hold. A rule never matches by server key alone. |
| `rules[].requiredSuccessor` | Optional server key. The rule runs only when that server stays in the same seat, or this run wires it. Otherwise the entry is reported as `skipped_missing_successor` and left alone. |
| `rules[].reason` | Required, non-empty text shown in the report. |

Any unknown key, empty value or unsupported matcher refuses the whole file. The wizard never
applies a rule to an entry it wrote for this install.

The rules are a preview by default. The report's `lifecycle` section lists every match as
`planned`, `protected` or `skipped_missing_successor`, with `applied: false`, and no entry
changes. Add `--apply-lifecycle` to apply them. The wizard then writes a quarantine file to
`<install root>\State\lifecycle-quarantine\<UTC time>-<token>.json`, in the same transaction as
the seat configs. That file records each removed entry's exact payload, seat config, scope, rule
id and backup file, plus the SHA-256 of each config as written. Only the current user can read
it, and the report never shows entry payloads.

To undo an applied run, pass that file to `--restore-lifecycle`. Add `--dry-run` to check first:

```sh
python -I -B first_run_wizard.py --restore-lifecycle "<install root>\State\lifecycle-quarantine\<file>.json" --json
```

The restore checks every seat config before it writes any of them. It skips a config that has
changed since the run (`skipped_modified`), one larger than 4 MiB (`skipped_oversized`), and one
whose backup is missing or changed. It restores the others in one transaction, backs each one up
first and keeps its access rules. It exits 2 when it skipped any file.

## License

MIT. See `LICENSE`.
