# Engineering & Release Constraints

These rules apply to every script, workflow, manifest, and installer package in this repository.
Each rule says how it is held today:

- Enforced: a check in this repository fails when the rule is broken. The check is named.
- Review: no automated check yet. Reviewers hold the rule at the gates in `ARCHITECTURE-3-WAVE.md`.
- Planned: not built yet. No document, release note or UI may describe it as working.

## 1. Platform & Shell Safety

- Zero PowerShell files (`.ps1`) and zero PowerShell runtime invocations anywhere in installer payloads, wrappers, CI helpers, or uninstallers.
  Enforced: `tools/privacy_leak_scan.py` (rules `banned-shell` and `banned-shell-file`) scans the
  tree in CI and the staged payload in tag builds.
- Windows entrypoints use standard batch wrappers (`.cmd`), compiled Inno Setup installers
  (`.exe`), and embedded `python.exe -I` only. Review, except that every Windows CI step must
  name `bash`, `sh`, `cmd` or `python` as its shell. Enforced: `privacy_leak_scan.py` rule
  `ci-default-shell`.
- Linux server scripts use `bash` with `set -euo pipefail`. Enforced for
  `server/install-helen-server.sh` by `tests/test_server_bundle.py`.

## 2. Workstation & Org Independence

- Runtime paths default to standard OS folders: `%LOCALAPPDATA%\Helen\Suite` on Windows;
  `/opt/helen/server` and `/var/lib/helen/server` for a root server install, with SSH public
  keys in `/etc/helen/ssh` (owned by root, outside the data folder), and
  `${XDG_DATA_HOME:-$HOME/.local/share}/helen/server` and
  `${XDG_STATE_HOME:-$HOME/.local/state}/helen/server` for any other user. Never hardcode a
  developer drive path. Enforced by the tests of each tool, and by the leak scanner's
  private-path rules.
- Never hardcode company-internal host names, private Git URLs, employee names, personal email
  addresses or internal document IDs in the public core. Enforced: `privacy_leak_scan.py` in CI,
  with a private denylist kept outside the repository and required for tag builds.
- Organization customization belongs only in an external Org Pack, checked against its SHA-256
  before it is parsed. Enforced: `first_run_wizard.py` and `tests/test_first_run_wizard.py`.

## 3. Third-Party Vendors & Credentials

- Never redistribute or bundle Anthropic (Claude), OpenAI (ChatGPT/Codex) or Google (Gemini)
  binaries in installer archives. Enforced in part: `validate_manifest.py` requires
  `bundleVendorBinaries` to be `false`. Review for the payload contents.
- Never store API keys, SSH keys, OAuth tokens, real env files or vendor credentials in installer
  packages or Git history. Enforced: the leak scanner's secret rules, and `build_release.py`,
  which refuses a payload that holds a private key or a credential file name. `.gitignore`
  excludes `.env`, keys and certificates.
- The First-Run Wizard only prints the vendors' official install steps and leaves sign-in to the
  user. It never downloads or runs a vendor CLI and never reads or stores keys or tokens.
  Enforced: `tests/test_first_run_wizard.py`.

## 4. Clean Install, Update & Uninstall Integrity

- The desktop install is per-user, and so is uninstall. Setup installs into
  `%LOCALAPPDATA%\Helen\Suite` for the current Windows account, without administrator rights. It
  creates no services, scheduled tasks or registry run entries. Uninstall works inside that same
  boundary:
  - It removes the files this setup copied, using its own uninstall log.
  - It runs `module_manager.py remove-all`, which removes only the modules it tracks, and inside
    each module folder only the files Helen put there. Files the user added stay, and so does a
    backup folder that holds any file the installed module lacks. A module folder kept for the
    user's files loses its `.helen-owned` marker, so a later setup never adopts those files.
  - It runs the wizard with `--unwire`, which removes only this install's MCP entries from this
    account's AI seat configs, after a backup of each file.
  - It keeps `%LOCALAPPDATA%\Helen\Suite\State` (vaults and settings) unless the user confirms
    deletion, or passes `/PURGEUSERDATA` to a silent uninstall.
  - It never touches other Windows accounts, folders it did not create, or a Wave 3 server.

  Setup, repair and uninstall run `.cmd` and `.py` files from the install folder, which its user
  can change. One shared check in `helen-suite.iss` decides whether a run with administrator
  rights may go ahead, once the install folder is known:
  - Without administrator rights, setup, repair and uninstall always go ahead.
  - With administrator rights, they go ahead only when the install folder is strictly inside the
    current user's own profile, as Windows reports it for the account the process runs as:
    `{localappdata}` or `{userappdata}`. `%USERPROFILE%` never counts, because `runas /env` can
    pass in another account's value. Paths are compared without regard to case and only at a
    folder boundary, so a profile folder named `Admin2` never counts as inside one named `Admin`.
    This covers accounts that always run elevated: the built-in Administrator, a PC with UAC
    turned off, and Windows Sandbox.
  - The install folder, that profile folder, and every folder between them that exists must be
    a real folder. If any of them is a symbolic link, junction or other reparse point, or its
    attributes cannot be read, a run with administrator rights stops.
  - With administrator rights and an install folder in another user's profile or a shared folder
    that users can write, setup and repair stop before copying anything, and uninstall stops
    before running anything. A standard user could otherwise change files that then run as
    administrator.

  Enforced in code (`helen-suite.iss`, `module_manager.py`, `first_run_wizard.py`) and in their
  tests. A clean-machine install and uninstall is gate G1 (Review).
- Wave 2 module installs and upgrades check the module's SHA-256 before unpacking, swap the module
  folder in with renames, and roll back on failure. Enforced: `tests/test_module_manager.py`.
- Planned: signed desktop updates. A desktop updater will verify SHA-256 manifest digests and
  Ed25519 signatures on the update feed before an atomic swap, keeping a rollback pointer to the
  previous version. No updater or feed signing exists in this repository yet.
- Public GitHub `.exe` releases must carry a valid Authenticode signature before general
  distribution. CI signs the installer only when the signing secrets are set. Every tag build
  creates a draft release, and an unsigned draft is marked UNSIGNED in the job log and the release
  notes. Publishing a draft is a manual step (Review), and an unsigned draft must never be
  published.

## 5. Mandatory Pre-Release Gate

- Every release candidate must pass the automated CI checks: unit tests, the public leak scan,
  manifest validation (`--strict-release` for the release manifest), the `build_release.py
  --release` gate and the checksum verify. Enforced: `.github/workflows/release.yml`.
- Every commit must pass a diff constraint check that blocks suppressed lint or type checks,
  skipped tests, stubs and leaked tokens. Maintainers run it before each commit; CI does not run
  it yet (Review).
- The builder never grades or approves their own release. Every release needs a Council of Elders
  review, a Table of Skeptics adversarial review, a fresh-context code review, and verified
  clean-machine install tests (gates G1 to G3) before a person publishes the draft (Review).
