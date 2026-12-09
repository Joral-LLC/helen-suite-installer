# Helen Linux Server Bundle (Wave 3)

Server-side companion to `Helen-Suite-Setup.exe`, at alpha status. Each release ships it as
`helen-server-<version>.tar.gz`, built for Ubuntu and Debian hosts running Docker Compose v2.

The bundle holds the Compose file, the settings template and the host installer. The service
images are built from the Helen sources and are not part of it (see "Image contract" below).

## Files

- `docker-compose.yml`: the stack, split into the `core` and `gpu` profiles.
- `.env.example`: every setting, with safe defaults. The secrets and `HELEN_DATA_DIR` are empty
  on purpose, so an unedited copy cannot start the stack.
- `install-helen-server.sh`: host setup. It runs the preflight checks, creates the env file and
  the data folders, validates the stack, checks that the images are on the host, and can register
  a systemd unit. It never starts the stack.
- `README.md`: this file.

## Profiles

1. `core` (CPU only, the default):
   - `web-portal`: web Mission Control UI and API
   - `mcp-gateway`: unified MCP and Switchboard gateway
   - `mnemonic-git-hub`: bare Git storage over SSH for private and shared `MnemonicVault` vaults
   - `update-feed`: static host for the Windows update feed
2. `gpu` (optional, NVIDIA), started together with `core`:
   - `ollama-router`: local model router (`Ollama`)
   - `gpu-switchboard`: GPU lease controller
   - `render-daemon`: multi-GPU render scheduler

Only the `gpu` services reserve GPUs, so a `core` host needs no GPU, driver or NVIDIA toolkit.

## Load the images first

The default image prefix, `localhost/helen`, only matches images already loaded on the host, so
the stack never pulls from a public registry. Put every image of the profile on the host before
you start the stack, in one of two ways:

- Load an image archive: `docker load -i <image-archive>.tar`, once per archive.
- Or set `HELEN_IMAGE_PREFIX` in the env file to your own registry and pull:
  `docker compose --env-file <env file> -f <install dir>/docker-compose.yml --profile core pull`.

The image tag is `HELEN_IMAGE_TAG`, which matches the bundle version. The installer runs
`docker image inspect` for every image the profile needs. When all of them are present, its
summary line starts with `ready:`. When any is missing, it lists them with these load steps,
prints a summary line that starts with `prepared, images missing:`, and still exits 0, because
the host itself is prepared.

## Install as root with systemd

Unpack the bundle on the Linux host and run the installer from the unpacked folder. Try
`--dry-run` first: it runs every check and prints every planned change without writing anything.

```sh
tar -xzf helen-server-<version>.tar.gz
cd helen-server-<version>
sudo ./install-helen-server.sh --profile core --install-systemd --dry-run
sudo ./install-helen-server.sh --profile core --install-systemd
sudo systemctl start helen-server.service
```

As root with `--install-systemd`, the installer uses these locations unless you pass
`--install-dir`, `--env-file`, `--data-dir` or `--ssh-auth-dir`:

| What | Default |
|---|---|
| Install dir (the unit runs the stack from here) | `/opt/helen/server` |
| Env file, mode 600 | `/opt/helen/server/.env` |
| Data dir | `/var/lib/helen/server` |
| SSH key folder, mode 755 | `/etc/helen/ssh` |
| Unit | `/etc/systemd/system/helen-server.service` |

The installer copies the four bundle files into the install dir, so the unit never runs from the
unpacked folder. It writes the unit and runs `systemctl daemon-reload` and
`systemctl enable helen-server.service`, but it does not start the stack.

The unit runs as root, so the installer refuses to write anything unless all of these belong to
root and cannot be changed by group or others:

- the install dir, the env file, the data dir and the unit folder, and every folder above each of
  them up to `/`;
- the `docker` program the unit runs, `/usr/bin/env`, and every Docker Compose plugin file in the
  standard plugin folders (`/usr/local/lib`, `/usr/local/libexec`, `/usr/lib` and `/usr/libexec`,
  each followed by `/docker/cli-plugins/docker-compose`), with every folder and symbolic link on
  the way to them;
- every folder on the unit's `PATH`.

The installer checks `docker` and the Compose plugin before it runs either one, and it does the
same whenever it runs as root, with or without `--install-systemd`. A missing plugin folder is
fine, but the folder above it must pass the same rule, so nobody else can add a plugin there.

No symbolic link may appear in the install dir or data dir path, or in a service folder, and none
of the install dir, data dir, SSH key folder or unit folder may be `/`.

A bundle file or unit that already matches the new one is kept only when it passes the same rule
at the moment the installer keeps it. Otherwise the installer writes a new copy next to it and
renames the copy over it.

The unit runs Docker with `DOCKER_CONFIG` set to `<install dir>/docker-config`. The installer
never creates that folder, and refuses to continue when it holds a `config.json` or a
`cli-plugins` folder. Docker therefore never loads a CLI plugin, credential helper or context from
a home folder, including the home folder that `sudo` may keep. The installer's own Docker calls
use an empty folder of the same kind. The unit cannot log in to a registry, so put the images on
the host before you start it.

That empty folder sits in the installer's private temporary folder, which it makes in `TMPDIR`,
or in `/tmp` when `TMPDIR` is not set. Before Docker runs at all, the installer checks that
folder and every folder above it up to `/`. Each must be a real folder, not a symbolic link,
owned by root (or by the user running the installer, when that is not root) and not writable by
group or others. The one exception is a folder owned by root with the sticky bit, such as `/tmp`
with mode 1777, because there only root can rename or remove what root put in it. Any other
folder is refused, because whoever can rename entries in it could swap the private folder for
one of their own.

Other options:

- `--profile gpu` on an NVIDIA host. The installer checks `nvidia-smi` the same way as `docker`
  before it runs it: the program, every folder above it and every symbolic link on the way must
  belong to root and must not be writable by group or others. This applies to
  `HELEN_NVIDIA_SMI_BIN` too, and to `--dry-run`. It then checks that `nvidia-smi` lists a GPU
  and that the NVIDIA Container Toolkit is installed.
- Without `--install-systemd`, the env file goes next to the script, and the last line of the
  output is the `docker compose ... up -d` command that starts the stack.
- As a user other than root, the data dir defaults to
  `${XDG_STATE_HOME:-$HOME/.local/state}/helen/server`, the SSH key folder to
  `${XDG_CONFIG_HOME:-$HOME/.config}/helen/ssh`, the install dir to
  `${XDG_DATA_HOME:-$HOME/.local/share}/helen/server`, and `--install-systemd` needs
  `--systemd-dir` (a unit folder you can write; `systemctl` is then not run).

Exit codes: 0 success, 1 usage error, 2 refused (a preflight or safety check failed).

## Shell variables the installer clears

Docker Compose lets variables set in the calling shell override the env file. The installer
therefore clears every `HELEN_*` and `COMPOSE_*` variable it inherits before it calls Docker.
Before it clears them, it reads exactly these four as installer options:

| Variable | What it overrides | How the installer uses it |
|---|---|---|
| `HELEN_DOCKER_BIN` | the `docker` program | checked like the other root programs whenever root runs Docker |
| `HELEN_DOCKER_COMPOSE_PLUGIN` | a Docker Compose plugin file outside the standard plugin folders | checked like the plugins in those folders |
| `HELEN_NVIDIA_SMI_BIN` | the `nvidia-smi` program, for `--profile gpu` | checked like `docker` before it runs |
| `HELEN_NVIDIA_HOOK_BIN` | the `nvidia-container-runtime-hook` program, for `--profile gpu` | only looked up on `PATH`, never run |

The installer also clears `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_TLS_VERIFY` and
`DOCKER_CERT_PATH`. The unit starts without them, so with them the installer could check images
on a different Docker Engine from the one the service uses. As root, or with `--install-systemd`,
the installer and the unit both reach the default local Docker Engine. Without either, the
installer uses the context chosen with `docker context use`, as a Compose command you run by hand
would.

The unit goes further. It starts Compose through `/usr/bin/env -i` with a fixed `PATH` and
`DOCKER_CONFIG`, so no other variable of the service manager reaches Compose, whatever its name.
Variables set with `systemctl set-environment` or in a drop-in are ignored too.

Every Compose call of the installer and the unit passes `--project-name helen-server`, the `name`
in `docker-compose.yml`. A `COMPOSE_PROJECT_NAME` set anywhere else cannot point
`up -d --remove-orphans` or `down` at another stack on the same host.

When the installer inherited any of these variables, the start command it prints begins with
`env -u NAME ...` so a copied command behaves the same way. To run Compose by hand, use a shell
where `env | grep -E '^(HELEN_|COMPOSE_|DOCKER_(HOST|CONTEXT|TLS_VERIFY|CERT_PATH)=)'` prints
nothing.

## Settings and secrets

- A new env file is built from `.env.example` in a private temporary folder, with
  `HELEN_DATA_DIR`, `HELEN_UID` and `HELEN_GID` filled in and a fresh 64-character random hex
  value for every empty secret. It is then linked into place with mode 600, so it is either
  complete or absent.
- An existing env file is never overwritten or edited. The installer stops if it lacks a setting
  from `.env.example` or still holds an empty or `CHANGE_ME` value, and lists what to add. It warns
  when other users can read the file, and when its `HELEN_IMAGE_TAG` differs from the bundle.
- Every line of the env file must be empty, a comment that starts with `#`, or `KEY=VALUE` with
  an upper-case key. Values may use letters, digits and `. _ / @ + : , = ~ % -`. The installer
  refuses quotes, spaces, `export`, `$`, `\`, a `#` after a value, Windows line endings and any
  key set twice, and names the line. It also refuses a file with a NUL byte anywhere in it. Docker
  Compose reads those in its own way, so the installer and Compose could otherwise see different
  settings.
- The env file may only set the keys that `.env.example` lists. The installer refuses any other
  key, such as `COMPOSE_PROJECT_NAME` or `COMPOSE_PROFILES`, and names it, because Compose reads
  such keys as its own settings.
- `HELEN_DATA_DIR` and `HELEN_SSH_AUTH_DIR` in an existing env file must be absolute paths in
  canonical form, must not be `/`, and must equal `--data-dir` and `--ssh-auth-dir` when you pass
  those.
- Published ports bind to `HELEN_BIND_ADDRESS`, which defaults to `127.0.0.1`. Keep it there and
  let desktops in through the TLS reverse proxy described next.

## Reaching the server from desktops

Every published port binds to loopback, and the services speak plain HTTP inside the host. Run a
TLS reverse proxy on the same host for desktops on other machines. The desktop First-Run Wizard
accepts only an `https://` server URL; it allows plain `http://` only for a test server on
localhost.

An example for Caddy, which obtains and renews its own certificates. Replace the host names with
your own:

```text
helen.example.com {
    reverse_proxy 127.0.0.1:8080
}
mcp.helen.example.com {
    reverse_proxy 127.0.0.1:8765
}
updates.helen.example.com {
    reverse_proxy 127.0.0.1:8090
}
```

Then:

1. Set `HELEN_PUBLIC_BASE_URL=https://helen.example.com` in the env file and restart the stack.
2. Give desktop users `https://helen.example.com` as the server URL, either for the wizard's
   `--server-url` option or as `serverUrl` in an Org Pack.
3. Hand out the MCP gateway token (`HELEN_MCP_GATEWAY_TOKEN` in the env file) through your own
   secret channel. The wizard never stores tokens.
4. Open only port 443, plus the Git SSH port below, in the host firewall.

The `gpu` services need no proxy entry unless desktops call them directly.

## MnemonicVault over SSH

`mnemonic-git-hub` serves bare Git repositories over SSH on container port 2222, published on
`HELEN_BIND_ADDRESS:HELEN_GIT_SSH_PORT` (`127.0.0.1:2222` by default). SSH is not HTTP, so the TLS
proxy does not carry it; SSH encrypts the session on its own. To reach it from desktops, forward
a LAN port to `127.0.0.1:2222` with a TCP proxy (an nginx `stream` block, or HAProxy in TCP mode)
and open that port in the firewall only for the desktops that need it.

Access is by public key. The keys live in one OpenSSH `authorized_keys` file:

- Host path: `HELEN_SSH_AUTH_DIR/authorized_keys`, which is `/etc/helen/ssh/authorized_keys`
  with the root defaults. The folder is outside `HELEN_DATA_DIR` on purpose: the containers can
  write to the data dir, and a key file there could be swapped for a link that turns the next
  edit by root against another file.
- Owner root. The folder has mode 755 and the file mode 644, so the container user can read the
  keys but cannot change them. Compose mounts the folder read-only at `/etc/helen/ssh`.
- Format: one public key per line, `<type> <base64 key> <comment>`, for example
  `ssh-ed25519 AAAAC3Nza... user@workstation`. Lines that start with `#` are comments.

The installer creates the folder and an empty `authorized_keys` when they are missing. It refuses
a folder inside the data dir or one that holds the data dir, a symbolic link anywhere in the path,
and a folder, a folder above it or a key file that is not owned by root or that group or others
can change.

To add a key from the file `user.pub`:

```sh
sudo tee -a /etc/helen/ssh/authorized_keys < user.pub > /dev/null
```

The file keeps its owner and mode, so no `chown` or `chmod` is needed. To revoke a key, delete
its line. The SSH user name and the repository paths come from the `mnemonic-git-hub` image, not
from this bundle.

## Upgrade

1. Load the images for the new version (see "Load the images first").
2. Unpack the new bundle and change into its folder.
3. Edit the env file by hand: set `HELEN_IMAGE_TAG` to the new version, add any setting the new
   `.env.example` introduces, and delete any key it no longer lists. The installer never edits an
   existing env file; it lists missing and extra settings and stops.
4. Run `sudo ./install-helen-server.sh --profile core --install-systemd --dry-run`, then the same
   command without `--dry-run`. It replaces the bundle files in the install dir and keeps the env
   file and the data.
5. Put the public key of every current SSH user into `authorized_keys` in the SSH key folder,
   which is `HELEN_SSH_AUTH_DIR` in the env file (`/etc/helen/ssh` with the root defaults). Take
   each key from a source you trust, such as your own key list or the user's own `.pub` file.
   Never copy a key file that sat in the data dir, because the containers could change it.
   Releases before this one kept the keys elsewhere, and the installer creates this file empty,
   so a user whose key is missing is locked out after the restart.
6. Check every key line on its own. `ssh-keygen -lf` on the whole file exits 0 when any one key
   reads, so it can hide a broken line. In bash, with the env file of a root install:

   ```bash
   HELEN_SSH_AUTH_DIR="$(sudo sed -n 's/^HELEN_SSH_AUTH_DIR=//p' /opt/helen/server/.env)"
   keys="${HELEN_SSH_AUTH_DIR:-/etc/helen/ssh}/authorized_keys"
   (
     sudo test -r "$keys" || { echo "cannot read $keys" >&2; exit 1; }
     bad=0
     count=0
     while IFS= read -r entry; do
       if printf '%s\n' "${entry#*:}" | ssh-keygen -lf -; then
         count=$((count + 1))
       else
         echo "line ${entry%%:*} of $keys is not a valid public key" >&2
         bad=1
       fi
     done < <(sudo grep -nvE '^[[:space:]]*(#|$)' -- "$keys")
     echo "$count key(s) read from $keys"
     exit "$bad"
   ) && echo "every key line is valid"
   ```

   Comments and blank lines are skipped, and each other line goes through `ssh-keygen -lf -`
   alone. The check fails and names the line when any line is not a valid key. Then compare the
   count and every printed fingerprint with your list of the users who should have access. Fix
   the file and run the check again until the check passes, the count matches, and every
   fingerprint belongs to a user on that list.
7. Only then run `sudo systemctl restart helen-server.service`.

If the installer refuses because `helen-server.service` already exists with other content (a
different profile, or a newer unit layout), take a backup, then remove the old unit and rerun
step 4:

```sh
sudo systemctl disable --now helen-server.service
sudo rm /etc/systemd/system/helen-server.service
sudo systemctl daemon-reload
```

## Backup and restore

All service state is in the folders under `HELEN_DATA_DIR`, the env file holds the secrets, and
`HELEN_SSH_AUTH_DIR` holds the SSH keys. Back up all three while the stack is stopped, so no file
changes during the copy:

```sh
sudo systemctl stop helen-server.service
sudo tar -czpf helen-server-backup.tar.gz -C / var/lib/helen/server opt/helen/server/.env etc/helen/ssh
sudo systemctl start helen-server.service
```

The archive holds every secret, so store it where only administrators can read it. To restore,
stop the stack, run `sudo tar -xzpf helen-server-backup.tar.gz -C /`, and start it again. On a new
host, keep the same `HELEN_UID` and `HELEN_GID`, because the data folders must belong to them.

## Uninstall

The installer has no uninstall command. For a root install with systemd:

```sh
sudo systemctl disable --now helen-server.service
sudo rm /etc/systemd/system/helen-server.service
sudo systemctl daemon-reload
sudo rm -r /opt/helen/server
```

Stopping the unit runs `docker compose down`. Removing `/opt/helen/server` also deletes the env
file and its secrets, so back it up first if you may reinstall. The data in
`/var/lib/helen/server` and the keys in `/etc/helen/ssh` stay until you delete them yourself.
Remove the images with `docker image rm` when you no longer need them.

Without systemd, run the printed Compose command with `down` in place of `up -d`, then delete
the env file, the data dir and the SSH key folder (`HELEN_SSH_AUTH_DIR`, by default
`/etc/helen/ssh` for root and `${XDG_CONFIG_HOME:-$HOME/.config}/helen/ssh` for other users).

## Data

Each named volume is backed by a subfolder of `HELEN_DATA_DIR`. The installer creates the
subfolders with mode 750 and, when run as root, gives them to `HELEN_UID:HELEN_GID`. It refuses an
existing service folder with another owner, a mode its owner cannot use, or write access for
every user. `docker compose down -v` removes the volume definitions, but the data in these
folders stays.

## Image contract

The Helen service images are built from the Helen sources and are not part of this bundle. Each
image must:

- run as the non-root `HELEN_UID:HELEN_GID` with a read-only root filesystem, keep state under
  `/data`, and write scratch files only to `/tmp`;
- answer `GET /healthz` over HTTP on its container port, and include `curl` for the healthcheck
  (`mnemonic-git-hub` serves SSH on 2222 and health on 8081, which is not published);
- require the token or secret Compose passes to it: `HELEN_MCP_GATEWAY_TOKEN` as a bearer token
  on `mcp-gateway`, and the matching `*_TOKEN` value on each `gpu` service;
- for `mnemonic-git-hub`, read SSH keys from `/etc/helen/ssh/authorized_keys`, a read-only mount
  of a root-owned file, and never expect to write that folder.

This bundle does not build or test the images. Running the stack on a fresh host with real images
is release gate G3 in `ARCHITECTURE-3-WAVE.md`.
