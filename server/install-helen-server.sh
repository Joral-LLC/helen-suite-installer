#!/usr/bin/env bash
# install-helen-server.sh - prepare a Linux host for the Helen Server (Wave 3) Docker Compose stack.
#
# What it does, in order. Every check runs before the first file is written:
#   1. Programs: the folder for the private temporary folder (TMPDIR, or /tmp when it is not set)
#      and every folder above it must be real folders that only root (or the user running this
#      script) can change; a sticky folder owned by root, such as /tmp, also passes. When root runs
#      docker (this script runs as root, or --install-systemd writes a root unit), the docker CLI,
#      every Docker Compose plugin file Docker could load and, for the unit, /usr/bin/env and the
#      folders on its PATH are checked like the root-owned paths in step 3 before docker runs even
#      once. Docker then runs with DOCKER_CONFIG set to a folder with no client config and no CLI
#      plugins, so it never loads a plugin from a home folder.
#   2. Preflight: Docker Engine is reachable, "docker compose" is version 2 or newer, and for
#      --profile gpu nvidia-smi passes the same check as docker before it runs, the NVIDIA driver
#      lists a GPU and the NVIDIA Container Toolkit is installed. HELEN_* and COMPOSE_* variables
#      inherited from the calling shell are cleared first, because Docker Compose would let them
#      override the env file, and so are DOCKER_HOST, DOCKER_CONTEXT, DOCKER_TLS_VERIFY and
#      DOCKER_CERT_PATH, so the checks reach the same local Docker Engine as the unit. Every
#      Compose call names the project (--project-name helen-server), so no setting can point it
#      at another stack.
#   3. Paths: no symbolic link may appear in the data dir path, in a service folder, in the SSH key
#      folder path, or (with --install-systemd) in the install dir path, and every existing service
#      folder must belong to HELEN_UID:HELEN_GID. None of these folders may be /. The SSH key folder
#      (HELEN_SSH_AUTH_DIR) must lie outside the data dir, and it and every folder above it must be
#      owned by root (or by the user running this script, when that is not root) and must not be
#      writable by group or others. With --install-systemd the unit runs as root, so the same rule
#      covers the install dir, env file, data dir and unit folder and every folder above them.
#   4. Settings: an existing env file must hold no NUL byte, only plain KEY=VALUE lines that Docker
#      Compose reads the same way, and only keys that .env.example lists; it is checked for missing
#      keys and for empty or CHANGE_ME values, and it is never edited. A new one is built from
#      .env.example in a private temporary folder, with a fresh 64-character random hex value for
#      every empty secret.
#   5. "docker compose config" validates the stack with the chosen profile against those settings,
#      and "docker image inspect" checks that every image the profile needs is on this host.
#   6. Writes: a new env file is staged in its own folder and hard-linked into place (mode 600), so
#      it is either complete or absent and never replaces a file; the data folders are created; the
#      SSH key folder (mode 755) and an empty authorized_keys (mode 644) are created when missing;
#      with --install-systemd the bundle is copied into the install dir and helen-server.service is
#      written (and enabled when it goes to the system unit folder). A bundle file or unit that
#      already matches is kept only when, at that moment, it is a regular file that root can trust;
#      otherwise a staged copy is renamed over it. The stack is not started.
#
# Exit codes: 0 success, 1 usage error, 2 refused (a preflight or safety check failed).
set -euo pipefail
umask 077

if ((BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4))); then
  printf 'install-helen-server: refused: bash 4.4 or newer is required (found %s)\n' "$BASH_VERSION" >&2
  exit 2
fi

readonly prog="install-helen-server"
readonly exit_usage=1
readonly exit_refused=2
readonly unit_name="helen-server.service"
readonly system_unit_dir="/etc/systemd/system"
readonly root_install_dir="/opt/helen/server"
readonly root_data_dir="/var/lib/helen/server"
readonly root_ssh_dir="/etc/helen/ssh"
readonly ssh_keys_name="authorized_keys"
readonly placeholder="CHANGE_ME"
# Paths end up in the env file, in systemd unit lines and in printed commands, so only plain
# characters are accepted (no spaces, quotes, "$", "%" or "#").
readonly safe_path_re='^/[A-Za-z0-9._/@+~-]*$'
readonly uint_re='^[0-9]+$'
readonly mode_re='^[0-7]{3,4}$'
readonly secret_key_re='_(TOKEN|SECRET)$'
readonly hex64_re='^[0-9a-f]{64}$'
# The only env file line (besides empty lines and "#" comments) that this script and Docker Compose
# read the same way: an upper-case key, "=", and a value without quotes, spaces, "#", "$" or "\".
readonly env_line_re='^([A-Z][A-Z0-9_]*)=([A-Za-z0-9._/@+:,=~%-]*)$'
readonly core_dirs=(web-portal mcp-gateway mnemonic-git update-feed)
readonly gpu_dirs=(ollama-models gpu-switchboard render-daemon)
readonly bundle_files=(docker-compose.yml .env.example install-helen-server.sh README.md)
# The unit starts Compose through "env -i" with only this PATH and DOCKER_CONFIG, so no variable of
# the service manager (HELEN_*, COMPOSE_* or any other) reaches it.
readonly env_bin="/usr/bin/env"
readonly unit_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Every Compose call names the project, so a COMPOSE_PROJECT_NAME anywhere cannot point "up
# --remove-orphans" or "down" at another stack. It matches "name:" in docker-compose.yml.
readonly compose_project="helen-server"
# Folders where the docker CLI on Linux looks for CLI plugins when DOCKER_CONFIG holds none.
readonly compose_plugin_dirs=(/usr/local/lib/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
  /usr/lib/docker/cli-plugins /usr/libexec/docker/cli-plugins)
readonly max_links=40
# Docker client variables that pick the Docker Engine. The unit starts with none of them, so the
# installer clears them as well and checks the Engine the unit will use.
readonly docker_daemon_vars=(DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH)

profile="core"
env_file=""
data_dir=""
ssh_dir=""
install_dir=""
systemd_dir=""
install_systemd=0
dry_run=0

# Installer-only overrides, read once here; every HELEN_* variable is cleared before docker runs.
docker_bin="${HELEN_DOCKER_BIN:-docker}"
nvidia_smi_bin="${HELEN_NVIDIA_SMI_BIN:-nvidia-smi}"
nvidia_hook_bin="${HELEN_NVIDIA_HOOK_BIN:-nvidia-container-runtime-hook}"
compose_plugin_bin="${HELEN_DOCKER_COMPOSE_PLUGIN:-}"

script_dir=""
compose_file=""
example_file=""
run_dir=""
docker_path=""
temp_parent=""
root_runs_docker=0
unit_docker_config=""
unit_staged=""
walk_result=""
env_exists=0
run_uid=""
run_gid=""
env_uid=""
env_gid=""
unit_file=""
unit_text=""
unit_state=""
private_dir=""
settings_file=""
generated_count=0
image_state=""
meta_uid=""
meta_gid=""
meta_mode=""
profile_args=()
service_dirs=()
example_keys=()
env_keys=()
declare -A example_settings=()
declare -A env_settings=()
declare -A walk_checked=()
inherited_vars=()
profile_images=()
missing_images=()
cleanup_paths=()

say() { printf '%s: %s\n' "$prog" "$*"; }
warn() { printf '%s: warning: %s\n' "$prog" "$*" >&2; }
refuse() {
  printf '%s: refused: %s\n' "$prog" "$*" >&2
  exit "$exit_refused"
}
usage_error() {
  printf '%s: error: %s\n' "$prog" "$*" >&2
  printf "Run '%s --help' for usage.\n" "$prog" >&2
  exit "$exit_usage"
}
cleanup() {
  local path
  if [[ -n "$private_dir" && -d "$private_dir" ]]; then
    rm -rf -- "$private_dir"
  fi
  [[ ${#cleanup_paths[@]} -gt 0 ]] || return 0
  for path in "${cleanup_paths[@]}"; do
    rm -f -- "$path"
  done
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

show_help() {
  cat <<'EOF'
Usage: install-helen-server.sh [options]

Prepare this Linux host to run the Helen Server Docker Compose stack in this folder.

Options:
  --profile core|gpu     Services to prepare. core (default) is the CPU-only stack: web-portal,
                         mcp-gateway, mnemonic-git-hub and update-feed. gpu adds ollama-router,
                         gpu-switchboard and render-daemon and needs an NVIDIA GPU.
  --env-file PATH        Settings file to use or create (default: .env in the install dir with
                         --install-systemd, otherwise .env next to this script). An existing file
                         is never overwritten or edited.
  --data-dir PATH        Folder for persistent data (default: /var/lib/helen/server as root,
                         otherwise ${XDG_STATE_HOME:-$HOME/.local/state}/helen/server). Must
                         match HELEN_DATA_DIR when the env file already exists.
  --ssh-auth-dir PATH    Folder that holds authorized_keys for mnemonic-git-hub, mounted read-only
                         (default: /etc/helen/ssh as root, otherwise
                         ${XDG_CONFIG_HOME:-$HOME/.config}/helen/ssh). Must lie outside the data
                         dir and match HELEN_SSH_AUTH_DIR when the env file already exists.
  --install-systemd      Copy the bundle into the install dir and write helen-server.service so
                         the stack starts at boot. With the default unit folder it also runs
                         systemctl daemon-reload and enable.
  --install-dir PATH     Folder the unit runs the stack from, for --install-systemd (default:
                         /opt/helen/server as root, otherwise
                         ${XDG_DATA_HOME:-$HOME/.local/share}/helen/server). The bundle files in
                         it are replaced on every install; the env file is never touched.
  --systemd-dir PATH     Unit folder for --install-systemd (default: /etc/systemd/system).
                         With any other folder the unit is written but systemctl is not run.
  --dry-run              Run every check, including docker compose config against a private
                         temporary env file, and print what would change; write nothing.
  -h, --help             Show this help.

With --install-systemd the unit runs as root, so the install dir, env file, data dir and unit
folder, and every folder above them, the bundle files and unit the installer keeps, the docker,
Docker Compose plugin and env programs the unit runs, and the folders on the unit's PATH must be
owned by root (or by the user running this script, when that is not root) and must not be
writable by group or others. The SSH key folder must pass the same rule on every install. When
this script runs as root, docker and its Compose plugin are checked before docker first runs.
With --profile gpu, nvidia-smi passes the same check before it runs. The private temporary
folder is made in TMPDIR (or /tmp), which with every folder above it must pass the same rule; a
sticky folder owned by root, such as /tmp, also passes.

Docker Compose lets shell variables override the env file, so this script clears every HELEN_*
and COMPOSE_* variable it inherits, names the project (--project-name helen-server) on every
Compose call, and the unit starts Compose through "env -i" with a fixed PATH and DOCKER_CONFIG.
It also clears DOCKER_HOST, DOCKER_CONTEXT, DOCKER_TLS_VERIFY and DOCKER_CERT_PATH, so its checks
reach the same Docker Engine as the unit. The env file may only hold empty lines, "#" comments
and plain KEY=VALUE lines with the keys .env.example lists.

Installer-only environment overrides, read once and then cleared: HELEN_DOCKER_BIN (docker CLI),
HELEN_DOCKER_COMPOSE_PLUGIN (a Compose plugin file Docker keeps outside the standard plugin
folders; checked like them), HELEN_NVIDIA_SMI_BIN (nvidia-smi; checked like docker),
HELEN_NVIDIA_HOOK_BIN (nvidia-container-runtime-hook; only looked up, never run).

Exit codes: 0 success, 1 usage error, 2 refused (a preflight or safety check failed).
EOF
}

# --- Arguments -------------------------------------------------------------------------------------

need_value() {
  if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
    usage_error "$1 needs a value"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --profile) need_value "$@"; profile="$2"; shift 2 ;;
      --profile=*) profile="${1#*=}"; shift ;;
      --env-file) need_value "$@"; env_file="$2"; shift 2 ;;
      --env-file=*) env_file="${1#*=}"; shift ;;
      --data-dir) need_value "$@"; data_dir="$2"; shift 2 ;;
      --data-dir=*) data_dir="${1#*=}"; shift ;;
      --ssh-auth-dir) need_value "$@"; ssh_dir="$2"; shift 2 ;;
      --ssh-auth-dir=*) ssh_dir="${1#*=}"; shift ;;
      --install-dir) need_value "$@"; install_dir="$2"; shift 2 ;;
      --install-dir=*) install_dir="${1#*=}"; shift ;;
      --systemd-dir) need_value "$@"; systemd_dir="$2"; shift 2 ;;
      --systemd-dir=*) systemd_dir="${1#*=}"; shift ;;
      --install-systemd) install_systemd=1; shift ;;
      --dry-run) dry_run=1; shift ;;
      -h | --help) show_help; exit 0 ;;
      *) usage_error "unknown argument: $1" ;;
    esac
  done
  case "$profile" in
    core) profile_args=(--profile core); service_dirs=("${core_dirs[@]}") ;;
    gpu) profile_args=(--profile core --profile gpu); service_dirs=("${core_dirs[@]}" "${gpu_dirs[@]}") ;;
    *) usage_error "--profile must be core or gpu, not '$profile'" ;;
  esac
  if [[ -n "$systemd_dir" && $install_systemd -eq 0 ]]; then
    usage_error "--systemd-dir only applies together with --install-systemd"
  fi
  if [[ -n "$install_dir" && $install_systemd -eq 0 ]]; then
    usage_error "--install-dir only applies together with --install-systemd"
  fi
  if [[ "$env_file" == *=* || "$data_dir" == *=* || "$ssh_dir" == *=* || "$install_dir" == *=* ||
    "$systemd_dir" == *=* ]]; then
    usage_error "paths must not contain '='"
  fi
  return 0
}

# Docker Compose gives shell variables priority over --env-file, so an inherited HELEN_BIND_ADDRESS,
# HELEN_UID or HELEN_DATA_DIR would silently change the stack. Every exported HELEN_* and COMPOSE_*
# variable is removed from this process before any program runs. So are the Docker client
# variables that pick another Docker Engine (docker_daemon_vars): the unit starts without them, so
# with them the image checks could look at an Engine the service never uses. Only the names are
# reported, never the values.
clear_inherited_env() {
  local name daemon_var
  while IFS= read -r name; do
    case "$name" in
      HELEN_DOCKER_BIN | HELEN_DOCKER_COMPOSE_PLUGIN | HELEN_NVIDIA_SMI_BIN | HELEN_NVIDIA_HOOK_BIN)
        unset "$name"
        ;;
      HELEN_* | COMPOSE_*)
        inherited_vars+=("$name")
        unset "$name"
        ;;
      *)
        for daemon_var in "${docker_daemon_vars[@]}"; do
          if [[ "$name" == "$daemon_var" ]]; then
            inherited_vars+=("$name")
            unset "$name"
          fi
        done
        ;;
    esac
  done < <(compgen -e)
  if [[ ${#inherited_vars[@]} -gt 0 ]]; then
    warn "ignored ${inherited_vars[*]} from the calling shell; settings come only from the env file, and Docker is reached through its default connection"
  fi
}

# --- Small helpers ---------------------------------------------------------------------------------

# Absolute, normalised form of a path ("." and ".." removed, symlinks kept), or a usage error.
absolute_path() {
  local label="$1" value="$2" result
  [[ -n "$value" ]] || usage_error "$label must not be empty"
  if [[ "$value" != /* ]]; then
    value="$PWD/$value"
  fi
  result="$(realpath -m -s -- "$value")" || usage_error "$label: cannot resolve $value"
  [[ "$result" =~ $safe_path_re ]] ||
    usage_error "$label '$result' may only use letters, digits and . _ / @ + ~ - (no spaces or quotes)"
  printf '%s' "$result"
}

# Reads an env file into the associative array named by $2, and its keys in file order into the
# array named by $3. Only syntax that this parser and Docker Compose read the same way is accepted:
# empty lines, lines that start with "#", and lines that match env_line_re. Compose would read
# "export", quotes, spaces, "#", "$", "\" or a continued line differently, and with a repeated key
# the last copy would win, so each of those is refused with its line number. Values are never
# printed, because they may be secrets. Bash "read" drops NUL bytes that Docker Compose would
# keep, so a file with any NUL byte is refused before its first line is read.
parse_env_file() {
  local file="$1" line number=0 key
  local -n parsed_values="$2" parsed_keys="$3"
  if ! LC_ALL=C tr -d '\000' <"$file" | cmp -s -- - "$file"; then
    refuse "$file contains a NUL byte, which this installer and Docker Compose would read differently; remove it. The file was left untouched."
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    number=$((number + 1))
    [[ -n "$line" && "$line" != "#"* ]] || continue
    if [[ "$line" == *$'\r'* ]]; then
      refuse "$file has Windows line endings (line $number); convert it with: sed -i 's/\\r\$//' $file"
    fi
    if [[ ! "$line" =~ $env_line_re ]]; then
      refuse "$file line $number is not a plain KEY=VALUE line. Docker Compose reads export, quotes, spaces, #, \$ and \\ in its own way, so only an upper-case key, '=' and a value of letters, digits and . _ / @ + : , = ~ % - are accepted. The file was left untouched."
    fi
    key="${BASH_REMATCH[1]}"
    if [[ -n "${parsed_values[$key]+set}" ]]; then
      refuse "$file sets $key more than once (again on line $number); keep one line. The file was left untouched."
    fi
    parsed_values[$key]="${BASH_REMATCH[2]}"
    parsed_keys+=("$key")
  done <"$file"
}

# A path setting of the existing env file: an absolute plain path in canonical form, or refused.
env_path_setting() {
  local key="$1" value="${env_settings[$1]-}" canonical
  [[ "$value" =~ $safe_path_re ]] || refuse "$key in $env_file must be an absolute plain path, not '$value'"
  canonical="$(realpath -m -s -- "$value")"
  if [[ "$canonical" != "$value" ]]; then
    refuse "$key=$value in $env_file is not in canonical form; write it as $canonical (no '.', '..', '//' or trailing '/'). The file was left untouched."
  fi
  printf '%s' "$value"
}

is_placeholder() {
  [[ -z "$1" || "$1" == "$placeholder"* ]]
}

generate_secret() {
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

# Owner, group and octal mode of a path, without following a final symbolic link.
read_meta() {
  local info
  info="$(stat -c '%u %g %a' -- "$1" 2>/dev/null)" || refuse "cannot read the owner and mode of $1"
  read -r meta_uid meta_gid meta_mode <<<"$info"
  if [[ ! "$meta_uid" =~ $uint_re || ! "$meta_gid" =~ $uint_re || ! "$meta_mode" =~ $mode_re ]]; then
    refuse "cannot read the owner and mode of $1"
  fi
}

# Refuses when the path, or any existing folder above it, is a symbolic link (or a junction).
refuse_links() {
  local label="$1" path="$2" part="" seg
  local -a parts=()
  IFS=/ read -r -a parts <<<"${path#/}"
  for seg in "${parts[@]}"; do
    [[ -n "$seg" ]] || continue
    part="$part/$seg"
    if [[ -L "$part" ]]; then
      refuse "$label: $part is a symbolic link; give the real folder path instead"
    fi
    [[ -e "$part" ]] || return 0
  done
}

trusted_owner() {
  [[ "$1" == 0 || ("$run_uid" != 0 && "$1" == "$run_uid") ]]
}

# True when path $1 is folder $2 or lies inside it. "/" holds every path, so it is handled before
# a "/" is appended (which would turn it into "//" and match nothing).
path_within() {
  [[ "$2" == / || "$1" == "$2" || "$1" == "$2/"* ]]
}

# One file, folder or link that root relies on must be owned by root (or by the user running this
# script, when that is not root). A file or folder must also not be writable by group or others; a
# link always shows mode 777, and who may replace it is decided by the folder that holds it.
check_trusted_entry() {
  local label="$1" path="$2" owners="root"
  if [[ "$run_uid" != 0 ]]; then
    owners="root or uid $run_uid"
  fi
  read_meta "$path"
  if ! trusted_owner "$meta_uid"; then
    refuse "$label: $path belongs to uid $meta_uid, but root relies on it, so it must belong to $owners"
  fi
  if [[ ! -L "$path" ]] && ((8#$meta_mode & 8#022)); then
    refuse "$label: $path can be changed by its group or by other users (mode $meta_mode); run: chmod go-w $path"
  fi
}

# A root service reads this path, so it and every folder above it up to / must pass
# check_trusted_entry, and none of them may be a symbolic link. Parts that do not exist yet are
# skipped; this script creates them later.
check_trusted_path() {
  local label="$1" path="$2"
  refuse_links "$label" "$path"
  while [[ ! -e "$path" ]]; do
    path="$(dirname -- "$path")"
  done
  while :; do
    check_trusted_entry "$label" "$path"
    [[ "$path" != / ]] || break
    path="$(dirname -- "$path")"
  done
}

# Root runs a program or searches a folder by this path. The path is walked the way the kernel
# resolves it, one part at a time from /, and every folder, link and link target on the way, and
# the last part itself, must pass check_trusted_entry. Links are allowed (/bin, alternatives) but
# followed. The resolved path is left in walk_result. The walks share folders such as / and /usr,
# so each entry that passed is remembered for the rest of this preflight and not read again.
walk_trusted() {
  local label="$1" path="$2" walked="" rest seg next target links=0
  [[ "$path" == /* ]] || refuse "$label: $path is not an absolute path"
  walked_entry_is_trusted "$label" /
  rest="${path#/}"
  while [[ -n "$rest" ]]; do
    seg="${rest%%/*}"
    if [[ "$rest" == */* ]]; then
      rest="${rest#*/}"
    else
      rest=""
    fi
    case "$seg" in
      "" | .) continue ;;
      ..) walked="${walked%/*}"; continue ;;
    esac
    next="$walked/$seg"
    [[ -e "$next" || -L "$next" ]] || refuse "$label: $next does not exist"
    walked_entry_is_trusted "$label" "$next"
    if [[ ! -L "$next" ]]; then
      walked="$next"
      continue
    fi
    links=$((links + 1))
    ((links <= max_links)) || refuse "$label: $path passes more than $max_links symbolic links"
    target="$(readlink -- "$next")" && [[ -n "$target" ]] || refuse "$label: cannot read the symbolic link $next"
    if [[ "$target" == /* ]]; then
      walked=""
      target="${target#/}"
    fi
    rest="$target${rest:+/$rest}"
  done
  walk_result="${walked:-/}"
}

# check_trusted_entry for walk_trusted, once per path and preflight. Kept files never use this:
# they are checked again at the moment they are kept.
walked_entry_is_trusted() {
  [[ -z "${walk_checked[$2]+set}" ]] || return 0
  check_trusted_entry "$1" "$2"
  walk_checked[$2]=1
}

check_trusted_program() {
  walk_trusted "$1" "$2"
  [[ -f "$walk_result" && -x "$walk_result" ]] || refuse "$1: $2 is not an executable regular file"
}

check_trusted_folder() {
  walk_trusted "$1" "$2"
  [[ -d "$walk_result" ]] || refuse "$1: $2 is not a folder"
}

# A folder root searches, or a program file root may run, that need not exist yet. When it is
# missing, the nearest folder above it that exists (or a link on the way) must pass, so that only
# root, or the user running this script, can create it later.
check_trusted_location() {
  local label="$1" kind="$2" path="$3" probe="$3"
  while [[ ! -e "$probe" && ! -L "$probe" ]]; do
    probe="${probe%/*}"
    probe="${probe:-/}"
  done
  if [[ "$probe" == "$path" && "$kind" == program ]]; then
    check_trusted_program "$label" "$path"
  else
    check_trusted_folder "$label" "$probe"
  fi
}

# A bundle file or unit that root keeps because its bytes already match is used as it is, so it
# must be a regular file (not a link) that passes check_trusted_entry at the moment it is kept.
check_kept_file() {
  local label="$1" path="$2"
  if [[ -L "$path" || ! -f "$path" ]]; then
    refuse "$label: $path is not a regular file; remove it and rerun"
  fi
  check_trusted_entry "$label" "$path"
}

# The same rule as check_kept_file as a test: true when the file may be kept, false when it must be
# replaced. Run it in the same step that decides to keep the file, never earlier.
kept_file_is_trusted() {
  [[ -f "$1" && ! -L "$1" ]] || return 1
  read_meta "$1"
  trusted_owner "$meta_uid" && ! ((8#$meta_mode & 8#022))
}

# Replaces $2 with the content of $1 in one step. The copy is staged next to the target, checked
# and renamed over it, so the target is never partial, and a link or another user's file under
# that name is replaced, never followed or written through.
replace_file() {
  local src="$1" dest="$2" mode="$3" dir tmp
  dir="$(dirname -- "$dest")"
  tmp="$(mktemp -- "$dir/.helen-stage.XXXXXXXXXX")" || refuse "cannot create a temporary file in $dir"
  cleanup_paths+=("$tmp")
  if ! cat -- "$src" >"$tmp" || ! cmp -s -- "$src" "$tmp"; then
    refuse "could not write $dest completely (is the disk full?)"
  fi
  chmod "$mode" -- "$tmp"
  mv -f -T -- "$tmp" "$dest" || refuse "could not replace $dest"
}

compose_cmd() {
  printf '%s compose --project-name %s --env-file %s -f %s/docker-compose.yml %s' "$docker_path" \
    "$compose_project" "$env_file" "$run_dir" "${profile_args[*]}"
}

# Prefix for printed commands: unsets the variables the calling shell had, so a copy-pasted command
# behaves like the installer and the unit.
env_prefix() {
  local name
  [[ ${#inherited_vars[@]} -gt 0 ]] || return 0
  printf 'env'
  for name in "${inherited_vars[@]}"; do
    printf ' -u %s' "$name"
  done
  printf ' '
}

# Publishes a new file at $2 with the complete content of $1, in one step, and never replaces an
# existing file. The copy is staged in the target folder (the same file system), compared with the
# source, and hard-linked into place; where hard links are not supported it is renamed with
# "mv -n" instead. An interrupted run or a full disk leaves no partial file under the final name.
publish_new_file() {
  local src="$1" dest="$2" mode="$3" dir tmp
  dir="$(dirname -- "$dest")"
  tmp="$(mktemp -- "$dir/.helen-stage.XXXXXXXXXX")" || refuse "cannot create a temporary file in $dir"
  cleanup_paths+=("$tmp")
  if ! cat -- "$src" >"$tmp" || ! cmp -s -- "$src" "$tmp"; then
    refuse "could not write $dest completely (is the disk full?); nothing was put under that name"
  fi
  chmod "$mode" -- "$tmp"
  if ln -- "$tmp" "$dest" 2>/dev/null; then
    rm -f -- "$tmp"
  elif [[ -e "$dest" || -L "$dest" ]]; then
    refuse "$dest appeared while the installer was running; it was left untouched"
  else
    mv -n -- "$tmp" "$dest" 2>/dev/null || true
    if [[ -e "$tmp" ]]; then
      refuse "$dest appeared while the installer was running; it was left untouched"
    fi
  fi
  cmp -s -- "$src" "$dest" || refuse "$dest does not hold what was written; check it by hand"
}

# Creates the private temporary folder once, inside temp_parent (see check_temp_parent). It must
# run in this shell, never inside "$(...)", so that the EXIT trap knows the folder and removes it.
ensure_private_dir() {
  if [[ -z "$private_dir" ]]; then
    [[ -n "$temp_parent" ]] || refuse "internal error: the temporary folder was not checked"
    private_dir="$(mktemp -d -- "$temp_parent/helen-install.XXXXXXXXXX")" ||
      refuse "cannot create a private temporary folder in $temp_parent"
    chmod 700 -- "$private_dir"
  fi
}

# --- Preflight -------------------------------------------------------------------------------------

check_tools() {
  local tool
  for tool in realpath readlink od tr id mkdir chmod chown cat stat dirname grep sed ln mv rm mktemp cmp; do
    command -v "$tool" >/dev/null 2>&1 || refuse "the required tool '$tool' was not found on PATH"
  done
  [[ -r /dev/urandom ]] || refuse "/dev/urandom is not readable, so no secrets can be generated"
  run_uid="$(id -u)"
  run_gid="$(id -g)"
}

# The private temporary folder holds the Docker client config root's docker calls use, new
# secrets and the staged unit. mktemp -d makes it with mode 700 and a random name, but whoever may
# rename entries in the folder above it could swap it for a folder of their own before anything is
# written there. So the installer picks that folder itself, TMPDIR or else /tmp, and before docker
# runs at all it must be a real folder (no symbolic link on the way), and it and every folder above
# it must belong to root (or to the user running this script, when that is not root) and must not
# be writable by group or others, unless the folder belongs to root and has the sticky bit (mode
# 1000, as /tmp has), where only root may rename or remove what root put there.
check_temp_parent() {
  local parent="${TMPDIR:-/tmp}" path owners="root"
  if [[ "$run_uid" != 0 ]]; then
    owners="root or uid $run_uid"
  fi
  [[ "$parent" == /* ]] ||
    refuse "temporary folder: TMPDIR=$parent is not an absolute path; unset TMPDIR to use /tmp, or point it at a folder only $owners can change"
  parent="$(realpath -m -s -- "$parent")" || refuse "temporary folder: cannot resolve $parent"
  refuse_links "temporary folder" "$parent"
  [[ -d "$parent" ]] ||
    refuse "temporary folder: $parent is not an existing folder; unset TMPDIR to use /tmp, or point it at a folder only $owners can change"
  path="$parent"
  while :; do
    read_meta "$path"
    if ! trusted_owner "$meta_uid"; then
      refuse "temporary folder: $path belongs to uid $meta_uid, but the installer keeps private files below it, so it must belong to $owners; unset TMPDIR to use /tmp, or point it at a folder only $owners can change"
    fi
    if ((8#$meta_mode & 8#022)) && { [[ "$meta_uid" != 0 ]] || ! ((8#$meta_mode & 8#1000)); }; then
      refuse "temporary folder: $path can be changed by its group or by other users (mode $meta_mode) and is not a sticky folder owned by root; unset TMPDIR to use /tmp, or point it at a folder only $owners can change"
    fi
    [[ "$path" != / ]] || break
    path="$(dirname -- "$path")"
  done
  temp_parent="$parent"
}

check_bundle() {
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  [[ "$script_dir" =~ $safe_path_re ]] ||
    refuse "the bundle folder $script_dir contains spaces or special characters; move it to a plain path"
  compose_file="$script_dir/docker-compose.yml"
  example_file="$script_dir/.env.example"
  run_dir="$script_dir"
  [[ -f "$compose_file" && -r "$compose_file" ]] || refuse "docker-compose.yml is missing next to this script"
  [[ -f "$example_file" && -r "$example_file" ]] || refuse ".env.example is missing next to this script"
  parse_env_file "$example_file" example_settings example_keys
  [[ ${#example_keys[@]} -gt 0 ]] || refuse ".env.example lists no settings"
  # .env.example is the list of keys an env file may set, so it must hold no COMPOSE_* or other key
  # that Docker Compose would read as its own setting.
  local key
  for key in "${example_keys[@]}"; do
    [[ "$key" == HELEN_* ]] || refuse ".env.example sets $key; it may only set HELEN_* keys"
  done
}

# Every Compose plugin file the docker CLI could load. DOCKER_CONFIG names a folder without CLI
# plugins, so Docker only looks in compose_plugin_dirs, plus HELEN_DOCKER_COMPOSE_PLUGIN when set.
# Each plugin found there must pass check_trusted_program; for each one that is missing, the
# nearest folder above it must pass, so that no other user can add a plugin there later.
check_compose_plugins() {
  local dir path found=0
  for dir in "${compose_plugin_dirs[@]}"; do
    path="$dir/docker-compose"
    check_trusted_location "Docker Compose plugin" program "$path"
    if [[ -e "$path" ]]; then
      found=1
    fi
  done
  if [[ -n "$compose_plugin_bin" ]]; then
    check_trusted_program "Docker Compose plugin" "$compose_plugin_bin"
    found=1
  fi
  ((found)) || refuse "the Docker Compose v2 plugin ('docker compose') was not found in ${compose_plugin_dirs[*]}. Install docker-compose-plugin and rerun."
}

# The unit runs Compose with this PATH, and Docker may start helper programs found on it, so each
# folder on it must pass the same rule (or, when missing, the nearest folder above it).
check_unit_path() {
  local dir
  local -a dirs=()
  IFS=: read -r -a dirs <<<"$unit_path"
  for dir in "${dirs[@]}"; do
    check_trusted_location "unit PATH folder" folder "$dir"
  done
}

# Finds the docker CLI. When root runs it (this script as root, or the unit with
# --install-systemd), docker, every Compose plugin file it could load and, for the unit, the env
# program and the PATH folders are checked before docker runs even once. Docker then runs with
# DOCKER_CONFIG set to a folder that holds no client config and no CLI plugins (here one inside
# the private temporary folder; for the unit, see check_unit_docker_config), so neither this
# script nor the unit loads a plugin, credential helper or context from a home folder.
check_programs() {
  local found
  found="$(command -v -- "$docker_bin" 2>/dev/null)" ||
    refuse "Docker CLI '$docker_bin' was not found. Install Docker Engine (https://docs.docker.com/engine/install/) and rerun."
  docker_path="$(realpath -m -s -- "$found")"
  [[ "$docker_path" =~ $safe_path_re ]] || refuse "Docker CLI path $docker_path contains special characters"
  if [[ "$run_uid" == 0 || $install_systemd -eq 1 ]]; then
    root_runs_docker=1
  fi
  [[ $root_runs_docker -eq 1 ]] || return 0
  ensure_private_dir
  export DOCKER_CONFIG="$private_dir/docker-config"
  check_trusted_program "Docker CLI" "$docker_path"
  check_compose_plugins
  if [[ $install_systemd -eq 1 ]]; then
    check_trusted_program "env program" "$env_bin"
    check_unit_path
  fi
}

check_docker() {
  local server compose major
  if ! server="$("$docker_path" version --format '{{.Server.Version}}' 2>/dev/null)" || [[ -z "$server" ]]; then
    refuse "Docker Engine is not reachable. Start it (systemctl start docker) and run this as root or as a member of the docker group."
  fi
  if ! compose="$("$docker_path" compose version --short 2>/dev/null)" || [[ -z "$compose" ]]; then
    refuse "the Docker Compose v2 plugin ('docker compose') is missing. Install docker-compose-plugin and rerun."
  fi
  compose="${compose#v}"
  major="${compose%%.*}"
  if [[ ! "$major" =~ $uint_re ]] || ((major < 2)); then
    refuse "Docker Compose $compose is too old; version 2 or newer is required"
  fi
  say "Docker Engine $server with Docker Compose $compose"
}

# The installer runs nvidia-smi itself, as root on a server, so it gets the same walk as docker
# before it runs: the file, every folder above it and every link on the way and its target must
# belong to root (or to the user running this script, when that is not root) and must not be
# writable by group or others. This covers HELEN_NVIDIA_SMI_BIN and an nvidia-smi found on PATH,
# with or without --dry-run.
check_gpu() {
  local found smi gpus runtimes
  found="$(command -v -- "$nvidia_smi_bin" 2>/dev/null)" ||
    refuse "--profile gpu needs the NVIDIA driver, but '$nvidia_smi_bin' was not found"
  smi="$(realpath -m -s -- "$found")"
  check_trusted_program "nvidia-smi" "$smi"
  gpus="$("$smi" -L 2>/dev/null | grep -c '^GPU ' || true)"
  if [[ ! "$gpus" =~ $uint_re ]] || ((gpus < 1)); then
    refuse "--profile gpu: nvidia-smi lists no GPU on this host"
  fi
  runtimes="$("$docker_path" info --format '{{json .Runtimes}}' 2>/dev/null || true)"
  if [[ "$runtimes" != *nvidia* ]] && ! command -v -- "$nvidia_hook_bin" >/dev/null 2>&1; then
    refuse "--profile gpu needs the NVIDIA Container Toolkit. Install it, run 'nvidia-ctk runtime configure --runtime=docker', restart Docker and rerun."
  fi
  say "NVIDIA: $gpus GPU(s) and the NVIDIA Container Toolkit found"
}

resolve_install_dir() {
  [[ $install_systemd -eq 1 ]] || return 0
  if [[ -z "$install_dir" ]]; then
    if [[ "$run_uid" == 0 ]]; then
      install_dir="$root_install_dir"
    else
      install_dir="${XDG_DATA_HOME:-${HOME:?HOME is not set}/.local/share}/helen/server"
    fi
  fi
  install_dir="$(absolute_path "--install-dir" "$install_dir")"
  [[ "$install_dir" != "/" ]] || usage_error "--install-dir must not be /"
  run_dir="$install_dir"
  unit_docker_config="$install_dir/docker-config"
}

check_env_file() {
  local default_env="$script_dir/.env" env_dir env_name name
  if [[ $install_systemd -eq 1 ]]; then
    default_env="$install_dir/.env"
  fi
  env_file="$(absolute_path "--env-file" "${env_file:-$default_env}")"
  env_dir="$(dirname -- "$env_file")"
  env_name="${env_file##*/}"
  for name in "${bundle_files[@]}"; do
    if [[ "$env_name" == "$name" && ("$env_dir" == "$script_dir" || "$env_dir" == "$run_dir") ]]; then
      usage_error "--env-file must not be the bundle file $name itself"
    fi
  done
  if [[ -L "$env_file" && ! -e "$env_file" ]]; then
    refuse "$env_file is a dangling symbolic link"
  fi
  if [[ ! -e "$env_file" ]]; then
    local parent
    parent="$env_dir"
    while [[ ! -e "$parent" ]]; do
      parent="$(dirname -- "$parent")"
    done
    [[ -d "$parent" && -w "$parent" && -x "$parent" ]] ||
      refuse "cannot create $env_file: $parent is not writable by $(id -un)"
    return 0
  fi
  [[ -f "$env_file" ]] || refuse "$env_file exists and is not a regular file"
  [[ -r "$env_file" ]] || refuse "$env_file is not readable by $(id -un)"
  env_exists=1

  parse_env_file "$env_file" env_settings env_keys
  local key missing=() unset_values=() unknown=()
  # Docker Compose reads COMPOSE_* keys in the env file as its own settings (a COMPOSE_PROJECT_NAME
  # would point the stack at another project), so only the keys .env.example lists are accepted.
  for key in "${env_keys[@]}"; do
    if [[ -z "${example_settings[$key]+set}" ]]; then
      unknown+=("$key")
    fi
  done
  if [[ ${#unknown[@]} -gt 0 ]]; then
    refuse "$env_file sets keys that .env.example does not list: ${unknown[*]}. Docker Compose would read COMPOSE_* and other extra keys as its own settings, so only the keys in .env.example are accepted; remove those lines. The file was left untouched."
  fi
  for key in "${example_keys[@]}"; do
    if [[ -z "${env_settings[$key]+set}" ]]; then
      missing+=("$key")
    elif is_placeholder "${env_settings[$key]}"; then
      unset_values+=("$key")
    fi
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    printf '%s: %s lacks these settings. Add them (see .env.example; make each secret with: openssl rand -hex 32):\n' \
      "$prog" "$env_file" >&2
    printf '  %s\n' "${missing[@]}" >&2
    refuse "$env_file is incomplete; it was left untouched"
  fi
  if [[ ${#unset_values[@]} -gt 0 ]]; then
    refuse "$env_file still has empty or $placeholder values for: ${unset_values[*]}. Set them by hand; the file was left untouched."
  fi
  read_meta "$(realpath -e -- "$env_file")"
  if ((8#$meta_mode & 8#077)); then
    warn "$env_file can be read or changed by other users (mode $meta_mode); run: chmod 600 $env_file"
  fi
  local bundle_tag="${example_settings[HELEN_IMAGE_TAG]-}" env_tag="${env_settings[HELEN_IMAGE_TAG]-}"
  if [[ -n "$bundle_tag" && "$env_tag" != "$bundle_tag" ]]; then
    warn "$env_file pins HELEN_IMAGE_TAG=$env_tag but this bundle is $bundle_tag; edit it by hand to upgrade"
  fi
}

check_identity() {
  if [[ $env_exists -eq 1 ]]; then
    env_uid="${env_settings[HELEN_UID]-}"
    env_gid="${env_settings[HELEN_GID]-}"
  elif [[ "$run_uid" == 0 ]]; then
    env_uid="${example_settings[HELEN_UID]-}"
    env_gid="${example_settings[HELEN_GID]-}"
  else
    env_uid="$run_uid"
    env_gid="$run_gid"
  fi
  [[ "$env_uid" =~ $uint_re && "$env_gid" =~ $uint_re ]] || refuse "HELEN_UID and HELEN_GID must be numeric ids"
  if [[ "$env_uid" == 0 || "$env_gid" == 0 ]]; then
    refuse "HELEN_UID and HELEN_GID must not be 0; the containers run as a non-root user"
  fi
}

check_data_dir() {
  local from_env=""
  if [[ $env_exists -eq 1 ]]; then
    from_env="$(env_path_setting HELEN_DATA_DIR)"
  fi
  if [[ -n "$data_dir" ]]; then
    data_dir="$(absolute_path "--data-dir" "$data_dir")"
    if [[ -n "$from_env" && "$from_env" != "$data_dir" ]]; then
      refuse "--data-dir $data_dir differs from HELEN_DATA_DIR=$from_env in $env_file; the env file is never edited"
    fi
  elif [[ -n "$from_env" ]]; then
    data_dir="$from_env"
  elif [[ "$run_uid" == 0 ]]; then
    data_dir="$root_data_dir"
  else
    data_dir="$(absolute_path "--data-dir" "${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/helen/server")"
  fi
  [[ "$data_dir" != "/" ]] || refuse "the data dir must not be /"

  # Docker bind-mounts these folders as root, so a link anywhere in the path could hand a container
  # some other part of the host.
  refuse_links "data dir" "$data_dir"
  if [[ -e "$data_dir" ]]; then
    [[ -d "$data_dir" ]] || refuse "data dir $data_dir exists and is not a folder"
    [[ -w "$data_dir" && -x "$data_dir" ]] ||
      refuse "data dir $data_dir is not writable by $(id -un); run as root or choose another --data-dir"
    read_meta "$data_dir"
    if ((8#$meta_mode & 8#002)); then
      refuse "data dir $data_dir is writable by every user; run: chmod o-w $data_dir"
    fi
  else
    local parent
    parent="$(dirname -- "$data_dir")"
    while [[ ! -e "$parent" ]]; do
      parent="$(dirname -- "$parent")"
    done
    [[ -d "$parent" && -w "$parent" && -x "$parent" ]] ||
      refuse "cannot create data dir $data_dir: $parent is not writable by $(id -un); run as root or choose another --data-dir"
  fi

  local sub path missing=0
  for sub in "${service_dirs[@]}"; do
    path="$data_dir/$sub"
    if [[ -L "$path" ]]; then
      refuse "data folder $path is a symbolic link; each service needs a real folder under $data_dir"
    fi
    if [[ ! -e "$path" ]]; then
      missing=$((missing + 1))
      continue
    fi
    [[ -d "$path" ]] || refuse "data folder $path exists and is not a folder"
    read_meta "$path"
    if [[ "$meta_uid" != "$env_uid" || "$meta_gid" != "$env_gid" ]]; then
      refuse "data folder $path belongs to $meta_uid:$meta_gid, but the containers run as $env_uid:$env_gid (HELEN_UID:HELEN_GID); fix it with: chown -R $env_uid:$env_gid $path"
    fi
    if (((8#$meta_mode & 8#700) != 8#700)); then
      refuse "data folder $path has mode $meta_mode, so its owner cannot read and write it; run: chmod u+rwx $path"
    fi
    if ((8#$meta_mode & 8#002)); then
      refuse "data folder $path is writable by every user; run: chmod o-w $path"
    fi
  done
  if ((missing > 0)) && [[ "$run_uid" != 0 ]] && [[ "$env_uid" != "$run_uid" || "$env_gid" != "$run_gid" ]]; then
    refuse "the containers run as $env_uid:$env_gid (HELEN_UID:HELEN_GID) but this installer runs as $run_uid:$run_gid and cannot give new data folders to another user; run it as root, or set HELEN_UID and HELEN_GID to your own ids"
  fi
}

# mnemonic-git-hub reads authorized_keys from HELEN_SSH_AUTH_DIR through a read-only mount. Root
# edits that file, so the folder must not be one the containers can write (anything in or around
# the data dir), and it and every folder above it must belong to root and not be writable by group
# or others; otherwise the container user could swap in a link and turn root's next edit against
# another file.
check_ssh_dir() {
  local from_env="" keys
  if [[ $env_exists -eq 1 ]]; then
    from_env="$(env_path_setting HELEN_SSH_AUTH_DIR)"
  fi
  if [[ -n "$ssh_dir" ]]; then
    ssh_dir="$(absolute_path "--ssh-auth-dir" "$ssh_dir")"
    if [[ -n "$from_env" && "$from_env" != "$ssh_dir" ]]; then
      refuse "--ssh-auth-dir $ssh_dir differs from HELEN_SSH_AUTH_DIR=$from_env in $env_file; the env file is never edited"
    fi
  elif [[ -n "$from_env" ]]; then
    ssh_dir="$from_env"
  elif [[ "$run_uid" == 0 ]]; then
    ssh_dir="$root_ssh_dir"
  else
    ssh_dir="$(absolute_path "--ssh-auth-dir" "${XDG_CONFIG_HOME:-${HOME:?HOME is not set}/.config}/helen/ssh")"
  fi
  [[ "$ssh_dir" != / ]] ||
    refuse "the SSH key folder must not be /, because mnemonic-git-hub would mount the whole host; choose another --ssh-auth-dir"
  if path_within "$ssh_dir" "$data_dir" || path_within "$data_dir" "$ssh_dir"; then
    refuse "the SSH key folder $ssh_dir must be outside the data dir $data_dir and must not contain it, because the containers can write there; choose another --ssh-auth-dir"
  fi
  check_trusted_path "SSH key folder" "$ssh_dir"
  if [[ ! -e "$ssh_dir" ]]; then
    local parent
    parent="$(dirname -- "$ssh_dir")"
    while [[ ! -e "$parent" ]]; do
      parent="$(dirname -- "$parent")"
    done
    [[ -d "$parent" && -w "$parent" && -x "$parent" ]] ||
      refuse "cannot create the SSH key folder $ssh_dir: $parent is not writable by $(id -un); run as root or choose another --ssh-auth-dir"
    return 0
  fi
  [[ -d "$ssh_dir" ]] || refuse "SSH key folder $ssh_dir exists and is not a folder"
  keys="$ssh_dir/$ssh_keys_name"
  if [[ -e "$keys" || -L "$keys" ]]; then
    check_kept_file "SSH key file" "$keys"
  else
    [[ -w "$ssh_dir" && -x "$ssh_dir" ]] ||
      refuse "cannot create $keys: $ssh_dir is not writable by $(id -un); run as root"
  fi
}

check_install_dir() {
  [[ $install_systemd -eq 1 ]] || return 0
  local name path
  # Same rule as the data dir: a link anywhere in the path could point the root unit at a folder
  # someone else controls. Checked before the folder test so a link is named as a link.
  refuse_links "install dir" "$install_dir"
  if [[ -e "$install_dir" ]]; then
    [[ -d "$install_dir" ]] || refuse "install dir $install_dir exists and is not a folder"
    [[ -w "$install_dir" && -x "$install_dir" ]] ||
      refuse "install dir $install_dir is not writable by $(id -un); run as root or choose another --install-dir"
    for name in "${bundle_files[@]}"; do
      path="$install_dir/$name"
      if [[ -L "$path" || (-e "$path" && ! -f "$path") ]]; then
        refuse "$path exists and is not a regular file; remove it and rerun"
      fi
    done
  else
    local parent
    parent="$(dirname -- "$install_dir")"
    while [[ ! -e "$parent" ]]; do
      parent="$(dirname -- "$parent")"
    done
    [[ -d "$parent" && -w "$parent" && -x "$parent" ]] ||
      refuse "cannot create install dir $install_dir: $parent is not writable by $(id -un); run as root or choose another --install-dir"
  fi
}

render_unit() {
  local start
  start="$env_bin -i PATH=$unit_path DOCKER_CONFIG=$unit_docker_config $(compose_cmd)"
  unit_text="# Generated by install-helen-server.sh for profile '$profile'. Customise it with
# \"systemctl edit $unit_name\" rather than editing this file.
[Unit]
Description=Helen Server (Docker Compose, profile $profile)
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$install_dir
# Settings come only from the env file. Docker Compose would let HELEN_* and COMPOSE_* variables
# override it, so it starts with an empty environment (env -i), a fixed PATH, a Docker client
# config folder without plugins (DOCKER_CONFIG) and a fixed project name.
ExecStart=$start up -d --remove-orphans
ExecStop=$start down
TimeoutStartSec=15min

[Install]
WantedBy=multi-user.target
"
}

check_systemd() {
  [[ $install_systemd -eq 1 ]] || return 0
  if [[ -z "$systemd_dir" ]]; then
    systemd_dir="$system_unit_dir"
    command -v systemctl >/dev/null 2>&1 ||
      refuse "--install-systemd: systemctl was not found; this host does not run systemd"
  else
    systemd_dir="$(absolute_path "--systemd-dir" "$systemd_dir")"
  fi
  [[ "$systemd_dir" != / ]] || usage_error "--systemd-dir must not be /"
  [[ -d "$systemd_dir" ]] || refuse "unit folder $systemd_dir does not exist"
  [[ -w "$systemd_dir" && -x "$systemd_dir" ]] || refuse "unit folder $systemd_dir is not writable by $(id -un); run as root"
  unit_file="$systemd_dir/$unit_name"
  render_unit
  ensure_private_dir
  unit_staged="$private_dir/$unit_name"
  printf '%s' "$unit_text" >"$unit_staged"
  if [[ -e "$unit_file" || -L "$unit_file" ]]; then
    [[ -f "$unit_file" && ! -L "$unit_file" ]] || refuse "$unit_file exists and is not a regular file"
    if cmp -s -- "$unit_staged" "$unit_file"; then
      unit_state="unchanged"
    else
      refuse "$unit_file already exists with other content; remove it first, or use 'systemctl edit $unit_name' for local changes"
    fi
  else
    unit_state="new"
  fi
}

# The unit runs Docker with DOCKER_CONFIG set to this folder, which the installer never creates.
# Only root (or the user running this script) may be able to create it, and when it exists it must
# not hold a client config or CLI plugins, so the unit never loads a plugin, credential helper or
# context that someone put there.
check_unit_docker_config() {
  local name
  check_trusted_path "Docker config folder" "$unit_docker_config"
  [[ -e "$unit_docker_config" ]] || return 0
  [[ -d "$unit_docker_config" ]] || refuse "Docker config folder: $unit_docker_config exists and is not a folder"
  for name in config.json cli-plugins; do
    if [[ -e "$unit_docker_config/$name" || -L "$unit_docker_config/$name" ]]; then
      refuse "Docker config folder: $unit_docker_config/$name exists, but the unit runs Docker without a client config or CLI plugins of its own; remove it and rerun"
    fi
  done
}

check_trust() {
  [[ $install_systemd -eq 1 ]] || return 0
  local name
  check_trusted_path "install dir" "$install_dir"
  check_trusted_path "env file" "$env_file"
  check_trusted_path "data dir" "$data_dir"
  check_trusted_path "unit folder" "$systemd_dir"
  check_unit_docker_config
  # The bundle files and the unit are kept or replaced in install_bundle and install_unit, which
  # check each kept file at the moment they keep it. Only a bundle that already runs from the
  # install dir is used in place, so its files are checked here as well, before anything is written.
  if [[ "$install_dir" == "$script_dir" ]]; then
    for name in "${bundle_files[@]}"; do
      if [[ -e "$install_dir/$name" || -L "$install_dir/$name" ]]; then
        check_kept_file "install dir" "$install_dir/$name"
      fi
    done
  fi
}

# The settings docker compose validates: the existing env file, or the new one built in a private
# temporary folder that is removed when the script exits (dry run included).
prepare_settings() {
  if [[ $env_exists -eq 1 ]]; then
    settings_file="$env_file"
    return 0
  fi
  ensure_private_dir
  settings_file="$private_dir/new-settings.env"
  local line key value secret
  local kv_re='^([A-Z][A-Z0-9_]*)=(.*)$'
  : >"$settings_file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" =~ $kv_re ]]; then
      key="${BASH_REMATCH[1]}"
      value="${BASH_REMATCH[2]}"
      case "$key" in
        HELEN_DATA_DIR) value="$data_dir" ;;
        HELEN_SSH_AUTH_DIR) value="$ssh_dir" ;;
        HELEN_UID) value="$env_uid" ;;
        HELEN_GID) value="$env_gid" ;;
        *)
          if is_placeholder "$value"; then
            [[ "$key" =~ $secret_key_re ]] || refuse ".env.example leaves $key empty, but the installer only fills in secrets"
            secret="$(generate_secret)"
            [[ "$secret" =~ $hex64_re ]] || refuse "could not read a random secret from /dev/urandom"
            value="$secret"
            generated_count=$((generated_count + 1))
          fi
          ;;
      esac
      line="$key=$value"
    fi
    printf '%s\n' "$line" >>"$settings_file" || refuse "could not write the new settings to a temporary file"
  done <"$example_file"
}

validate_compose() {
  if ! "$docker_path" compose --project-name "$compose_project" --env-file "$settings_file" -f "$compose_file" \
    "${profile_args[@]}" config --quiet; then
    refuse "docker compose rejected the configuration (see the messages above)"
  fi
  say "docker compose config passed for profile $profile"
}

check_images() {
  local listing image
  if ! listing="$("$docker_path" compose --project-name "$compose_project" --env-file "$settings_file" \
    -f "$compose_file" "${profile_args[@]}" config --images 2>/dev/null)"; then
    image_state="unknown"
    return 0
  fi
  while IFS= read -r image; do
    if [[ -n "$image" ]]; then
      profile_images+=("$image")
    fi
  done <<<"$listing"
  if [[ ${#profile_images[@]} -eq 0 ]]; then
    image_state="unknown"
    return 0
  fi
  for image in "${profile_images[@]}"; do
    if ! "$docker_path" image inspect --format '{{.Id}}' "$image" >/dev/null 2>&1; then
      missing_images+=("$image")
    fi
  done
  if [[ ${#missing_images[@]} -eq 0 ]]; then
    image_state="present"
  else
    image_state="missing"
  fi
}

report_images() {
  case "$image_state" in
    present)
      say "images: all ${#profile_images[@]} image(s) for profile $profile are on this host"
      ;;
    missing)
      warn "${#missing_images[@]} of ${#profile_images[@]} image(s) for profile $profile are not on this host yet:"
      printf '  %s\n' "${missing_images[@]}" >&2
      warn "build them from the Helen sources or load an image archive with: docker load -i FILE; or set HELEN_IMAGE_PREFIX in $env_file to a registry that holds them and run: $(env_prefix)$(compose_cmd) pull"
      ;;
    *)
      warn "could not list the images for profile $profile; check them with: $(env_prefix)$(compose_cmd) config --images"
      ;;
  esac
}

# --- Actions ---------------------------------------------------------------------------------------

publish_env() {
  local dir
  dir="$(dirname -- "$env_file")"
  if [[ ! -d "$dir" ]]; then
    mkdir -p -- "$dir"
  fi
  publish_new_file "$settings_file" "$env_file" 600
  say "created $env_file (mode 600) with $generated_count new secret(s)"
}

create_data_dirs() {
  local sub path
  if [[ ! -d "$data_dir" ]]; then
    mkdir -p -- "$data_dir"
    chmod 750 -- "$data_dir"
  fi
  for sub in "${service_dirs[@]}"; do
    path="$data_dir/$sub"
    if [[ -L "$path" ]]; then
      refuse "data folder $path became a symbolic link while the installer was running"
    fi
    if [[ -d "$path" ]]; then
      say "kept $path"
      continue
    fi
    mkdir -- "$path"
    chmod 750 -- "$path"
    if [[ "$run_uid" == 0 ]]; then
      chown "$env_uid:$env_gid" -- "$path"
    fi
    read_meta "$path"
    if [[ "$meta_uid" != "$env_uid" || "$meta_gid" != "$env_gid" ]]; then
      refuse "created $path, but it belongs to $meta_uid:$meta_gid instead of $env_uid:$env_gid; fix it with: chown $env_uid:$env_gid $path"
    fi
    say "created $path"
  done
}

# The SSH key folder belongs to the user running this script (root on a server) with mode 755, and
# authorized_keys starts empty with mode 644: the container user can read the keys but never change
# them. An existing authorized_keys is never replaced.
create_ssh_dir() {
  local keys="$ssh_dir/$ssh_keys_name" empty
  if [[ ! -d "$ssh_dir" ]]; then
    mkdir -p -- "$ssh_dir"
    chmod 755 -- "$ssh_dir"
    say "created $ssh_dir (mode 755)"
  fi
  if [[ -e "$keys" ]]; then
    say "kept $keys"
    return 0
  fi
  ensure_private_dir
  empty="$private_dir/$ssh_keys_name"
  : >"$empty"
  publish_new_file "$empty" "$keys" 644
  say "created $keys (mode 644, empty); add one public key per line"
}

# The one keep decision for a bundle file: the copy in the install dir is kept only when, checked
# right now, it is a regular file root can trust and its bytes match. The trust check runs first:
# once it passes, only root can change the file, so the bytes compared are the bytes kept.
bundle_file_can_be_kept() {
  kept_file_is_trusted "$2" && cmp -s -- "$1" "$2"
}

# The install dir holds the bundle the unit runs. Each file is kept (see bundle_file_can_be_kept)
# or staged next to its target and renamed over it in one step; the env file there is never touched.
install_bundle() {
  local name src dest mode
  if [[ "$install_dir" == "$script_dir" ]]; then
    for name in "${bundle_files[@]}"; do
      if [[ -e "$install_dir/$name" || -L "$install_dir/$name" ]]; then
        check_kept_file "install dir" "$install_dir/$name"
      fi
    done
    say "the bundle already runs from $install_dir"
    return 0
  fi
  if [[ ! -d "$install_dir" ]]; then
    mkdir -p -- "$install_dir"
  fi
  for name in "${bundle_files[@]}"; do
    src="$script_dir/$name"
    dest="$install_dir/$name"
    if [[ ! -f "$src" ]]; then
      continue
    fi
    if bundle_file_can_be_kept "$src" "$dest"; then
      say "kept $dest"
      continue
    fi
    mode=644
    if [[ "$name" == *.sh ]]; then
      mode=755
    fi
    replace_file "$src" "$dest" "$mode"
    say "installed $dest"
  done
}

# A unit that matched in check_systemd is checked again here, in the same step that keeps it: it
# must still match and be a regular file root can trust. A matching unit that root cannot trust is
# replaced by a staged copy; a unit that changed since check_systemd is left alone and refused.
install_unit() {
  if [[ "$unit_state" == new ]]; then
    publish_new_file "$unit_staged" "$unit_file" 644
    say "wrote $unit_file"
  elif [[ -L "$unit_file" || ! -f "$unit_file" ]] || ! cmp -s -- "$unit_staged" "$unit_file"; then
    refuse "$unit_file changed while the installer was running; it was left untouched"
  elif kept_file_is_trusted "$unit_file" && cmp -s -- "$unit_staged" "$unit_file"; then
    say "kept $unit_file (already up to date)"
  else
    replace_file "$unit_staged" "$unit_file" 644
    say "replaced $unit_file: it matched, but its owner or mode let someone other than root change it"
  fi
  if [[ "$systemd_dir" == "$system_unit_dir" ]]; then
    systemctl daemon-reload
    systemctl enable "$unit_name"
    say "enabled $unit_name"
  else
    say "systemctl was not run because --systemd-dir is not $system_unit_dir"
  fi
}

print_dry_run() {
  local sub name
  say "dry run: nothing was written"
  if [[ $env_exists -eq 1 ]]; then
    say "would keep $env_file unchanged"
  else
    say "would create $env_file (mode 600) from .env.example with $generated_count fresh random secret(s)"
  fi
  for sub in "${service_dirs[@]}"; do
    if [[ -d "$data_dir/$sub" ]]; then
      say "would keep $data_dir/$sub"
    else
      say "would create $data_dir/$sub (mode 750, uid $env_uid, gid $env_gid)"
    fi
  done
  if [[ -d "$ssh_dir" ]]; then
    say "would keep $ssh_dir"
  else
    say "would create $ssh_dir (mode 755)"
  fi
  if [[ -e "$ssh_dir/$ssh_keys_name" ]]; then
    say "would keep $ssh_dir/$ssh_keys_name"
  else
    say "would create $ssh_dir/$ssh_keys_name (mode 644, empty)"
  fi
  if [[ $install_systemd -eq 1 ]]; then
    if [[ "$install_dir" == "$script_dir" ]]; then
      say "would run the stack from $install_dir, where the bundle already is"
    else
      for name in "${bundle_files[@]}"; do
        if [[ ! -f "$script_dir/$name" ]]; then
          continue
        fi
        if bundle_file_can_be_kept "$script_dir/$name" "$install_dir/$name"; then
          say "would keep $install_dir/$name"
        else
          say "would install $install_dir/$name"
        fi
      done
    fi
    if [[ "$unit_state" == unchanged ]] && kept_file_is_trusted "$unit_file"; then
      say "would keep $unit_file (already up to date)"
    elif [[ "$unit_state" == unchanged ]]; then
      say "would replace $unit_file: it matches, but its owner or mode lets someone other than root change it"
    else
      say "would write $unit_file:"
      printf '%s' "$unit_text" | sed 's/^/    /'
    fi
    if [[ "$systemd_dir" == "$system_unit_dir" ]]; then
      say "would run: systemctl daemon-reload && systemctl enable $unit_name"
    fi
  fi
}

print_outcome() {
  case "$image_state" in
    present) say "ready: profile $profile, settings $env_file, data $data_dir" ;;
    missing) say "prepared, images missing: profile $profile, settings $env_file, data $data_dir; put the images listed above on this host before you start the stack" ;;
    *) say "prepared: profile $profile, settings $env_file, data $data_dir; the images were not checked" ;;
  esac
  if [[ $install_systemd -eq 1 && "$systemd_dir" == "$system_unit_dir" ]]; then
    say "start the stack with: systemctl start $unit_name"
  else
    say "start the stack with: $(env_prefix)$(compose_cmd) up -d"
  fi
}

main() {
  parse_args "$@"
  clear_inherited_env
  check_tools
  check_temp_parent
  check_bundle
  resolve_install_dir
  # Nothing above runs docker. check_programs establishes trust in docker and its Compose plugin
  # before check_docker runs either of them for the first time.
  check_programs
  check_docker
  if [[ "$profile" == gpu ]]; then
    check_gpu
  fi
  check_env_file
  check_identity
  check_data_dir
  check_ssh_dir
  check_install_dir
  check_systemd
  check_trust
  prepare_settings
  validate_compose
  check_images

  if [[ $dry_run -eq 1 ]]; then
    print_dry_run
    report_images
    return 0
  fi

  if [[ $env_exists -eq 1 ]]; then
    say "kept $env_file (existing settings are never changed)"
  else
    publish_env
  fi
  create_data_dirs
  create_ssh_dir
  if [[ $install_systemd -eq 1 ]]; then
    install_bundle
    install_unit
  fi
  report_images
  print_outcome
}

main "$@"
