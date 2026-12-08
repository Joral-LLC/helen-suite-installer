#!/usr/bin/env bash
# install-helen-server.sh - prepare a Linux host for the Helen Server (Wave 3) Docker Compose stack.
#
# What it does, in order. Every check runs before the first file is written:
#   1. Preflight: Docker Engine is reachable, "docker compose" is version 2 or newer, and for
#      --profile gpu the NVIDIA driver lists a GPU and the NVIDIA Container Toolkit is installed.
#   2. Settings: a missing .env is created from .env.example (mode 600) with a fresh random value
#      for every CHANGE_ME secret. An existing .env is never overwritten or edited; it is only
#      checked for missing keys and leftover placeholders.
#   3. Data: one folder per named volume is created under the data dir (mode 750, owned by
#      HELEN_UID:HELEN_GID when run as root).
#   4. "docker compose config" validates the stack with the chosen profile.
#   5. With --install-systemd, helen-server.service is written (and enabled when it goes to the
#      system unit folder). The stack itself is not started; the last lines print how to start it.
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
readonly placeholder="CHANGE_ME"
# Paths end up in .env, in systemd unit lines and in printed commands, so only plain characters
# are accepted (no spaces, quotes, "$", "%" or "#").
readonly safe_path_re='^/[A-Za-z0-9._/@+~-]*$'
readonly uint_re='^[0-9]+$'
readonly secret_key_re='_(TOKEN|SECRET)$'
readonly hex64_re='^[0-9a-f]{64}$'
readonly core_dirs=(web-portal mcp-gateway mnemonic-git update-feed)
readonly gpu_dirs=(ollama-models gpu-switchboard render-daemon)

profile="core"
env_file=""
data_dir=""
systemd_dir=""
install_systemd=0
dry_run=0

docker_bin="${HELEN_DOCKER_BIN:-docker}"
nvidia_smi_bin="${HELEN_NVIDIA_SMI_BIN:-nvidia-smi}"
nvidia_hook_bin="${HELEN_NVIDIA_HOOK_BIN:-nvidia-container-runtime-hook}"

script_dir=""
compose_file=""
example_file=""
docker_path=""
env_exists=0
run_uid=""
env_uid=""
env_gid=""
unit_file=""
unit_text=""
unit_state=""
profile_args=()
example_keys=()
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
  [[ ${#cleanup_paths[@]} -gt 0 ]] || return 0
  for path in "${cleanup_paths[@]}"; do
    rm -f -- "$path"
  done
}
trap cleanup EXIT

show_help() {
  cat <<'EOF'
Usage: install-helen-server.sh [options]

Prepare this Linux host to run the Helen Server Docker Compose stack in this folder.

Options:
  --profile core|gpu     Services to prepare. core (default) is the CPU-only stack: web-portal,
                         mcp-gateway, mnemonic-git-hub and update-feed. gpu adds ollama-router,
                         gpu-switchboard and render-daemon and needs an NVIDIA GPU.
  --env-file PATH        Settings file to use or create (default: .env next to this script).
                         An existing file is never overwritten or edited.
  --data-dir PATH        Folder for persistent data (default: /var/lib/helen/server as root,
                         otherwise ${XDG_STATE_HOME:-$HOME/.local/state}/helen/server). Must
                         match HELEN_DATA_DIR when the env file already exists.
  --install-systemd      Write helen-server.service so the stack starts at boot. With the
                         default unit folder it also runs systemctl daemon-reload and enable.
  --systemd-dir PATH     Unit folder for --install-systemd (default: /etc/systemd/system).
                         With any other folder the unit is written but systemctl is not run.
  --dry-run              Run every check and print what would change; write nothing.
  -h, --help             Show this help.

Installer-only environment overrides: HELEN_DOCKER_BIN (docker CLI), HELEN_NVIDIA_SMI_BIN
(nvidia-smi), HELEN_NVIDIA_HOOK_BIN (nvidia-container-runtime-hook).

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
      --systemd-dir) need_value "$@"; systemd_dir="$2"; shift 2 ;;
      --systemd-dir=*) systemd_dir="${1#*=}"; shift ;;
      --install-systemd) install_systemd=1; shift ;;
      --dry-run) dry_run=1; shift ;;
      -h | --help) show_help; exit 0 ;;
      *) usage_error "unknown argument: $1" ;;
    esac
  done
  case "$profile" in
    core) profile_args=(--profile core) ;;
    gpu) profile_args=(--profile core --profile gpu) ;;
    *) usage_error "--profile must be core or gpu, not '$profile'" ;;
  esac
  if [[ -n "$systemd_dir" && $install_systemd -eq 0 ]]; then
    usage_error "--systemd-dir only applies together with --install-systemd"
  fi
  if [[ "$env_file" == *=* || "$data_dir" == *=* || "$systemd_dir" == *=* ]]; then
    usage_error "paths must not contain '='"
  fi
  return 0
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

# Value of the last KEY= line in an env file, with one pair of surrounding quotes removed.
# Returns 1 when the key is absent.
env_value() {
  local file="$1" key="$2" line value="" found=1
  local dq='^"(.*)"$' sq="^'(.*)'\$"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" == "$key="* ]]; then
      value="${line#*=}"
      found=0
    fi
  done <"$file"
  [[ $found -eq 0 ]] || return 1
  if [[ "$value" =~ $dq || "$value" =~ $sq ]]; then
    value="${BASH_REMATCH[1]}"
  fi
  printf '%s' "$value"
}

is_placeholder() {
  [[ -z "$1" || "$1" == "$placeholder"* ]]
}

generate_secret() {
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

compose_cmd() {
  printf '%s compose --env-file %s -f %s %s' "$docker_path" "$env_file" "$compose_file" "${profile_args[*]}"
}

# --- Preflight -------------------------------------------------------------------------------------

check_tools() {
  local tool
  for tool in realpath od tr id mkdir chmod chown cat find stat dirname grep sed; do
    command -v "$tool" >/dev/null 2>&1 || refuse "the required tool '$tool' was not found on PATH"
  done
  [[ -r /dev/urandom ]] || refuse "/dev/urandom is not readable, so no secrets can be generated"
  run_uid="$(id -u)"
}

check_bundle() {
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  [[ "$script_dir" =~ $safe_path_re ]] ||
    refuse "the bundle folder $script_dir contains spaces or special characters; move it to a plain path"
  compose_file="$script_dir/docker-compose.yml"
  example_file="$script_dir/.env.example"
  [[ -f "$compose_file" && -r "$compose_file" ]] || refuse "docker-compose.yml is missing next to this script"
  [[ -f "$example_file" && -r "$example_file" ]] || refuse ".env.example is missing next to this script"
  local line key_re='^([A-Z][A-Z0-9_]*)='
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" =~ $key_re ]]; then
      example_keys+=("${BASH_REMATCH[1]}")
    fi
  done <"$example_file"
  [[ ${#example_keys[@]} -gt 0 ]] || refuse ".env.example lists no settings"
}

check_docker() {
  local found server compose major
  found="$(command -v -- "$docker_bin" 2>/dev/null)" ||
    refuse "Docker CLI '$docker_bin' was not found. Install Docker Engine (https://docs.docker.com/engine/install/) and rerun."
  docker_path="$(realpath -m -s -- "$found")"
  [[ "$docker_path" =~ $safe_path_re ]] || refuse "Docker CLI path $docker_path contains special characters"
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

check_gpu() {
  local smi gpus runtimes
  smi="$(command -v -- "$nvidia_smi_bin" 2>/dev/null)" ||
    refuse "--profile gpu needs the NVIDIA driver, but '$nvidia_smi_bin' was not found"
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

check_env_file() {
  local default_env="$script_dir/.env"
  env_file="$(absolute_path "--env-file" "${env_file:-$default_env}")"
  [[ "$env_file" != "$example_file" ]] || usage_error "--env-file must not be .env.example itself"
  if [[ -L "$env_file" && ! -e "$env_file" ]]; then
    refuse "$env_file is a dangling symbolic link"
  fi
  if [[ ! -e "$env_file" ]]; then
    local parent
    parent="$(dirname -- "$env_file")"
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

  local key value missing=() unset_values=()
  for key in "${example_keys[@]}"; do
    if ! value="$(env_value "$env_file" "$key")"; then
      missing+=("$key")
    elif is_placeholder "$value"; then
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
  if [[ -n "$(find "$env_file" -maxdepth 0 -perm /077 2>/dev/null)" ]]; then
    warn "$env_file is readable by other users; run: chmod 600 $env_file"
  fi
  local bundle_tag env_tag
  bundle_tag="$(env_value "$example_file" HELEN_IMAGE_TAG || true)"
  env_tag="$(env_value "$env_file" HELEN_IMAGE_TAG)"
  if [[ -n "$bundle_tag" && "$env_tag" != "$bundle_tag" ]]; then
    warn "$env_file pins HELEN_IMAGE_TAG=$env_tag but this bundle is $bundle_tag; edit it by hand to upgrade"
  fi
}

check_identity() {
  if [[ $env_exists -eq 1 ]]; then
    env_uid="$(env_value "$env_file" HELEN_UID)"
    env_gid="$(env_value "$env_file" HELEN_GID)"
  elif [[ "$run_uid" == 0 ]]; then
    env_uid="$(env_value "$example_file" HELEN_UID)"
    env_gid="$(env_value "$example_file" HELEN_GID)"
  else
    env_uid="$run_uid"
    env_gid="$(id -g)"
  fi
  [[ "$env_uid" =~ $uint_re && "$env_gid" =~ $uint_re ]] || refuse "HELEN_UID and HELEN_GID must be numeric ids"
  if [[ "$env_uid" == 0 || "$env_gid" == 0 ]]; then
    refuse "HELEN_UID and HELEN_GID must not be 0; the containers run as a non-root user"
  fi
}

check_data_dir() {
  local from_env=""
  if [[ $env_exists -eq 1 ]]; then
    from_env="$(env_value "$env_file" HELEN_DATA_DIR)"
    [[ "$from_env" =~ $safe_path_re ]] ||
      refuse "HELEN_DATA_DIR in $env_file must be an absolute plain path, not '$from_env'"
  fi
  if [[ -n "$data_dir" ]]; then
    data_dir="$(absolute_path "--data-dir" "$data_dir")"
    if [[ -n "$from_env" && "$from_env" != "$data_dir" ]]; then
      refuse "--data-dir $data_dir differs from HELEN_DATA_DIR=$from_env in $env_file; the env file is never edited"
    fi
  elif [[ -n "$from_env" ]]; then
    data_dir="$from_env"
  elif [[ "$run_uid" == 0 ]]; then
    data_dir="/var/lib/helen/server"
  else
    data_dir="$(absolute_path "--data-dir" "${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/helen/server")"
  fi
  [[ "$data_dir" != "/" ]] || refuse "the data dir must not be /"

  if [[ -e "$data_dir" || -L "$data_dir" ]]; then
    [[ -d "$data_dir" ]] || refuse "data dir $data_dir exists and is not a folder"
    [[ -w "$data_dir" && -x "$data_dir" ]] ||
      refuse "data dir $data_dir is not writable by $(id -un); run as root or choose another --data-dir"
    if [[ -n "$(find "$data_dir" -maxdepth 0 -perm -0002 2>/dev/null)" ]]; then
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
}

render_unit() {
  local compose
  compose="$(compose_cmd)"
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
WorkingDirectory=$script_dir
ExecStart=$compose up -d --remove-orphans
ExecStop=$compose down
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
  [[ -d "$systemd_dir" ]] || refuse "unit folder $systemd_dir does not exist"
  [[ -w "$systemd_dir" && -x "$systemd_dir" ]] || refuse "unit folder $systemd_dir is not writable by $(id -un); run as root"
  unit_file="$systemd_dir/$unit_name"
  render_unit
  if [[ -e "$unit_file" || -L "$unit_file" ]]; then
    [[ -f "$unit_file" && ! -L "$unit_file" ]] || refuse "$unit_file exists and is not a regular file"
    if [[ "$(cat -- "$unit_file")" == "${unit_text%$'\n'}" ]]; then
      unit_state="unchanged"
    else
      refuse "$unit_file already exists with other content; remove it first, or use 'systemctl edit $unit_name' for local changes"
    fi
  else
    unit_state="new"
  fi
}

# --- Actions ---------------------------------------------------------------------------------------

create_env_file() {
  local dir tmp line key value secret generated=0
  local kv_re='^([A-Z][A-Z0-9_]*)=(.*)$'
  dir="$(dirname -- "$env_file")"
  if [[ ! -d "$dir" ]]; then
    mkdir -p -- "$dir"
  fi
  # Built in a private temporary file first, so a refusal half way never leaves a partial .env.
  tmp="$env_file.$$.tmp"
  (set -o noclobber && : >"$tmp") 2>/dev/null || refuse "cannot create the temporary file $tmp"
  cleanup_paths+=("$tmp")
  chmod 600 -- "$tmp"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" =~ $kv_re ]]; then
      key="${BASH_REMATCH[1]}"
      value="${BASH_REMATCH[2]}"
      case "$key" in
        HELEN_DATA_DIR) value="$data_dir" ;;
        HELEN_UID) value="$env_uid" ;;
        HELEN_GID) value="$env_gid" ;;
        *)
          if is_placeholder "$value"; then
            [[ "$key" =~ $secret_key_re ]] || refuse ".env.example has a placeholder for $key that the installer cannot fill"
            secret="$(generate_secret)"
            [[ "$secret" =~ $hex64_re ]] || refuse "could not read a random secret from /dev/urandom"
            value="$secret"
            generated=$((generated + 1))
          fi
          ;;
      esac
      line="$key=$value"
    fi
    printf '%s\n' "$line" >>"$tmp"
  done <"$example_file"
  # noclobber makes the final write fail if the file appeared meanwhile; it is never replaced.
  if ! (set -o noclobber && cat -- "$tmp" >"$env_file") 2>/dev/null; then
    refuse "$env_file appeared while the installer was running; it was left untouched"
  fi
  chmod 600 -- "$env_file"
  rm -f -- "$tmp"
  say "created $env_file (mode 600) with $generated new secret(s)"
}

create_data_dirs() {
  local sub path owner dirs=("${core_dirs[@]}")
  if [[ "$profile" == gpu ]]; then
    dirs+=("${gpu_dirs[@]}")
  fi
  if [[ ! -d "$data_dir" ]]; then
    mkdir -p -- "$data_dir"
    chmod 750 -- "$data_dir"
  fi
  for sub in "${dirs[@]}"; do
    path="$data_dir/$sub"
    if [[ -d "$path" ]]; then
      owner="$(stat -c %u -- "$path" 2>/dev/null || printf '?')"
      if [[ "$owner" != "$env_uid" ]]; then
        warn "$path is owned by uid $owner but the containers run as uid $env_uid; fix with: chown $env_uid:$env_gid $path"
      fi
      say "kept $path"
      continue
    fi
    mkdir -- "$path"
    chmod 750 -- "$path"
    if [[ "$run_uid" == 0 ]]; then
      chown "$env_uid:$env_gid" -- "$path"
    fi
    say "created $path"
  done
}

validate_compose() {
  if ! "$docker_path" compose --env-file "$env_file" -f "$compose_file" "${profile_args[@]}" config --quiet; then
    refuse "docker compose rejected the configuration (see the messages above)"
  fi
  say "docker compose config passed for profile $profile"
}

install_unit() {
  if [[ "$unit_state" == unchanged ]]; then
    say "kept $unit_file (already up to date)"
  else
    if ! (set -o noclobber && printf '%s' "$unit_text" >"$unit_file") 2>/dev/null; then
      refuse "$unit_file appeared while the installer was running; it was left untouched"
    fi
    chmod 644 -- "$unit_file"
    say "wrote $unit_file"
  fi
  if [[ "$systemd_dir" == "$system_unit_dir" ]]; then
    systemctl daemon-reload
    systemctl enable "$unit_name"
    say "enabled $unit_name; start it now with: systemctl start $unit_name"
  else
    say "systemctl was not run because --systemd-dir is not $system_unit_dir"
  fi
}

print_dry_run() {
  local sub dirs=("${core_dirs[@]}")
  if [[ "$profile" == gpu ]]; then
    dirs+=("${gpu_dirs[@]}")
  fi
  say "dry run: nothing was written"
  if [[ $env_exists -eq 1 ]]; then
    say "would keep $env_file unchanged"
  else
    say "would create $env_file (mode 600) from .env.example with fresh random secrets"
  fi
  for sub in "${dirs[@]}"; do
    if [[ -d "$data_dir/$sub" ]]; then
      say "would keep $data_dir/$sub"
    else
      say "would create $data_dir/$sub (mode 750, uid $env_uid, gid $env_gid)"
    fi
  done
  say "would run: $(compose_cmd) config --quiet"
  if [[ $install_systemd -eq 1 ]]; then
    if [[ "$unit_state" == unchanged ]]; then
      say "would keep $unit_file (already up to date)"
    else
      say "would write $unit_file:"
      printf '%s' "$unit_text" | sed 's/^/    /'
    fi
    if [[ "$systemd_dir" == "$system_unit_dir" ]]; then
      say "would run: systemctl daemon-reload && systemctl enable $unit_name"
    fi
  fi
}

main() {
  parse_args "$@"
  check_tools
  check_bundle
  check_docker
  if [[ "$profile" == gpu ]]; then
    check_gpu
  fi
  check_env_file
  check_identity
  check_data_dir
  check_systemd

  if [[ $dry_run -eq 1 ]]; then
    if [[ $env_exists -eq 1 ]]; then
      validate_compose
    fi
    print_dry_run
    return 0
  fi

  if [[ $env_exists -eq 1 ]]; then
    say "kept $env_file (existing settings are never changed)"
  else
    create_env_file
  fi
  create_data_dirs
  validate_compose
  if [[ $install_systemd -eq 1 ]]; then
    install_unit
  fi
  say "ready: profile $profile, settings $env_file, data $data_dir"
  say "start the stack with: $(compose_cmd) up -d"
}

main "$@"
