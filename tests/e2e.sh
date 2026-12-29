#!/usr/bin/env bash
# End-to-end integration test suite for oxssh-nix-copy-plugin.
# Uses only ephemeral stores, keys, and localhost ports (zero private data).
# Usage: tests/e2e.sh /path/to/plugin/out /path/to/oxssh/bin
set -euo pipefail

plugin_out=$(realpath "${1:?expected oxssh-nix-copy-plugin output path}")
oxbin=$(realpath "${2:?expected oxssh bin directory}")
nixbin=${NIX_BIN:-$(dirname "$(readlink -f "$(command -v nix)")")}
openssh_ssh=${OPENSSH_SSH:-$(command -v ssh2 || command -v ssh)}
openssh_sshd=${OPENSSH_SSHD:-$(command -v sshd || true)}
openssh_keygen=${OPENSSH_KEYGEN:-$(command -v ssh-keygen)}

if [[ -f "$plugin_out/lib/nix/plugins/liboxssh-nix-store.so" ]]; then
  plugin_lib="$plugin_out/lib/nix/plugins/liboxssh-nix-store.so"
elif [[ -f "$plugin_out/lib/nix/plugins/liboxssh-nix-store.dylib" ]]; then
  plugin_lib="$plugin_out/lib/nix/plugins/liboxssh-nix-store.dylib"
else
  echo "error: liboxssh-nix-store shared library not found in $plugin_out/lib/nix/plugins" >&2
  exit 1
fi
helper_bin="$plugin_out/bin/oxssh-nix-helper"

umask 077
tmp_base=${TEST_TMPBASE:-${XDG_RUNTIME_DIR:-$HOME/.cache}}
mkdir -p "$tmp_base"
dir=$(mktemp -d "$tmp_base/oxssh-nix-plugin-e2e.XXXXXXXX")
oxsshd_pid=
sshd_pid=
cleanup() {
  for p in "$oxsshd_pid" "$sshd_pid"; do
    if [[ -n "$p" ]]; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  if [[ ${KEEP_TMP:-0} == 1 ]]; then
    echo "Kept test artifacts in $dir" >&2
  else
    chmod -R u+w "$dir" 2>/dev/null || true
    find "$dir" -delete 2>/dev/null || true
  fi
}
trap cleanup EXIT

mkdir -p "$dir/bin-ox" "$dir/bin-openssh" "$dir/bin-sidebyside" "$dir/bin-remote-helper" "$dir/bin-remote-stock" "$dir/data" "$dir/sessions" "$dir/home/.config" "$dir/home/.local/state" "$dir/cache"
export HOME="$dir/home"
export XDG_CACHE_HOME="$dir/cache"
export XDG_CONFIG_HOME="$dir/home/.config"
export XDG_STATE_HOME="$dir/home/.local/state"
export NIX_USER_CONF_FILES=""

toml_escape() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  printf '%s' "$s"
}

write_oxsshd_config() {
  local cfg_path=$1
  local listen_addrs_toml=$2
  local host_key=$3
  local remote_path=$4
  local permit_rich=${5:-true}
  cat > "$cfg_path" <<EOF
listen_addrs = [$listen_addrs_toml]
host_keys = ["$(toml_escape "$host_key")"]
authorized_keys_files = ["$(toml_escape "$dir/user.pub")"]
password_authentication = false
kbd_interactive_authentication = false
permit_rich_transport = $permit_rich

[set_env]
PATH = "$(toml_escape "$remote_path")"
HOME = "$(toml_escape "$dir/home")"
XDG_CONFIG_HOME = "$(toml_escape "$dir/home/.config")"
XDG_CACHE_HOME = "$(toml_escape "$dir/cache")"
XDG_STATE_HOME = "$(toml_escape "$dir/home/.local/state")"
NIX_USER_CONF_FILES = ""
EOF
}

# Local PATH variants:
# 1. bin-ox: `ssh` -> oxssh (drop-in)
ln -s "$oxbin/oxssh" "$dir/bin-ox/ssh"
# 2. bin-openssh: `ssh` -> stock OpenSSH (isolated PATH with no oxssh anywhere)
ln -s "$(realpath "$openssh_ssh")" "$dir/bin-openssh/ssh"
ln -s "$(command -v sh)" "$dir/bin-openssh/sh"
# 3. bin-sidebyside: `ssh` -> stock OpenSSH, `oxssh` -> oxssh (not replacing ssh)
ln -s "$(realpath "$openssh_ssh")" "$dir/bin-sidebyside/ssh"
ln -s "$oxbin/oxssh" "$dir/bin-sidebyside/oxssh"

# Remote helper wrappers (deterministic PATH + isolated NIX_CONFIG without mutating host)
nix_daemon_bin="$nixbin/nix-daemon"
nix_daemon_sq=${nix_daemon_bin//\'/\'\\\'\'}
{
  cat <<'EOF'
#!/bin/sh
export OXSSH_RICH=0
EOF
  printf "exec '%s' \"\$@\"\n" "$nix_daemon_sq"
} > "$dir/remote-stock-daemon"
chmod +x "$dir/remote-stock-daemon"

# Put helper wrapper + nix-daemon in bin-remote-helper so auto-dispatch finds oxssh-nix-helper
# with isolated NIX_CONFIG (avoids host /etc/nix/machines remote builders during Suite 6).
helper_bin_sq=${helper_bin//\'/\'\\\'\'}
{
  cat <<'EOF'
#!/bin/sh
export NIX_CONFIG="experimental-features = nix-command
sandbox = false
substituters =
builders ="
EOF
  printf "exec '%s' \"\$@\"\n" "$helper_bin_sq"
} > "$dir/bin-remote-helper/oxssh-nix-helper"
chmod +x "$dir/bin-remote-helper/oxssh-nix-helper"
ln -s "$nixbin/nix-daemon" "$dir/bin-remote-helper/nix-daemon"
ln -s "$nixbin/nix-daemon" "$dir/bin-remote-stock/nix-daemon"

export NIX_CONFIG="experimental-features = nix-command
sandbox = false
substituters =
builders =
plugin-files = $plugin_lib"
unset OXSSH_RICH OXSSH_RICH_FD OXSSH_APP_TRANSPORT_SOCK

"$openssh_keygen" -q -t ed25519 -N '' -f "$dir/host"
"$openssh_keygen" -q -t ed25519 -N '' -f "$dir/user"

ox_port=$((24000 + (RANDOM % 10000)))

cat > "$dir/ssh_config" <<EOF
Host ox-loop
  HostName 127.0.0.1
  Port $ox_port
  User $(id -un)
  IdentityFile "$dir/user"
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking accept-new
  UserKnownHostsFile "$dir/known_hosts"
EOF

start_oxsshd() {
  local extra_path=$1
  local permit_rich=${2:-true}
  local remote_path="$extra_path:$nixbin:$(dirname "$(command -v sh)"):/usr/bin:/bin"
  write_oxsshd_config "$dir/oxsshd.toml" "\"127.0.0.1:$ox_port\"" "$dir/host" "$remote_path" "$permit_rich"
  PATH="$extra_path:$PATH" "$oxbin/oxsshd" -D -e -f "$dir/oxsshd.toml" \
    --single-user --no-privsep --data-dir "$dir/data" --sessions-dir "$dir/sessions" \
    >"$dir/oxsshd.log" 2>&1 &
  oxsshd_pid=$!
  for _ in $(seq 1 40); do
    if timeout 5 "$oxbin/oxssh" -F "$dir/ssh_config" ox-loop true >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.15
  done
  cat "$dir/oxsshd.log" >&2
  echo "error: oxsshd failed to become ready" >&2
  exit 1
}

stop_oxsshd() {
  if [[ -n "$oxsshd_pid" ]]; then
    kill "$oxsshd_pid" 2>/dev/null || true
    wait "$oxsshd_pid" 2>/dev/null || true
    oxsshd_pid=
  fi
}

# Generate synthetic test payloads (> 8 MiB initial credit window + multi-object DAG closure)
dd if=/dev/urandom of="$dir/random.bin" bs=1M count=10 status=none
printf '%064d\n' {1..2000} > "$dir/text.txt"
paths=()
for f in random.bin text.txt; do
  paths+=("$("$nixbin/nix" --store "$dir/source" store add "$dir/$f")")
done

# Build a 3-node dependency closure (leaf -> mid -> top) to exercise non-empty DAG deps
sys=$("$nixbin/nix" eval --raw --impure --expr 'builtins.currentSystem')
dag_top=$("$nixbin/nix" --store "$dir/source" build --option sandbox false --no-link --print-out-paths --impure --expr "
  let
    leaf = derivation {
      name = \"oxssh-dag-leaf\";
      system = \"$sys\";
      builder = \"/bin/sh\";
      args = [ \"-c\" \"echo oxssh-dag-leaf-payload > \$out\" ];
    };
    mid = derivation {
      name = \"oxssh-dag-mid\";
      system = \"$sys\";
      builder = \"/bin/sh\";
      args = [ \"-c\" \"echo \${leaf} > \$out\" ];
    };
  in derivation {
    name = \"oxssh-dag-top\";
    system = \"$sys\";
    builder = \"/bin/sh\";
    args = [ \"-c\" \"echo \${mid} > \$out\" ];
  }
")
paths+=("$dag_top")

verify_store() {
  local target=$1
  for p in "${paths[@]}"; do
    cmp "$dir/source$p" "$target$p"
  done
  # Verify full transitive closure of dag_top exists and matches
  while IFS= read -r cp; do
    [[ -n "$cp" ]] || continue
    cmp "$dir/source$cp" "$target$cp"
  done < <("$nixbin/nix" --store "$dir/source" path-info -r "$dag_top")
}

run_nix() {
  local name=$1
  local path_prefix=$2
  shift 2
  if ! timeout 120 env PATH="$path_prefix:$nixbin:$PATH" NIX_SSHOPTS="-F $dir/ssh_config" \
      "$nixbin/nix" --debug "$@" >"$dir/$name.out" 2>"$dir/$name.log"; then
    echo "FAILED: $name" >&2
    tail -n 60 "$dir/$name.log" "$dir/$name.out" "$dir/oxsshd.log" 2>/dev/null >&2 || true
    exit 1
  fi
}

echo "=== 1. Plugin registration & localhost fakeSSH ==="
run_nix "localhost_ping" "$dir/bin-ox" store ping --store "oxssh://localhost?remote-store=$dir/local_ping"
echo "[PASS] localhost fakeSSH store ping"

echo "=== 2. Mode 2 auto-dispatch push & pull (oxssh-nix-helper on remote PATH) ==="
start_oxsshd "$dir/bin-remote-helper"
remote_env_out=$(timeout 10 "$oxbin/oxssh" -F "$dir/ssh_config" ox-loop env)
for expected_var in \
  "HOME=$dir/home" \
  "XDG_CONFIG_HOME=$dir/home/.config" \
  "XDG_CACHE_HOME=$dir/cache" \
  "XDG_STATE_HOME=$dir/home/.local/state" \
  "NIX_USER_CONF_FILES="; do
  if ! grep -Fxq -- "$expected_var" <<<"$remote_env_out"; then
    echo "error: remote oxsshd environment missing expected entry: $expected_var" >&2
    printf '%s\n' "$remote_env_out" >&2
    exit 1
  fi
done
remote_path_seen=$(grep -m1 '^PATH=' <<<"$remote_env_out" | cut -d= -f2-)
if [[ ":$remote_path_seen:" != *":$dir/bin-remote-helper:"* ]]; then
  echo "error: remote oxsshd PATH missing $dir/bin-remote-helper (got: $remote_path_seen)" >&2
  exit 1
fi
run_nix "mode2_push" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/mode2_dst" "${paths[@]}"
grep -q "transport=quic" "$dir/mode2_push.log"
grep -q "OxSSH rich transport accepted" "$dir/mode2_push.log"
grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/mode2_push.log"
grep -q "negotiated feature 'bulk-zstd-batch-v1'" "$dir/mode2_push.log"
verify_store "$dir/mode2_dst"
echo "[PASS] Mode 2 auto-dispatch push (strict transport=quic)"

run_nix "mode2_explicit_helper" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&remote-program=oxssh-nix-helper&remote-store=$dir/mode2_explicit_helper_dst" "${paths[@]}"
grep -q "transport=quic" "$dir/mode2_explicit_helper.log"
grep -q "OxSSH rich transport accepted" "$dir/mode2_explicit_helper.log"
grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/mode2_explicit_helper.log"
grep -q "negotiated feature 'bulk-zstd-batch-v1'" "$dir/mode2_explicit_helper.log"
verify_store "$dir/mode2_explicit_helper_dst"
echo "[PASS] Mode 2 explicit remote-program=oxssh-nix-helper push"

run_nix "mode2_udpmux" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&transport=udpmux&remote-store=$dir/mode2_udpmux_dst" "${paths[@]}"
grep -q "transport=udpmux" "$dir/mode2_udpmux.log"
grep -q "OxSSH rich transport accepted" "$dir/mode2_udpmux.log"
grep -q "negotiated feature 'bulk-zstd-batch-v1'" "$dir/mode2_udpmux.log"
verify_store "$dir/mode2_udpmux_dst"
echo "[PASS] Mode 2 explicit transport=udpmux push"

run_nix "mode2_pull" "$dir/bin-ox" copy --no-check-sigs \
  --from "oxssh://ox-loop?rich-transport=true&remote-store=$dir/mode2_dst" \
  --to "$dir/mode2_pull" "${paths[@]}"
grep -q "OxSSH rich transport accepted" "$dir/mode2_pull.log"
grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/mode2_pull.log"
grep -q "negotiated feature 'bulk-zstd-batch-v1'" "$dir/mode2_pull.log"
verify_store "$dir/mode2_pull"
echo "[PASS] Mode 2 auto-dispatch pull"

# Multi-file compressible batch push & pull (exercises zstd batch coalescing)
batch_paths=()
for idx in $(seq 1 40); do
  printf 'batch-file-%02d: %064d\n' "$idx" {1..400} > "$dir/batch_$idx.txt"
  batch_paths+=("$("$nixbin/nix" --store "$dir/source" store add "$dir/batch_$idx.txt")")
done
run_nix "mode2_batch_push" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/mode2_batch_dst" "${batch_paths[@]}"
grep -q "negotiated feature 'bulk-zstd-batch-v1'" "$dir/mode2_batch_push.log"
for bp in "${batch_paths[@]}"; do
  cmp "$dir/source$bp" "$dir/mode2_batch_dst$bp"
done
echo "[PASS] Mode 2 zstd batch 40-file push"

run_nix "mode2_single_add" "$dir/bin-ox" store add \
  --store "oxssh://ox-loop?rich-transport=true&remote-store=$dir/mode2_single" \
  "$dir/random.bin"
added_path=$(tail -n 1 "$dir/mode2_single_add.out" | tr -d '\r')
cmp "$dir/random.bin" "$dir/mode2_single$added_path"
echo "[PASS] Mode 2 single-path addToStore ($added_path)"

echo "=== 3. Mode 2 with ControlMaster (max-connections=2) ==="
run_nix "mode2_mux_push" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&max-connections=2&remote-store=$dir/mode2_mux" "${paths[@]}"
grep -q "OxSSH rich transport accepted" "$dir/mode2_mux_push.log"
grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/mode2_mux_push.log"
verify_store "$dir/mode2_mux"
echo "[PASS] Mode 2 with ControlMaster"

echo "=== 4. Side-by-side oxssh auto-discovery (ssh is OpenSSH, oxssh is also on PATH) ==="
run_nix "sidebyside_push" "$dir/bin-sidebyside" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/sidebyside_dst" "${paths[@]}"
grep -q "OxSSH rich transport accepted" "$dir/sidebyside_push.log"
grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/sidebyside_push.log"
verify_store "$dir/sidebyside_dst"
echo "[PASS] Side-by-side oxssh binary auto-discovery"

echo "=== 5. Mode 1 SPLICE push + plain pull against stock nix-daemon behind oxsshd ==="
run_nix "mode1_push" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/mode1_dst&remote-program=$dir/remote-stock-daemon" "${paths[@]}"
grep -q "OxSSH rich transport accepted" "$dir/mode1_push.log"
if grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/mode1_push.log"; then
  echo "unexpected bulk-sideband-v1 against stock nix-daemon" >&2
  exit 1
fi
verify_store "$dir/mode1_dst"
run_nix "mode1_pull" "$dir/bin-ox" copy --no-check-sigs \
  --from "oxssh://ox-loop?rich-transport=true&remote-store=$dir/mode1_dst&remote-program=$dir/remote-stock-daemon" \
  --to "$dir/mode1_pull" "${paths[@]}"
verify_store "$dir/mode1_pull"
echo "[PASS] Mode 1 SPLICE push + plain pull against stock nix-daemon"

echo "=== 6. nix build --store oxssh://... ==="
sys=$("$nixbin/nix" eval --raw --impure --expr 'builtins.currentSystem')
drv_expr="derivation { name = \"oxssh-plugin-build-test\"; system = \"$sys\"; builder = \"/bin/sh\"; args = [ \"-c\" \"echo built-over-oxssh > \$out\" ]; }"
run_nix "remote_build" "$dir/bin-ox" build --option sandbox false --no-link --print-out-paths \
  --store "oxssh://ox-loop?rich-transport=true&remote-store=$dir/build_store" \
  --impure --expr "$drv_expr"
built_path=$(tail -n 1 "$dir/remote_build.out" | tr -d '\r')
if [[ "$built_path" != /nix/store/*-oxssh-plugin-build-test ]]; then
  echo "FAILED: unexpected built_path='$built_path'" >&2
  cat "$dir/remote_build.out" >&2
  tail -n 40 "$dir/remote_build.log" >&2
  exit 1
fi
[[ "$(cat "$dir/build_store$built_path")" == "built-over-oxssh" ]]
echo "[PASS] nix build --store oxssh://... ($built_path)"

echo "=== 7. OXSSH_RICH=0 and rich-transport=false opt-out ==="
OXSSH_RICH=0 run_nix "optout_env" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?remote-store=$dir/optout_env_dst" "${paths[@]}"
if grep -q "OxSSH rich transport accepted" "$dir/optout_env.log"; then
  echo "unexpected rich transport when OXSSH_RICH=0" >&2
  exit 1
fi
verify_store "$dir/optout_env_dst"

run_nix "optout_param" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?rich-transport=false&remote-store=$dir/optout_param_dst" "${paths[@]}"
if grep -q "OxSSH rich transport accepted" "$dir/optout_param.log"; then
  echo "unexpected rich transport when rich-transport=false" >&2
  exit 1
fi
verify_store "$dir/optout_param_dst"

if timeout 30 env OXSSH_RICH=0 PATH="$dir/bin-ox:$nixbin:$PATH" NIX_SSHOPTS="-F $dir/ssh_config" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/strict_env_disabled_dst" "${paths[@]}" \
    >"$dir/strict_env_disabled.log" 2>&1; then
  echo "error: rich-transport=true unexpectedly succeeded when OXSSH_RICH=0" >&2
  exit 1
fi
grep -q "OXSSH_RICH" "$dir/strict_env_disabled.log"
echo "[PASS] OXSSH_RICH=0 and rich-transport=false fallback + strict OXSSH_RICH=0 rejection"

echo "=== 8. Local OpenSSH-only client fallback (no oxssh on PATH) ==="
if ! timeout 120 env PATH="$dir/bin-openssh:$nixbin" NIX_SSHOPTS="-F $dir/ssh_config" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://ox-loop?remote-store=$dir/local_openssh_dst" "${paths[@]}" \
    >"$dir/local_openssh_fallback.log" 2>&1; then
  echo "FAILED: local_openssh_fallback" >&2
  tail -n 60 "$dir/local_openssh_fallback.log" "$dir/oxsshd.log" 2>/dev/null >&2 || true
  exit 1
fi
if grep -q "OxSSH rich transport accepted" "$dir/local_openssh_fallback.log"; then
  echo "unexpected rich transport with OpenSSH client" >&2
  exit 1
fi
verify_store "$dir/local_openssh_dst"

if timeout 30 env PATH="$dir/bin-openssh:$nixbin" NIX_SSHOPTS="-F $dir/ssh_config" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/local_openssh_strict_dst" "${paths[@]}" \
    >"$dir/local_openssh_strict.log" 2>&1; then
  echo "error: rich-transport=true unexpectedly succeeded with OpenSSH-only client" >&2
  exit 1
fi
if timeout 30 env PATH="$dir/bin-openssh:$nixbin" NIX_SSHOPTS="-F $dir/ssh_config" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://ox-loop?transport=quic&remote-store=$dir/local_openssh_quic_dst" "${paths[@]}" \
    >"$dir/local_openssh_quic.log" 2>&1; then
  echo "error: transport=quic unexpectedly succeeded with OpenSSH-only client" >&2
  exit 1
fi
echo "[PASS] Local OpenSSH-only client graceful fallback + strict rejection"

echo "=== 9. Remote oxsshd with PermitRichTransport no (Decline fallback & strict fail) ==="
stop_oxsshd
start_oxsshd "$dir/bin-remote-helper" false

run_nix "declined_auto" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
  --to "oxssh://ox-loop?remote-store=$dir/declined_dst" "${paths[@]}"
grep -q "OxSSH declined or unavailable" "$dir/declined_auto.log"
verify_store "$dir/declined_dst"
echo "[PASS] PermitRichTransport=no auto fallback"

if timeout 30 env PATH="$dir/bin-ox:$nixbin:$PATH" NIX_SSHOPTS="-F $dir/ssh_config" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://ox-loop?rich-transport=true&remote-store=$dir/declined_strict" "${paths[@]}" \
    >"$dir/declined_strict.log" 2>&1; then
  echo "error: rich-transport=true unexpectedly succeeded when PermitRichTransport=false" >&2
  exit 1
fi
echo "[PASS] PermitRichTransport=no strict rich-transport=true fails cleanly"

stop_oxsshd

if [[ -n "$openssh_sshd" && -x "$openssh_sshd" ]]; then
  echo "=== 10. Non-OxSSH target (stock OpenSSH sshd) graceful fallback to ssh-ng ==="
  sshd_port=$((34000 + (RANDOM % 10000)))
  cat > "$dir/sshd_config" <<EOF
ListenAddress 127.0.0.1:$sshd_port
HostKey "$dir/host"
AuthorizedKeysFile "$dir/user.pub"
PidFile "$dir/sshd.pid"
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitUserEnvironment no
SetEnv "PATH=$nixbin:/usr/bin:/bin" "HOME=$dir/home" "XDG_CONFIG_HOME=$dir/home/.config" "XDG_CACHE_HOME=$dir/cache" "XDG_STATE_HOME=$dir/home/.local/state" "NIX_USER_CONF_FILES="
EOF
  "$openssh_sshd" -D -e -f "$dir/sshd_config" >"$dir/sshd.log" 2>&1 &
  sshd_pid=$!
  cat >> "$dir/ssh_config" <<EOF

Host openssh-loop
  HostName 127.0.0.1
  Port $sshd_port
  User $(id -un)
  IdentityFile "$dir/user"
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking accept-new
  UserKnownHostsFile "$dir/known_hosts"
EOF
  for _ in $(seq 1 40); do
    if timeout 5 "$oxbin/oxssh" -F "$dir/ssh_config" openssh-loop true >/dev/null 2>&1; then
      break
    fi
    sleep 0.15
  done

  run_nix "openssh_target_push" "$dir/bin-ox" copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://openssh-loop?remote-store=$dir/openssh_target_dst" "${paths[@]}"
  if grep -q "OxSSH rich transport accepted" "$dir/openssh_target_push.log"; then
    echo "unexpected rich transport against OpenSSH sshd" >&2
    exit 1
  fi
  verify_store "$dir/openssh_target_dst"

  run_nix "openssh_target_pull" "$dir/bin-ox" copy --no-check-sigs \
    --from "oxssh://openssh-loop?remote-store=$dir/openssh_target_dst" \
    --to "$dir/openssh_target_pull" "${paths[@]}"
  verify_store "$dir/openssh_target_pull"

  if timeout 20 env PATH="$dir/bin-ox:$nixbin:$PATH" NIX_SSHOPTS="-F $dir/ssh_config -oConnectTimeout=3" \
      "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
      --to "oxssh://openssh-loop?rich-transport=true&remote-store=$dir/openssh_target_strict_dst" "${paths[@]}" \
      >"$dir/openssh_target_strict.log" 2>&1; then
    echo "error: rich-transport=true unexpectedly succeeded against stock OpenSSH sshd" >&2
    exit 1
  fi
  echo "[PASS] Stock OpenSSH sshd target graceful fallback + strict rich-transport=true refusal"
else
  echo "[SKIP] stock sshd not found in PATH"
fi

echo "=== 11. Non-22 port base64-ssh-public-host-key (StrictHostKeyChecking=yes, empty known_hosts) ==="
hk_port=$((44000 + (RANDOM % 10000)))
"$openssh_keygen" -q -t ed25519 -N '' -f "$dir/host_hk"
"$openssh_keygen" -q -t ed25519 -N '' -f "$dir/host_wrong"
valid_host_key_b64=$(base64 < "$dir/host_hk.pub" | tr -d '\n')
wrong_host_key_b64=$(base64 < "$dir/host_wrong.pub" | tr -d '\n')

mkdir -p "$dir/hostkey_home/.config" "$dir/hostkey_cache" "$dir/hostkey_state" \
  "$dir/hk_probe_home/.config" "$dir/hk_data" "$dir/hk_sessions"
: > "$dir/empty_known_hosts"

cat > "$dir/ssh_config_strict" <<EOF
Host *
  IdentityFile "$dir/user"
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking yes
  GlobalKnownHostsFile /dev/null
  UserKnownHostsFile "$dir/empty_known_hosts"
EOF

printf '[127.0.0.1]:%s %s\n' "$hk_port" "$(cat "$dir/host_hk.pub")" > "$dir/hk_probe_known_hosts"
printf '[::1]:%s %s\n' "$hk_port" "$(cat "$dir/host_hk.pub")" >> "$dir/hk_probe_known_hosts"

start_oxsshd_hk() {
  local listen_addrs_toml=$1
  local remote_path="$dir/bin-remote-helper:$nixbin:$(dirname "$(command -v sh)"):/usr/bin:/bin"
  write_oxsshd_config "$dir/oxsshd_hk.toml" "$listen_addrs_toml" "$dir/host_hk" "$remote_path" true
  PATH="$dir/bin-remote-helper:$PATH" "$oxbin/oxsshd" -D -e -f "$dir/oxsshd_hk.toml" \
    --single-user --no-privsep --data-dir "$dir/hk_data" --sessions-dir "$dir/hk_sessions" \
    >"$dir/oxsshd_hk.log" 2>&1 &
  oxsshd_pid=$!
  for _ in $(seq 1 40); do
    if ! kill -0 "$oxsshd_pid" 2>/dev/null; then
      wait "$oxsshd_pid" 2>/dev/null || true
      oxsshd_pid=
      return 1
    fi
    if timeout 5 env HOME="$dir/hk_probe_home" XDG_CONFIG_HOME="$dir/hk_probe_home/.config" \
        "$oxbin/oxssh" -F /dev/null -p "$hk_port" -i "$dir/user" \
        -oIdentitiesOnly=yes -oBatchMode=yes -oStrictHostKeyChecking=yes \
        -oGlobalKnownHostsFile=/dev/null -oUserKnownHostsFile="$dir/hk_probe_known_hosts" \
        "$(id -un)@127.0.0.1" true >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.15
  done
  stop_oxsshd
  return 1
}

hk_has_ipv6=1
if ! start_oxsshd_hk "\"127.0.0.1:$hk_port\", \"[::1]:$hk_port\""; then
  hk_has_ipv6=0
  if ! start_oxsshd_hk "\"127.0.0.1:$hk_port\""; then
    cat "$dir/oxsshd_hk.log" >&2
    echo "error: oxsshd_hk failed to become ready" >&2
    exit 1
  fi
fi

run_nix_strict_hk() {
  local name=$1
  local path_prefix=$2
  shift 2
  timeout 120 env \
    HOME="$dir/hostkey_home" \
    XDG_CONFIG_HOME="$dir/hostkey_home/.config" \
    XDG_CACHE_HOME="$dir/hostkey_cache" \
    XDG_STATE_HOME="$dir/hostkey_state" \
    PATH="$path_prefix:$nixbin:$PATH" \
    NIX_SSHOPTS="-F $dir/ssh_config_strict" \
    "$nixbin/nix" --debug "$@" >"$dir/$name.out" 2>"$dir/$name.log"
}

hk_user=$(id -un)

# 11a. Without base64-ssh-public-host-key, empty known_hosts + StrictHostKeyChecking=yes MUST fail
if run_nix_strict_hk "hk_missing_key" "$dir/bin-ox" \
    copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?rich-transport=true&remote-store=$dir/hk_missing_dst" \
    "${paths[@]}"; then
  echo "error: non-22 connection unexpectedly succeeded without base64-ssh-public-host-key" >&2
  exit 1
fi
echo "[PASS] Non-22 port fails closed without host key under StrictHostKeyChecking=yes"

# 11b. Wrong base64-ssh-public-host-key MUST fail closed
if run_nix_strict_hk "hk_wrong_key" "$dir/bin-ox" \
    copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$wrong_host_key_b64&rich-transport=true&remote-store=$dir/hk_wrong_dst" \
    "${paths[@]}"; then
  echo "error: wrong base64-ssh-public-host-key unexpectedly succeeded" >&2
  exit 1
fi
echo "[PASS] Non-22 port wrong base64-ssh-public-host-key fails closed"

# 11c. Valid base64-ssh-public-host-key on non-22 IPv4 port MUST succeed (Mode 2)
if ! run_nix_strict_hk "hk_valid_v4" "$dir/bin-ox" \
    copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&rich-transport=true&remote-store=$dir/hk_v4_dst" \
    "${paths[@]}"; then
  echo "FAILED: hk_valid_v4" >&2
  tail -n 60 "$dir/hk_valid_v4.log" "$dir/hk_valid_v4.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
  exit 1
fi
grep -q "OxSSH rich transport accepted" "$dir/hk_valid_v4.log"
grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/hk_valid_v4.log"
verify_store "$dir/hk_v4_dst"
echo "[PASS] Non-22 port IPv4 base64-ssh-public-host-key with StrictHostKeyChecking=yes"

# 11d. Valid base64-ssh-public-host-key on non-22 IPv4 port with ControlMaster (max-connections=2)
if ! run_nix_strict_hk "hk_valid_v4_mux" "$dir/bin-ox" \
    copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&rich-transport=true&max-connections=2&remote-store=$dir/hk_v4_mux_dst" \
    "${paths[@]}"; then
  echo "FAILED: hk_valid_v4_mux" >&2
  tail -n 60 "$dir/hk_valid_v4_mux.log" "$dir/hk_valid_v4_mux.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
  exit 1
fi
grep -q "OxSSH rich transport accepted" "$dir/hk_valid_v4_mux.log"
verify_store "$dir/hk_v4_mux_dst"
echo "[PASS] Non-22 port IPv4 base64-ssh-public-host-key with ControlMaster"

# 11e. Valid base64-ssh-public-host-key on non-22 IPv4 port with stock OpenSSH ssh client
if ! timeout 120 env \
    HOME="$dir/hostkey_home" \
    XDG_CONFIG_HOME="$dir/hostkey_home/.config" \
    XDG_CACHE_HOME="$dir/hostkey_cache" \
    XDG_STATE_HOME="$dir/hostkey_state" \
    PATH="$dir/bin-openssh:$nixbin" \
    NIX_SSHOPTS="-F $dir/ssh_config_strict" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&remote-store=$dir/hk_openssh_dst" \
    "${paths[@]}" >"$dir/hk_openssh.out" 2>"$dir/hk_openssh.log"; then
  echo "FAILED: hk_openssh" >&2
  tail -n 60 "$dir/hk_openssh.log" "$dir/hk_openssh.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
  exit 1
fi
verify_store "$dir/hk_openssh_dst"
echo "[PASS] Non-22 port IPv4 base64-ssh-public-host-key with stock OpenSSH client"

# 11f. IPv6 loopback [::1]:<non-22> base64-ssh-public-host-key (valid + wrong key)
if [[ "$hk_has_ipv6" == 1 ]] && timeout 5 env HOME="$dir/hk_probe_home" XDG_CONFIG_HOME="$dir/hk_probe_home/.config" \
    "$oxbin/oxssh" -F /dev/null -p "$hk_port" -i "$dir/user" \
    -oIdentitiesOnly=yes -oBatchMode=yes -oStrictHostKeyChecking=yes \
    -oGlobalKnownHostsFile=/dev/null -oUserKnownHostsFile="$dir/hk_probe_known_hosts" \
    "$hk_user@::1" true >/dev/null 2>&1; then
  if ! run_nix_strict_hk "hk_valid_v6" "$dir/bin-ox" \
      copy --no-check-sigs --from "$dir/source" \
      --to "oxssh://$hk_user@[::1]:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&rich-transport=true&remote-store=$dir/hk_v6_dst" \
      "${paths[@]}"; then
    echo "FAILED: hk_valid_v6" >&2
    tail -n 60 "$dir/hk_valid_v6.log" "$dir/hk_valid_v6.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
    exit 1
  fi
  grep -q "OxSSH rich transport accepted" "$dir/hk_valid_v6.log"
  verify_store "$dir/hk_v6_dst"
  echo "[PASS] Non-22 port IPv6 [::1] base64-ssh-public-host-key with StrictHostKeyChecking=yes"

  if run_nix_strict_hk "hk_wrong_v6" "$dir/bin-ox" \
      copy --no-check-sigs --from "$dir/source" \
      --to "oxssh://$hk_user@[::1]:$hk_port?base64-ssh-public-host-key=$wrong_host_key_b64&rich-transport=true&remote-store=$dir/hk_v6_wrong_dst" \
      "${paths[@]}"; then
    echo "error: wrong IPv6 base64-ssh-public-host-key unexpectedly succeeded" >&2
    exit 1
  fi
  echo "[PASS] Non-22 port IPv6 [::1] wrong base64-ssh-public-host-key fails closed"
else
  echo "[SKIP] IPv6 loopback [::1] unavailable in test environment"
fi

# 11g. TMPDIR containing space and %h with base64-ssh-public-host-key on non-22 port (oxssh + OpenSSH)
hk_special_tmpdir="$dir/dir with space %h"
mkdir -p "$hk_special_tmpdir"

if ! TMPDIR="$hk_special_tmpdir" run_nix_strict_hk "hk_special_tmpdir_ox" "$dir/bin-ox" \
    copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&rich-transport=true&remote-store=$dir/hk_special_ox_dst" \
    "${paths[@]}"; then
  echo "FAILED: hk_special_tmpdir_ox" >&2
  tail -n 60 "$dir/hk_special_tmpdir_ox.log" "$dir/hk_special_tmpdir_ox.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
  exit 1
fi
grep -q "OxSSH rich transport accepted" "$dir/hk_special_tmpdir_ox.log"
verify_store "$dir/hk_special_ox_dst"
echo "[PASS] TMPDIR with space and %h works with oxssh and base64-ssh-public-host-key"

if (( ${#hk_special_tmpdir} < 76 )); then
  if ! TMPDIR="$hk_special_tmpdir" run_nix_strict_hk "hk_special_tmpdir_ox_mux" "$dir/bin-ox" \
      copy --no-check-sigs --from "$dir/source" \
      --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&rich-transport=true&max-connections=2&remote-store=$dir/hk_special_ox_mux_dst" \
      "${paths[@]}"; then
    echo "FAILED: hk_special_tmpdir_ox_mux" >&2
    tail -n 60 "$dir/hk_special_tmpdir_ox_mux.log" "$dir/hk_special_tmpdir_ox_mux.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
    exit 1
  fi
  grep -q "OxSSH rich transport accepted" "$dir/hk_special_tmpdir_ox_mux.log"
  verify_store "$dir/hk_special_ox_mux_dst"
  echo "[PASS] TMPDIR with space and %h works with oxssh ControlMaster (-S)"
fi

if ! timeout 120 env \
    TMPDIR="$hk_special_tmpdir" \
    HOME="$dir/hostkey_home" \
    XDG_CONFIG_HOME="$dir/hostkey_home/.config" \
    XDG_CACHE_HOME="$dir/hostkey_cache" \
    XDG_STATE_HOME="$dir/hostkey_state" \
    PATH="$dir/bin-openssh:$nixbin" \
    NIX_SSHOPTS="-F $dir/ssh_config_strict" \
    "$nixbin/nix" --debug copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=$valid_host_key_b64&remote-store=$dir/hk_special_openssh_dst" \
    "${paths[@]}" >"$dir/hk_special_openssh.out" 2>"$dir/hk_special_openssh.log"; then
  echo "FAILED: hk_special_openssh" >&2
  tail -n 60 "$dir/hk_special_openssh.log" "$dir/hk_special_openssh.out" "$dir/oxsshd_hk.log" 2>/dev/null >&2 || true
  exit 1
fi
verify_store "$dir/hk_special_openssh_dst"
echo "[PASS] TMPDIR with space and %h works with stock OpenSSH and base64-ssh-public-host-key"

# 11h. Embedded NUL byte (base64-ssh-public-host-key=AA==) MUST fail cleanly
if run_nix_strict_hk "hk_nul_key" "$dir/bin-ox" \
    copy --no-check-sigs --from "$dir/source" \
    --to "oxssh://$hk_user@127.0.0.1:$hk_port?base64-ssh-public-host-key=AA==&rich-transport=true&remote-store=$dir/hk_nul_dst" \
    "${paths[@]}"; then
  echo "error: NUL base64-ssh-public-host-key=AA== unexpectedly succeeded" >&2
  exit 1
fi
grep -qi "control character" "$dir/hk_nul_key.log"
echo "[PASS] base64-ssh-public-host-key=AA== (embedded NUL) rejected cleanly"

# Verify empty_known_hosts and isolated HOME were never populated
if [[ -s "$dir/empty_known_hosts" || -e "$dir/hostkey_home/.ssh/known_hosts" || -e "$dir/hostkey_home/.config/oxssh/known_hosts" ]]; then
  echo "error: isolated known_hosts files were unexpectedly created or modified" >&2
  exit 1
fi

stop_oxsshd

echo "ALL E2E TESTS PASSED"
