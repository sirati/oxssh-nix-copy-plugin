# oxssh-nix-copy-plugin

A Nix `Store` plugin (`plugin-files`, no Nix fork) and optional remote helper that register the `oxssh://` store URI scheme for accelerated `nix copy` and `nix build --store` transfers over [OxSSH](https://github.com/sirati/oxssh).

## What it does

- Registers `oxssh://[user@]host[:port]` in stock Nix via `plugin-files` (`liboxssh-nix-store.so` on Linux, `liboxssh-nix-store.dylib` on macOS).
- Speaks `OxAppTransport v1` over OxSSH's `-oRichTransportFd=3` sidecar using a small Rust static library (`oxssh-nix-ffi`) linked into a thin C++ `nix::RemoteStore` plugin.
- Works across four target configurations without changing the URI:
  1. **Remote runs `oxsshd` + `oxssh-nix-helper` (or patched `nix-daemon`)**: negotiates `bulk-sideband-v1` (Mode 2) for pipelined `quinn-bulk` uploads (`AddMultipleNarObjects`) and downloads (`GetNarObjects`).
  2. **Remote runs `oxsshd` + stock `nix-daemon`**: uses Mode 1 `SPLICE` for pipelined `quinn-bulk` uploads into stock `nix-daemon --stdio`, and standard worker-protocol downloads.
  3. **Remote runs stock OpenSSH `sshd` (or `PermitRichTransport no`)**: OxSSH declines rich transport and the plugin falls back to plain `ssh-ng://` (`nix-daemon --stdio`).
  4. **Local machine lacks `oxssh` (only OpenSSH `ssh` on `PATH`)**: falls back to plain `ssh-ng://` via OpenSSH `ssh`.

## Why `oxssh://` (not `oxssh-ng://`)

Nix only added `-ng` to `ssh-ng://` because `ssh://` was already taken by the older `nix-store --serve` protocol. `oxssh://` has no legacy protocol and speaks the modern `nix-daemon --stdio` worker protocol directly.

## Architecture

- `rust/oxssh-nix-ffi`: zero-async Rust engine (`libc` only) implementing `OxAppTransport v1` wire framing, cached `ssh`/`oxssh` `-Q oxssh-rich` capability discovery, credit flow control, and a per-connection pipe-to-`StreamData` bridge thread with exclusive `acquire`/`release` handover so stock `libnixstore` RPCs work without patching `RemoteStore`.
- `cpp/oxssh_store.cc` & `cpp/oxssh_master.cc`: C++ `nix::RemoteStore` subclass loaded via `nix_plugin_entry()`. Does not link `libnixstore`/`libnixutil` directly so symbols bind to the running Nix binary at `dlopen` time.
- `cpp/oxssh_nix_helper.cc`: optional remote `--stdio` helper linking stock `libnixstore` + `oxssh-nix-ffi` to serve Mode 2 (`bulk-sideband-v1`) pushes and pulls without forking Nix.

The Rust FFI crate (`oxssh-nix-ffi`) and the C++ plugin (`oxssh-nix-copy-plugin`) are separate Nix derivations, so a Nix minor-version bump only recompiles the small C++ shim against `config.nix.package`. Both `nix/plugin.nix` and the NixOS/nix-darwin modules fail Nix evaluation if the plugin package or `nixComponents` version does not match the target `config.nix.package`, and `installCheckPhase` loads the compiled library into `nixPackage` and fails the build if registration is skipped. At runtime, `nix_plugin_entry()` still checks `nix::nixVersion` against `OXSSH_BUILT_NIX_VERSION` and skips registration with a warning if an unrelated Nix binary loads it.

## Usage

### NixOS

```nix
{
  inputs.oxssh-nix-copy-plugin = {
    url = "github:sirati/oxssh-nix-copy-plugin";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  # Inside your NixOS configuration:
  imports = [ inputs.oxssh-nix-copy-plugin.nixosModules.default ];
  programs.oxssh-nix-copy-plugin.enable = true;
}
```

### nix-darwin

```nix
{
  imports = [ inputs.oxssh-nix-copy-plugin.darwinModules.default ];
  programs.oxssh-nix-copy-plugin.enable = true;
}
```

Both modules build the plugin automatically against `config.nix.package`, add it to `nix.settings.plugin-files`, and install `oxssh-nix-helper` on `PATH` (disable with `enableHelper = false`).

### CLI examples

```bash
# Push closure (Mode 2 if remote has oxssh-nix-helper, Mode 1 SPLICE if remote has oxsshd + stock nix-daemon, plain ssh-ng otherwise)
nix copy --to oxssh://buildhost /nix/store/...

# Pull closure (Mode 2 if remote has oxssh-nix-helper)
nix copy --from oxssh://buildhost /nix/store/...

# Remote build
nix build --store oxssh://buildhost .#hello

# Require rich transport (fail instead of falling back to plain ssh-ng)
nix copy --to 'oxssh://buildhost?rich-transport=true' /nix/store/...

# Force plain ssh-ng fallback for comparison
nix copy --to 'oxssh://buildhost?rich-transport=false' /nix/store/...
# or:
OXSSH_RICH=0 nix copy --to oxssh://buildhost /nix/store/...
```

### URI query parameters

All standard `ssh-ng://` parameters (`max-connections`, `max-connection-age`, `ssh-key`, `base64-ssh-public-host-key`, `compress`, `remote-store`, `store`, `trusted`) are supported, plus:

- `rich-transport`: `auto` (default), `true`, or `false`. With `rich-transport=true`, the plugin fails closed instead of falling back to plain `ssh-ng` (including if `OXSSH_RICH=0` is set or the remote only speaks OpenSSH) and defaults OxSSH to `TransportMode=quic` so `oxssh` never races plain TCP SSHv2 fallback.
- `transport`: optional OxSSH transport mode (`auto`, `quic`, or `udpmux`). Defaults to `quic` when `rich-transport=true` and unset; explicit `NIX_SSHOPTS="-oTransportMode=..."` still takes precedence under first-match-wins.
- `remote-program`: override remote daemon command (when unset, automatically selects `oxssh-nix-helper` on rich sessions if available on remote `PATH`, otherwise `nix-daemon`).
- `ssh-program`: override local SSH binary (when empty, probes `ssh` then `oxssh` for `oxssh-rich`, falling back to `ssh`).

### One-off test without editing `nix.conf`

```bash
nix --option plugin-files /path/to/liboxssh-nix-store.so copy --to oxssh://host /nix/store/...
```

## Updating the Rust build plan

After changing a Cargo manifest or lockfile, regenerate `rust/build-plan.json` on x86-64 Linux from the repository root and include it with the dependency changes. The command normalizes local package IDs to `/workspace/rust` and omits the local repository URL and checkout-specific cache fingerprint. Other supported systems generate their own plans during Nix evaluation.

```bash
nix develop -c env RUSTC_WRAPPER= python3 - <<'PY'
import json
import re
import subprocess
from pathlib import Path

raw = subprocess.check_output([
    "unit2nix", "--workspace", "--manifest-path", "rust/Cargo.toml", "--stdout", "--no-check",
], text=True)
plan = json.loads(re.sub(r'path\+file:///[^"]*/rust/', 'path+file:///workspace/rust/', raw))
for crate in plan["crates"].values():
    if crate["source"]["type"] == "local":
        crate.pop("repository", None)
Path("rust/build-plan.json").write_text(json.dumps(plan, indent=2) + "\n")
PY
```

## Automated tests

Run the full Nix check suite (Rust unit tests, `rustfmt`/`clippy`, dynamic linkage verification, plugin load smoke test, NixOS + nix-darwin module evaluation, and on Linux a 3-VM NixOS QEMU test covering Mode 2 push/pull/single-add/ControlMaster, Mode 1 `SPLICE`, remote `nix build`, `PermitRichTransport=no`, trusted vs untrusted users, and stock OpenSSH fallback):

```bash
nix flake check -L
```

You can also run the 11-suite loopback E2E test directly on Linux or macOS without VMs:

```bash
nix run .#e2e-loopback
```

## License

Dual-licensed under MIT or Apache-2.0.
