{
  lib,
  pkgs,
  runCommand,
  unit2nixFlake ? null,
}:
let
  system = pkgs.stdenv.hostPlatform.system;

  # Standalone module consumers use callPackage without flake inputs. The
  # upstream overlay also supplies the nightly CLI needed for automatic plans.
  builders =
    if unit2nixFlake != null then
      unit2nixFlake.lib.${system}
    else
      let
        src = builtins.fetchTarball {
          url = "https://github.com/brittonr/unit2nix/archive/bf5ab90a9e596247e42c4ef32aefc94b80ff095e.tar.gz";
          sha256 = "sha256-AemkLai6pRFP/jpVCQGyjCGREuzwV3a5oWbVcY4V0S4=";
        };
        locked = (lib.importJSON "${src}/flake.lock").nodes.rust-overlay.locked;
        rustOverlay = builtins.fetchTarball {
          url = "https://github.com/${locked.owner}/${locked.repo}/archive/${locked.rev}.tar.gz";
          sha256 = locked.narHash;
        };
        overlay = import "${src}/nix/overlay.nix" {
          self.inputs.rust-overlay = (import "${rustOverlay}/flake.nix").outputs {
            self = rustOverlay;
            nixpkgs = pkgs;
          };
        };
      in
      (overlay pkgs pkgs).unit2nix;

  args = {
    inherit pkgs;
    src = lib.fileset.toSource {
      root = ../rust;
      fileset = lib.fileset.unions [
        ../rust/Cargo.toml
        ../rust/Cargo.lock
        ../rust/oxssh-nix-ffi
      ];
    };
    clippyArgs = [
      "-D"
      "warnings"
    ];
    extraCrateOverrides.oxssh-nix-ffi = _: {
      # The default cap of "allow" would silence Clippy, including -D warnings.
      capLints = "forbid";
      codegenUnits = 1;
    };
  };
  ws =
    if system == "x86_64-linux" then
      builders.buildFromUnitGraph (args // { resolvedJson = ../rust/build-plan.json; })
    else
      builders.buildFromUnitGraphAuto (args // { workspace = true; });

  # rustc rejects explicit LTO when also emitting an rlib. Request only the
  # archive for CMake and keep both crate types for the workspace and tests.
  ffi = ws.workspaceMembers.oxssh-nix-ffi.build.override {
    crateOverrides.oxssh-nix-ffi = _: {
      type = [ "staticlib" ];
      codegenUnits = 1;
    };
    extraRustcOpts = [
      "-Cpanic=abort"
      "-Clto=thin"
    ];
  };
in
runCommand "oxssh-nix-ffi-${ffi.version}"
  {
    pname = "oxssh-nix-ffi";
    inherit (ffi) version;
    passthru = { inherit ws; };

    meta = {
      description = "OxAppTransport v1 protocol engine and lock-free stream bridge FFI library";
      homepage = "https://github.com/sirati/oxssh-nix-copy-plugin";
      license = with lib.licenses; [
        mit
        asl20
      ];
      platforms = lib.platforms.unix;
    };
  }
  ''
    install -Dm644 ${ffi.lib}/lib/liboxssh_nix_ffi-${ffi.metadata}.a "$out/lib/liboxssh_nix_ffi.a"
    install -Dm644 ${../include/oxssh_nix_ffi.h} "$out/include/oxssh_nix_ffi.h"
  ''
