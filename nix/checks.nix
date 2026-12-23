{
  pkgs,
  nixpkgs,
  oxssh,
  oxssh-nix-ffi,
  oxssh-nix-copy-plugin,
  nixosModule,
  darwinModule,
}:
let
  inherit (pkgs) lib;
  system = pkgs.stdenv.hostPlatform.system;
  sharedExt = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
  pluginSo = "${oxssh-nix-copy-plugin}/lib/nix/plugins/liboxssh-nix-store${sharedExt}";

  rustLint = pkgs.rustPlatform.buildRustPackage {
    pname = "oxssh-nix-ffi-lint";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ./..;
      fileset = lib.fileset.unions [
        ../rust
        ../include
      ];
    };
    sourceRoot = "source/rust";
    cargoLock.lockFile = ../rust/Cargo.lock;
    nativeBuildInputs = [
      pkgs.clippy
      pkgs.rustfmt
    ];
    buildPhase = ''
      runHook preBuild
      cargo fmt --all -- --check
      cargo clippy --workspace --all-targets --offline -- -D warnings
      runHook postBuild
    '';
    doCheck = false;
    installPhase = ''
      mkdir -p "$out"
      touch "$out/ok"
    '';
  };

  linkageCheck =
    pkgs.runCommand "oxssh-nix-copy-plugin-linkage-check"
      {
        nativeBuildInputs = lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.binutils ];
      }
      (
        if pkgs.stdenv.hostPlatform.isLinux then
          ''
            readelf -d "${pluginSo}" > "$TMPDIR/dynamic.txt"
            if grep -E 'NEEDED.*libnix(store|util)' "$TMPDIR/dynamic.txt"; then
              echo "error: plugin must not link libnixstore or libnixutil directly" >&2
              exit 1
            fi
            nm -DC --defined-only "${pluginSo}" | grep -q ' T nix_plugin_entry$'
            touch "$out"
          ''
        else
          ''
            otool -L "${pluginSo}" > "$TMPDIR/dynamic.txt"
            if grep -E 'libnix(store|util)' "$TMPDIR/dynamic.txt"; then
              echo "error: plugin must not link libnixstore or libnixutil directly" >&2
              exit 1
            fi
            nm -gU "${pluginSo}" | grep -q ' _nix_plugin_entry$'
            touch "$out"
          ''
      );

  pluginLoadSmoke = pkgs.runCommand "oxssh-nix-copy-plugin-load-smoke" { } ''
    export HOME="$TMPDIR/home"
    export PATH="${pkgs.nix}/bin:${oxssh-nix-copy-plugin}/bin:$PATH"
    mkdir -p "$HOME" "$TMPDIR/store"
    oxssh-nix-helper --help > "$TMPDIR/helper.out" 2>&1
    grep -q "oxssh-nix-helper --stdio" "$TMPDIR/helper.out"
    nix \
      --extra-experimental-features nix-command \
      --option sandbox false \
      --option plugin-files "${pluginSo}" \
      store info --store "oxssh://localhost?remote-store=local?root=$TMPDIR/store" \
      > "$TMPDIR/info.out" 2>&1
    grep -q "Store URL: oxssh://localhost" "$TMPDIR/info.out"
    grep -q "Version:" "$TMPDIR/info.out"
    touch "$out"
  '';

  moduleEval =
    let
      nixosSys = nixpkgs.lib.nixosSystem {
        system = if pkgs.stdenv.hostPlatform.isLinux then system else "x86_64-linux";
        modules = [
          nixosModule
          {
            fileSystems."/" = {
              device = "none";
              fsType = "ext4";
            };
            boot.loader.grub.enable = false;
            system.stateVersion = "25.05";
            programs.oxssh-nix-copy-plugin.enable = true;
          }
        ];
      };
      nixosPluginFiles = nixosSys.config.nix.settings.plugin-files;
      nixosHasHelper = builtins.any (
        p: (p.pname or "") == "oxssh-nix-copy-plugin"
      ) nixosSys.config.environment.systemPackages;

      darwinEval = nixpkgs.lib.evalModules {
        specialArgs = { inherit pkgs; };
        modules = [
          darwinModule
          {
            options = {
              nix.package = lib.mkOption {
                type = lib.types.package;
                default = pkgs.nix;
              };
              nix.settings.plugin-files = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
              };
              environment.systemPackages = lib.mkOption {
                type = lib.types.listOf lib.types.package;
                default = [ ];
              };
            };
            config.programs.oxssh-nix-copy-plugin.enable = true;
          }
        ];
      };
      darwinPluginFiles = darwinEval.config.nix.settings.plugin-files;
      darwinHasHelper = builtins.any (
        p: (p.pname or "") == "oxssh-nix-copy-plugin"
      ) darwinEval.config.environment.systemPackages;
    in
    assert lib.assertMsg (builtins.length nixosPluginFiles == 1) "expected 1 NixOS plugin-files entry";
    assert lib.assertMsg nixosHasHelper "expected oxssh-nix-copy-plugin in NixOS systemPackages";
    assert lib.assertMsg (builtins.length darwinPluginFiles == 1) "expected 1 Darwin plugin-files entry";
    assert lib.assertMsg darwinHasHelper "expected oxssh-nix-copy-plugin in Darwin systemPackages";
    pkgs.runCommand "oxssh-nix-copy-plugin-module-eval" { } "touch $out";
in
{
  inherit oxssh-nix-ffi oxssh-nix-copy-plugin;
  rust-lint = rustLint;
  linkage-check = linkageCheck;
  plugin-load-smoke = pluginLoadSmoke;
  module-eval = moduleEval;
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
  vm-e2e = import ./vm-test.nix {
    inherit pkgs oxssh;
    oxsshNixCopyPluginModule = nixosModule;
  };
}
