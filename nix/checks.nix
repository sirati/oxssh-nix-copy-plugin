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

  inherit (oxssh-nix-ffi) ws;
  ffiCrate = ws.workspaceMembers.oxssh-nix-ffi.build;
  rustLint =
    pkgs.runCommand "oxssh-nix-ffi-lint"
      {
        nativeBuildInputs = [ pkgs.rustfmt ];
        clippy = ws.clippy.allWorkspaceMembers;
        # Also lint the #[cfg(test)] modules, as with --all-targets.
        clippyTests = ws.clippy.workspaceMembers.oxssh-nix-ffi.build.override { buildTests = true; };
      }
      ''
        rustfmt --edition ${ffiCrate.edition} --check ${ffiCrate.src}/src/lib.rs
        mkdir -p "$out"
        touch "$out/ok"
      '';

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
    if grep -Eq "skipping oxssh:// registration|was compiled against Nix" "$TMPDIR/info.out"; then
      echo "error: plugin rejected target Nix version:" >&2
      cat "$TMPDIR/info.out" >&2
      exit 1
    fi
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
          ./nixos-module.nix # Mixed flake and path imports must deduplicate.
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
          ./darwin-module.nix # Mixed flake and path imports must deduplicate.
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

      stalePluginPkg = pkgs.runCommand "oxssh-nix-copy-plugin-0.1.0-nix2.30.0" {
        passthru.builtNixVersion = "2.30.0";
      } "mkdir -p $out/lib/nix/plugins";
      untaggedPluginPkg = pkgs.runCommand "oxssh-nix-copy-plugin-untagged" { } "mkdir -p $out/lib/nix/plugins";

      nixosMismatch = builtins.tryEval (
        builtins.deepSeq
          (nixpkgs.lib.nixosSystem {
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
                programs.oxssh-nix-copy-plugin = {
                  enable = true;
                  package = stalePluginPkg;
                };
              }
            ];
          }).config.nix.settings.plugin-files
          true
      );

      nixosUntagged = builtins.tryEval (
        builtins.deepSeq
          (nixpkgs.lib.nixosSystem {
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
                programs.oxssh-nix-copy-plugin = {
                  enable = true;
                  package = untaggedPluginPkg;
                };
              }
            ];
          }).config.nix.settings.plugin-files
          true
      );

      darwinMismatch = builtins.tryEval (
        builtins.deepSeq
          (nixpkgs.lib.evalModules {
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
                config.programs.oxssh-nix-copy-plugin = {
                  enable = true;
                  package = stalePluginPkg;
                };
              }
            ];
          }).config.nix.settings.plugin-files
          true
      );

      componentMismatch = builtins.tryEval (
        pkgs.callPackage ./plugin.nix {
          nixPackage = pkgs.nix;
          nixComponents = {
            nix-store = pkgs.nix.libs.nix-store // {
              version = "2.30.0";
            };
            nix-util = pkgs.nix.libs.nix-util;
          };
          inherit oxssh-nix-ffi;
        }
      );

      componentMissingVersion = builtins.tryEval (
        pkgs.callPackage ./plugin.nix {
          nixPackage = pkgs.nix;
          nixComponents = {
            nix-store = pkgs.nix.libs.nix-store // {
              version = "";
            };
            nix-util = pkgs.nix.libs.nix-util;
          };
          inherit oxssh-nix-ffi;
        }
      );

      unsupportedNix = builtins.tryEval (
        pkgs.callPackage ./plugin.nix {
          nixPackage = pkgs.nix // {
            version = "2.24.0";
          };
          inherit oxssh-nix-ffi;
        }
      );
    in
    assert lib.assertMsg (builtins.length nixosPluginFiles == 1) "expected 1 NixOS plugin-files entry";
    assert lib.assertMsg nixosHasHelper "expected oxssh-nix-copy-plugin in NixOS systemPackages";
    assert lib.assertMsg (
      builtins.length darwinPluginFiles == 1
    ) "expected 1 Darwin plugin-files entry";
    assert lib.assertMsg darwinHasHelper "expected oxssh-nix-copy-plugin in Darwin systemPackages";
    assert lib.assertMsg (!nixosMismatch.success) "expected NixOS module eval to fail on Nix version mismatch";
    assert lib.assertMsg (!nixosUntagged.success) "expected NixOS module eval to fail when plugin lacks builtNixVersion";
    assert lib.assertMsg (!darwinMismatch.success) "expected Darwin module eval to fail on Nix version mismatch";
    assert lib.assertMsg (!componentMismatch.success) "expected plugin.nix eval to fail on nixComponents version mismatch";
    assert lib.assertMsg (!componentMissingVersion.success) "expected plugin.nix eval to fail when nixComponents lacks version";
    assert lib.assertMsg (!unsupportedNix.success) "expected plugin.nix eval to fail on unsupported Nix < 2.26";
    pkgs.runCommand "oxssh-nix-copy-plugin-module-eval" { } "touch $out";
in
{
  inherit oxssh-nix-ffi oxssh-nix-copy-plugin;
  rust-lint = rustLint;
  rust-test = ws.test.check.oxssh-nix-ffi;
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
