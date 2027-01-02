{
  description = "Nix Store plugin (oxssh://) and remote helper for OxSSH rich bulk transfers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    unit2nix = {
      url = "github:brittonr/unit2nix/bf5ab90a9e596247e42c4ef32aefc94b80ff095e";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    oxssh = {
      url = "github:sirati/oxssh";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.unit2nix.follows = "unit2nix";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      unit2nix,
      oxssh,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = nixpkgs.lib.genAttrs systems;

      withUnit2nix =
        module:
        {
          _file = module;
          key = toString module;
          imports = [
            (
              args@{ config, lib, pkgs, ... }:
              import module (
                args
                // {
                  unit2nixFlake = unit2nix;
                }
              )
            )
          ];
        };

      mkPluginForNix =
        {
          pkgs,
          nixPackage ? pkgs.nix,
        }:
        let
          oxssh-nix-ffi = pkgs.callPackage ./nix/ffi.nix { unit2nixFlake = unit2nix; };
        in
        pkgs.callPackage ./nix/plugin.nix {
          inherit nixPackage oxssh-nix-ffi;
        };
    in
    {
      lib = {
        inherit mkPluginForNix;
        mkNixOSTest =
          {
            pkgs,
            oxssh,
            oxsshNixCopyPluginModule ? self.nixosModules.default,
          }:
          import ./nix/vm-test.nix {
            inherit pkgs oxssh oxsshNixCopyPluginModule;
          };
      };

      overlays.default = final: _prev: {
        oxssh-nix-ffi = final.callPackage ./nix/ffi.nix { unit2nixFlake = unit2nix; };
        mkOxsshNixCopyPlugin =
          nixPackage:
          final.callPackage ./nix/plugin.nix {
            inherit nixPackage;
            oxssh-nix-ffi = final.oxssh-nix-ffi;
          };
        oxssh-nix-copy-plugin = final.mkOxsshNixCopyPlugin final.nix;
      };

      packages = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          oxssh-nix-copy-plugin = mkPluginForNix { inherit pkgs; };
        in
        {
          inherit oxssh-nix-copy-plugin;
          inherit (oxssh-nix-copy-plugin) oxssh-nix-ffi;
          default = oxssh-nix-copy-plugin;
        }
      );

      legacyPackages = forSystems (
        system:
        let
          inherit (self.packages.${system}.oxssh-nix-ffi) ws;
        in
        {
          inherit ws;
          inherit (ws) workspaceMembers test clippy;
        }
      );

      nixosModules = {
        oxssh-nix-copy-plugin = withUnit2nix ./nix/nixos-module.nix;
        default = self.nixosModules.oxssh-nix-copy-plugin;
      };

      darwinModules = {
        oxssh-nix-copy-plugin = withUnit2nix ./nix/darwin-module.nix;
        default = self.darwinModules.oxssh-nix-copy-plugin;
      };

      checks = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          inherit (self.packages.${system}) oxssh-nix-ffi oxssh-nix-copy-plugin;
        in
        import ./nix/checks.nix {
          inherit
            pkgs
            nixpkgs
            oxssh
            oxssh-nix-ffi
            oxssh-nix-copy-plugin
            ;
          nixosModule = self.nixosModules.default;
          darwinModule = self.darwinModules.default;
        }
      );

      apps = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          oxsshPkg = oxssh.packages.${system}.oxssh;
          pluginPkg = self.packages.${system}.oxssh-nix-copy-plugin;
          e2eRunner = pkgs.writeShellApplication {
            name = "oxssh-nix-copy-plugin-e2e";
            runtimeInputs = [
              pkgs.bash
              pkgs.coreutils
              pkgs.diffutils
              pkgs.findutils
              pkgs.gnugrep
              pkgs.openssh
            ];
            text = ''
              export NIX_BIN="${pkgs.nix}/bin"
              export OPENSSH_SSH="${pkgs.openssh}/bin/ssh"
              export OPENSSH_SSHD="${pkgs.openssh}/bin/sshd"
              export OPENSSH_KEYGEN="${pkgs.openssh}/bin/ssh-keygen"
              exec bash "${./tests/e2e.sh}" "${pluginPkg}" "${oxsshPkg}/bin"
            '';
          };
        in
        {
          e2e-loopback = {
            type = "app";
            program = "${e2eRunner}/bin/oxssh-nix-copy-plugin-e2e";
            meta.description = "Run 11-suite loopback E2E tests against oxsshd and stock OpenSSH sshd";
          };
        }
      );

      devShells = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              unit2nix.packages.${system}.default
              cmake
              pkg-config
              boost
              nlohmann_json
              nix.libs.nix-store
              nix.libs.nix-util
              openssh
              python3
            ];
          };
        }
      );
    };
}
