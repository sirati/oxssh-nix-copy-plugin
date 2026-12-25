{
  description = "Nix Store plugin (oxssh://) and remote helper for OxSSH rich bulk transfers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    oxssh = {
      url = "github:sirati/oxssh";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      oxssh,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = nixpkgs.lib.genAttrs systems;

      mkPluginForNix =
        {
          pkgs,
          nixPackage ? pkgs.nix,
        }:
        let
          oxssh-nix-ffi = pkgs.callPackage ./nix/ffi.nix { };
        in
        pkgs.callPackage ./nix/plugin.nix {
          inherit nixPackage oxssh-nix-ffi;
        };
    in
    {
      lib = {
        inherit mkPluginForNix;
        mkNixOSTest = import ./nix/vm-test.nix;
      };

      overlays.default = final: _prev: {
        oxssh-nix-ffi = final.callPackage ./nix/ffi.nix { };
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
          oxssh-nix-ffi = pkgs.callPackage ./nix/ffi.nix { };
          oxssh-nix-copy-plugin = pkgs.callPackage ./nix/plugin.nix {
            nixPackage = pkgs.nix;
            inherit oxssh-nix-ffi;
          };
        in
        {
          inherit oxssh-nix-ffi oxssh-nix-copy-plugin;
          default = oxssh-nix-copy-plugin;
        }
      );

      nixosModules = {
        oxssh-nix-copy-plugin = ./nix/nixos-module.nix;
        default = ./nix/nixos-module.nix;
      };

      darwinModules = {
        oxssh-nix-copy-plugin = ./nix/darwin-module.nix;
        default = ./nix/darwin-module.nix;
      };

      checks = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          oxssh-nix-ffi = pkgs.callPackage ./nix/ffi.nix { };
          oxssh-nix-copy-plugin = pkgs.callPackage ./nix/plugin.nix {
            nixPackage = pkgs.nix;
            inherit oxssh-nix-ffi;
          };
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
