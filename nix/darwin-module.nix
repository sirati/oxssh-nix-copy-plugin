args@{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.oxssh-nix-copy-plugin;
  sharedExt = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
  defaultFfi = pkgs.callPackage ./ffi.nix {
    unit2nixFlake = args.unit2nixFlake or null;
  };
  defaultPackage = pkgs.callPackage ./plugin.nix {
    nixPackage = config.nix.package;
    oxssh-nix-ffi = defaultFfi;
  };
in
{
  options.programs.oxssh-nix-copy-plugin = {
    enable = lib.mkEnableOption "OxSSH Nix Store plugin (`oxssh://`) via `nix.settings.plugin-files`";

    enableHelper = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Install `oxssh-nix-helper` on the system PATH so incoming `oxssh://`
        connections can negotiate bidirectional Mode 2 bulk NAR transfers
        without patching Nix.
      '';
    };

    package = lib.mkOption {
      type = lib.types.package;
      default = defaultPackage;
      defaultText = lib.literalExpression ''
        pkgs.callPackage ./nix/plugin.nix { nixPackage = config.nix.package; ... }
      '';
      description = ''
        The `oxssh-nix-copy-plugin` package built against `config.nix.package`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    nix.settings.plugin-files = [
      "${cfg.package}/lib/nix/plugins/liboxssh-nix-store${sharedExt}"
    ];

    environment.systemPackages = lib.mkIf cfg.enableHelper [ cfg.package ];
  };
}
