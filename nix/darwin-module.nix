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
  targetNixVersion = config.nix.package.version or "";
  pluginNixVersion =
    cfg.package.passthru.builtNixVersion
      or cfg.package.builtNixVersion
      or cfg.package.passthru.nixPackage.version
      or cfg.package.nixPackage.version
      or "";
  versionMismatchError =
    if targetNixVersion == "" then
      "programs.oxssh-nix-copy-plugin: config.nix.package does not expose `version`; cannot verify plugin ABI compatibility."
    else if pluginNixVersion == "" then
      "programs.oxssh-nix-copy-plugin: programs.oxssh-nix-copy-plugin.package (${cfg.package.name or "unknown"}) does not expose `passthru.builtNixVersion`; rebuild against config.nix.package (${targetNixVersion})."
    else if pluginNixVersion != targetNixVersion then
      "programs.oxssh-nix-copy-plugin: plugin was compiled against Nix ${pluginNixVersion}, which is rejected by target config.nix.package (${targetNixVersion}). Use the module default package or rebuild with mkPluginForNix { inherit pkgs; nixPackage = config.nix.package; }."
    else
      null;
  checkedPluginFile =
    if versionMismatchError != null then
      throw versionMismatchError
    else
      "${cfg.package}/lib/nix/plugins/liboxssh-nix-store${sharedExt}";
  hasAssertions = (args.options or { }) ? assertions;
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

  config = lib.mkIf cfg.enable (
    {
      nix.settings.plugin-files = [ checkedPluginFile ];

      environment.systemPackages = lib.mkIf cfg.enableHelper [ cfg.package ];
    }
    // lib.optionalAttrs hasAssertions {
      assertions = [
        {
          assertion = versionMismatchError == null;
          message = if versionMismatchError != null then versionMismatchError else "";
        }
      ];
    }
  );
}
