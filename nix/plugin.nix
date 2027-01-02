{
  lib,
  stdenv,
  cmake,
  pkg-config,
  boost,
  nlohmann_json,
  nix,
  nixPackage ? nix,
  nixComponents ? nixPackage.libs or (throw "oxssh-nix-copy-plugin requires a Nix package exposing `.libs` (Nix >= 2.26)"),
  oxssh-nix-ffi,
}:
let
  nixVersion = nixPackage.version or "";
  _checkVersionPresent =
    if nixVersion == "" then
      throw "oxssh-nix-copy-plugin: target nixPackage does not expose a non-empty `version`"
    else if builtins.compareVersions nixVersion "2.26" < 0 then
      throw "oxssh-nix-copy-plugin: unsupported Nix version ${nixVersion} (requires Nix >= 2.26)"
    else
      null;
  nixStore = nixComponents.nix-store or (throw "oxssh-nix-copy-plugin: nixComponents is missing `nix-store`");
  nixUtil = nixComponents.nix-util or (throw "oxssh-nix-copy-plugin: nixComponents is missing `nix-util`");
  nixStoreVersion = nixStore.version or "";
  nixUtilVersion = nixUtil.version or "";
  _checkComponentsMatch =
    if nixStoreVersion == "" then
      throw "oxssh-nix-copy-plugin: nixComponents.nix-store does not expose a non-empty `version`"
    else if nixStoreVersion != nixVersion then
      throw "oxssh-nix-copy-plugin: nixComponents.nix-store version (${nixStoreVersion}) does not match target nixPackage version (${nixVersion})"
    else if nixUtilVersion == "" then
      throw "oxssh-nix-copy-plugin: nixComponents.nix-util does not expose a non-empty `version`"
    else if nixUtilVersion != nixVersion then
      throw "oxssh-nix-copy-plugin: nixComponents.nix-util version (${nixUtilVersion}) does not match target nixPackage version (${nixVersion})"
    else
      null;
  sharedExt = stdenv.hostPlatform.extensions.sharedLibrary;
in
builtins.seq _checkVersionPresent (
  builtins.seq _checkComponentsMatch (
    stdenv.mkDerivation (finalAttrs: {
      pname = "oxssh-nix-copy-plugin";
      version = "0.1.0-nix${nixVersion}";

      src = lib.fileset.toSource {
        root = ./..;
        fileset = lib.fileset.unions [
          ../CMakeLists.txt
          ../cpp
          ../include
        ];
      };

      nativeBuildInputs = [
        cmake
        pkg-config
      ];

      buildInputs = [
        nixStore
        nixUtil
        boost
        nlohmann_json
      ];

      cmakeFlags = [
        (lib.cmakeFeature "OXSSH_FFI_LIB" "${oxssh-nix-ffi}/lib/liboxssh_nix_ffi.a")
        (lib.cmakeFeature "OXSSH_FFI_INCLUDE_DIR" "${oxssh-nix-ffi}/include")
        (lib.cmakeFeature "OXSSH_BUILT_NIX_VERSION" nixVersion)
      ];

      doCheck = true;
      checkPhase = ''
        runHook preCheck
        ctest --output-on-failure
        runHook postCheck
      '';

      doInstallCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
      installCheckPhase = ''
        runHook preInstallCheck
        export HOME="$TMPDIR/installcheck-home"
        export PATH="$out/bin:${nixPackage}/bin:$PATH"
        mkdir -p "$HOME" "$TMPDIR/installcheck-store"
        "${nixPackage}/bin/nix" \
          --extra-experimental-features nix-command \
          --option sandbox false \
          --option plugin-files "$out/lib/nix/plugins/liboxssh-nix-store${sharedExt}" \
          store info --store "oxssh://localhost?remote-store=local?root=$TMPDIR/installcheck-store" \
          > "$TMPDIR/installcheck.out" 2>&1 || {
            cat "$TMPDIR/installcheck.out" >&2
            exit 1
          }
        if grep -Eq "skipping oxssh:// registration|was compiled against Nix" "$TMPDIR/installcheck.out"; then
          echo "error: oxssh-nix-copy-plugin rejected target Nix version ${nixVersion}:" >&2
          cat "$TMPDIR/installcheck.out" >&2
          exit 1
        fi
        grep -q "Store URL: oxssh://localhost" "$TMPDIR/installcheck.out"
        runHook postInstallCheck
      '';

      passthru = {
        inherit nixPackage oxssh-nix-ffi;
        builtNixVersion = nixVersion;
        pluginFile = "${finalAttrs.finalPackage}/lib/nix/plugins/liboxssh-nix-store${sharedExt}";
      };

      meta = {
        description = "Nix Store plugin (`oxssh://`) and remote helper for OxSSH rich bulk transfers";
        homepage = "https://github.com/sirati/oxssh-nix-copy-plugin";
        license = with lib.licenses; [
          mit
          asl20
        ];
        platforms = lib.platforms.unix;
      };
    })
  )
)
