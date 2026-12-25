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
  nixStore = nixComponents.nix-store or (throw "nixComponents is missing `nix-store`");
  nixUtil = nixComponents.nix-util or (throw "nixComponents is missing `nix-util`");
  sharedExt = stdenv.hostPlatform.extensions.sharedLibrary;
in
stdenv.mkDerivation (finalAttrs: {
  pname = "oxssh-nix-copy-plugin";
  version = "0.1.0-nix${nixPackage.version or "unknown"}";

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
  ] ++ lib.optionals ((nixPackage.version or "") != "") [
    (lib.cmakeFeature "OXSSH_BUILT_NIX_VERSION" nixPackage.version)
  ];

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    ctest --output-on-failure
    runHook postCheck
  '';

  passthru = {
    inherit nixPackage oxssh-nix-ffi;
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
