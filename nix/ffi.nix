{
  lib,
  rustPlatform,
}:
rustPlatform.buildRustPackage {
  pname = "oxssh-nix-ffi";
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

  buildAndTestSubdir = "oxssh-nix-ffi";

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/lib" "$out/include"
    cp target/*/release/liboxssh_nix_ffi.a "$out/lib/"
    cp ../include/oxssh_nix_ffi.h "$out/include/"
    runHook postInstall
  '';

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
