{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs = { nixpkgs.follows = "nixpkgs"; };
  };

  outputs = { nixpkgs, rust-overlay, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          # The default profile includes rustc, cargo, clippy and rustfmt.
          rust = pkgs.rust-bin.stable.latest.default.override {
            extensions = [ "rust-analyzer" "rust-src" ];
          };
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = [
              rust

              # Native build tools
              pkgs.pkg-config          # locate the C libraries below
              pkgs.cmake               # libgit2-sys vendored build
              pkgs.capnproto           # `capnp` for sequoia-ipc build.rs
              pkgs.gettext             # `msgfmt` for the ripasso-artifacts crate
              pkgs.rustPlatform.bindgenHook # libclang for bindgen (gpgme-sys / nettle-sys)

              # Runtime tool used by the gpgme test-suite
              pkgs.gnupg

              # Convenience commands
              (pkgs.writeShellScriptBin "build-all" "cargo build --all")
              (pkgs.writeShellScriptBin "test-all" "cargo test --all")
            ];

            buildInputs = [
              # C libraries every crate links against
              pkgs.openssl             # git2 / reqwest (native-tls)
              pkgs.libgit2             # git operations
              pkgs.gpgme               # gpgme encryption backend
              pkgs.libgpg-error        # gpgme encryption backend
              pkgs.nettle              # sequoia encryption backend
              pkgs.glib                # gtk / gio

              # GTK front-end (ripasso-gtk)
              pkgs.gtk4
              pkgs.libadwaita
            ];

            EDITOR = "emacs -nw ";
            # Link against the nixpkgs OpenSSL instead of vendoring it.
            OPENSSL_NO_VENDOR = "1";
          };
        });
    };
}
