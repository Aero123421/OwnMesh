{
  # Reproducible Nix packaging skeleton for OwnMesh v2.
  #
  #   nix build            # the five OwnMesh binaries
  #   nix develop          # toolchain for Rust, the control plane, and CI scripts
  #
  # Installs from /nix/store are immutable: `ownmesh update` detects them and
  # defers to Nix (update the flake input or `nix profile upgrade` instead).
  description = "OwnMesh v2: self-hosted capability runtime for user-owned devices";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachSystem [
      "x86_64-linux"
      "aarch64-linux"
      "x86_64-darwin"
      "aarch64-darwin"
    ] (system:
      let
        pkgs = import nixpkgs { inherit system; };
        lib = pkgs.lib;
        workspace = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package;
        binaries = [ "ownmesh" "ownmesh-tui" "ownmeshd" "ownmesh-session-host" "ownmesh-broker" ];
      in
      {
        packages.default = pkgs.rustPlatform.buildRustPackage {
          pname = "ownmesh";
          version = workspace.version;
          src = lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = lib.concatMap (bin: [ "-p" bin ]) binaries;
          # Stateful daemon/PTY suites need `--test-threads=1` and OS services;
          # CI runs them (scripts/ci/run.py), so the Nix build stays hermetic.
          doCheck = false;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = lib.optionals pkgs.stdenv.isLinux [ pkgs.dbus ];
          meta = {
            description = "OwnMesh device agent, CLI, TUI, session host, and networkless broker";
            homepage = "https://github.com/Aero123421/OwnMesh";
            license = lib.licenses.asl20;
            mainProgram = "ownmesh";
            platforms = lib.platforms.linux ++ lib.platforms.darwin;
          };
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            rustc
            rustfmt
            nodejs_22
            pnpm
            python3
            just
            lefthook
            minisign
            cargo-deny
            cargo-nextest
            pkg-config
          ] ++ lib.optionals stdenv.isLinux [ dbus ];
        };

        formatter = pkgs.nixpkgs-fmt;
      });
}
