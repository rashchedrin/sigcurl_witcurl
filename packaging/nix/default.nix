# Nix derivation. Build: nix-build packaging/nix (from a release tarball:
# set src to fetchurl with the release's sha256).
{ pkgs ? import <nixpkgs> {} }:
pkgs.stdenvNoCC.mkDerivation {
  pname = "sigcurl";
  version = "0.1.0";
  src = ../..;
  nativeBuildInputs = [ pkgs.nodejs_24 pkgs.makeWrapper ];
  buildPhase = "make build";
  installPhase = ''
    make install PREFIX=$out
    for b in sigcurl witcurl; do
      wrapProgram $out/share/sigcurl/bin/$b \
        --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.nodejs_22 pkgs.bubblewrap pkgs.curl pkgs.shellcheck ]}
    done
  '';
  meta = {
    description = "Verified and witnessed replacements for curl | sh";
    homepage = "https://github.com/rashchedrin/sigcurl_witcurl";
    license = pkgs.lib.licenses.asl20;
    platforms = pkgs.lib.platforms.linux;
  };
}
