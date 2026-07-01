{ stdenv, pkgs, lib, nodejs_18 }:
let
  nodePackages = import ./node-composition.nix {
    inherit pkgs;
    inherit (stdenv.hostPlatform) system;
    nodejs = nodejs_18;
  };
in
nodePackages."@soketi/soketi".override {
  name = "soketi";

  nativeBuildInputs = [
    pkgs.which
  ];

  buildInputs = [
    pkgs.postgresql
    pkgs.postgresql.pg_config
  ];

  meta = {
    description = "An open-source Pusher server implementation";
    maintainers = with lib.maintainers; [ talyz ];
    license = lib.licenses.agpl3Only;
  };
}
