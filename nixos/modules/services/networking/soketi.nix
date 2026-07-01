{ config, lib, pkgs, utils, ... }:

let
  cfg = config.services.soketi;
  json = pkgs.formats.json {};

  inherit (lib)
    mkIf
    mkOption
    mkEnableOption
    types
    catAttrs
    collect
    isAttrs
    isString
    optionals
    optionalString
  ;
in
{
  options.services.soketi = {

    enable = mkEnableOption ''
      soketi, an open-source Pusher server replacement
    '';

    settings = mkOption {
      description = ''
      '';

      default = {};

      type = types.submodule {
        freeformType = json.type;

        options = {
          port = mkOption {
            type = types.port;
            default = 6001;
            description = ''
              The port to listen for client connections on.
            '';
          };

          "appManager.array.apps" = mkOption {
            type =
              types.listOf
                (types.submodule {
                  freeformType = json.type;

                  options = {
                    id = mkOption {
                      type = types.str;
                      description = ''
                      '';
                    };
                    key = mkOption {
                      type = types.str;
                      description = ''
                      '';
                    };
                    # secret = mkOption {
                    #   type = types.str;
                    #   description = ''
                    #   '';
                    # };
                    maxConnections = mkOption {
                      type = types.int;
                      default = -1;
                      description = ''
                      '';
                    };
                    enableClientMessages = mkOption {
                      type = types.bool;
                      default = false;
                      description = ''
                      '';
                    };
                  };
                });
            description = ''
            '';
          };
          ssl = {
            certPath = mkOption {
              type = types.str;
              default = "";
              description = ''
              '';
            };
            keyPath = mkOption {
              type = types.str;
              default = "";
              description = ''
              '';
            };
            passphrase = mkOption {
              type = types.str;
              default = "";
              description = ''
              '';
            };
            caPath = mkOption {
              default = "/etc/ssl/certs/ca-certificates.crt";
              type = types.str;
              description = ''
              '';
            };
          };
        };
      };
    };
  };

  config = mkIf cfg.enable {
    systemd.services.soketi =
      let
        isSecret = v: isAttrs v && v ? _secret && isString v._secret;
        secretPaths = catAttrs "_secret" (collect isSecret cfg.settings);
      in
      {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        path = [ pkgs.jq ];
        serviceConfig = {
          Type = "simple";
          User = "soketi";
          Group = "soketi";
          DynamicUser = true;
          Restart = "always";
          RuntimeDirectory = "soketi";
          RuntimeDirectoryMode = 0700;
          Environment = [
            "HOME=/run/soketi"
            "SOKETI_SHUTDOWN_GRACE_PERIOD=10000"
          ];
          CapabilityBoundingSet = "";
          PrivateDevices = true;
          PrivateMounts = true;
          PrivateUsers = true;
          ProtectClock = true;
          ProtectControlGroups = true;
          ProtectHome = true;
          ProtectHostname = true;
          ProtectKernelLogs = true;
          ProtectKernelModules = true;
          ProtectKernelTunables = true;
          ProtectProc = "invisible";
          ProcSubset = "pid";
          RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
          RestrictRealtime = true;
          RestrictNamespaces = true;
          LockPersonality = true;
          SystemCallArchitectures = "native";

          LoadCredential =
            # map (p: "${baseNameOf p}:${p}") secretPaths
            # ++
            optionals (cfg.settings.ssl.certPath != "" && cfg.settings.ssl.keyPath != "") [
              "ssl_cert:${cfg.settings.ssl.certPath}"
              "ssl_key:${cfg.settings.ssl.keyPath}"
            ];

          ExecStartPre =
            let
              replaceSecrets = pkgs.writeShellScript "replace-secrets" ''
                ${utils.genJqSecretsReplacementSnippet
                    cfg.settings
                    "/run/soketi/soketi.json"}
              '';
            in "+${replaceSecrets}";
        };
        script = # optionalString (cfg.settings.ssl.certPath != "" && cfg.settings.ssl.keyPath != "") ''
        #   jq '.ssl.certPath = $ENV.CREDENTIALS_DIRECTORY + "/ssl_cert" | .ssl.keyPath = $ENV.CREDENTIALS_DIRECTORY + "/ssl_key"' /run/soketi/soketi.json > /run/soketi/soketi.json.tmp
        #   mv /run/soketi/soketi.json.tmp /run/soketi/soketi.json
        # '' +
        ''
          ${pkgs.soketi}/bin/soketi start --config=/run/soketi/soketi.json
        '';
      };
  };
}
