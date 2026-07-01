{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.prometheus.exporters.statsd;
in {
  port = 9102;

  extraOpts = {
    statsdListenAddress = lib.mkOption {
      type = lib.types.str;
      default = "0.0.0.0";
      example = "localhost";
      description = ''
        The address on which to receive statsd metrics lines.
      '';
    };
    statsdListenUDPPort = lib.mkOption {
      type = with lib.types; nullOr port;
      default = 9125;
      description = ''
        The UDP port on which to receive statsd metrics lines.
      '';
      apply = x: lib.optionalString (x != null) "${cfg.statsdListenAddress}:${toString x}";
    };
    statsdListenTCPPort = lib.mkOption {
      type = with lib.types; nullOr port;
      default = 9125;
      description = ''
        The TCP port on which to receive statsd metrics lines.
      '';
      apply = x: lib.optionalString (x != null) "${cfg.statsdListenAddress}:${toString x}";
    };
    statsdMappingConfig = lib.mkOption {
      type = with lib.types; nullOr attrs;
      default = null;
      example = lib.literalExpression ''
        {
          mappings = [
            {
              match = "test.dispatcher.*.*.*";
              name = "dispatcher_events_total";
              labels = {
                processor = "$1";
                action = "$2";
                outcome = "$3";
                job = "test_dispatcher";
              };
            }
            {
              match = "*.signup.*.*";
              name = "signup_events_total";
              labels = {
                provider = "$2";
                outcome = "$3";
                job = "\''${1}_server";
              };
            }
          ];
        }
      '';
      description = ''
        Metric mapping configuration.
      '';
      apply = attrs:
        if attrs != null then
          pkgs.runCommandLocal "statsd-mapping-config.json" {
            json = builtins.toJSON attrs;
            passAsFile = [ "json" ];
          } ''
            cp $jsonPath $out
            ${pkgs.prometheus-statsd-exporter}/bin/statsd_exporter --check-config --statsd.mapping-config=$out
          ''
        else
          null;
    };
    logLevel = lib.mkOption {
      type = lib.types.enum [ "debug" "info" "warn" "error" ];
      default = "info";
      description = ''
        Only log messages with the given severity or above.
      '';
    };
    logFormat = lib.mkOption {
      type = lib.types.enum [ "logfmt" "json" ];
      default = "logfmt";
      description = ''
        Output format of log messages.
      '';
    };
  };

  serviceOpts = {
    serviceConfig = {
      ExecStart =
        ''
          ${pkgs.prometheus-statsd-exporter}/bin/statsd_exporter \
            --web.listen-address ${cfg.listenAddress}:${toString cfg.port} \
            --statsd.listen-udp=${lib.escapeShellArg cfg.statsdListenUDPPort} \
            --statsd.listen-tcp=${lib.escapeShellArg cfg.statsdListenTCPPort} \
            --log.format=${lib.escapeShellArg cfg.logFormat} \
            --log.level=${lib.escapeShellArg cfg.logLevel} \
            ${lib.optionalString (cfg.statsdMappingConfig != null) "--statsd.mapping-config=${cfg.statsdMappingConfig}"} \
            ${lib.concatStringsSep " " cfg.extraFlags}
        '';
    };
  };
}
