{
  lib,
  buildPythonPackage,
  fetchFromGitHub,

  # build-system
  hatchling,

  # dependencies
  azure-identity,
  azure-monitor-ingestion,
  boto3,
  dateparser,
  dnspython,
  elasticsearch-dsl,
  elasticsearch,
  expiringdict,
  geoip2,
  google-api-core,
  google-api-python-client,
  google-auth-httplib2,
  google-auth-oauthlib,
  google-auth,
  imapclient,
  kafka-python-ng,
  lxml,
  mailsuite,
  msgraph-sdk,
  nixosTests,
  opensearch-py,
  publicsuffixlist,
  pygelf,
  pyyaml,
  requests,
  tqdm,
  urllib3,
  xmltodict,

  # test
  pytestCheckHook,
}:

buildPythonPackage rec {
  pname = "parsedmarc";
  version = "11.0.2";
  pyproject = true;

  outputs = [ "out" "dashboard" ];

  src = fetchFromGitHub {
    owner = "domainaware";
    repo = "parsedmarc";
    tag = version;
    hash = "sha256-e7AU09oMV5G56mQXKSYlMVrZ7is5zsa2hmj/770sWig=";
  };

  postPatch = ''
    substituteInPlace pyproject.toml \
      --replace-fail 'requires_python = ">=3.10,<3.15"' ""

    substituteInPlace dashboards/grafana/Grafana-DMARC_Reports.json \
      --replace-fail elasticsearch grafana-opensearch-datasource \
      --replace-fail Elasticsearch OpenSearch

    mkdir $dashboard
    cp dashboards/grafana/Grafana-DMARC_Reports.json $dashboard/DMARC_Reports.json
  '';

  build-system = [
    hatchling
  ];

  pythonRelaxDeps = [
    "elasticsearch"
    "elasticsearch-dsl"
  ];

  dependencies = [
    azure-identity
    azure-monitor-ingestion
    boto3
    dateparser
    dnspython
    elasticsearch
    elasticsearch-dsl
    expiringdict
    geoip2
    google-api-core
    google-api-python-client
    google-auth
    google-auth-httplib2
    google-auth-oauthlib
    imapclient
    kafka-python-ng
    lxml
    mailsuite
    msgraph-sdk
    opensearch-py
    publicsuffixlist
    pygelf
    pyyaml
    requests
    tqdm
    urllib3
    xmltodict
  ];

  nativeCheckInputs = [
    pytestCheckHook
  ];

  disabledTests = [
    # DNS tests
    "test_general_dns_settings_with_defaults"
    "testErrorRaisedAfterRetriesExhausted"
    "testTransientErrorIsRetried"
    "test_doh_query_returns_answers_through_a_shared_httpx_client"
    "test_dot_query_returns_answers_and_passes_the_tls_hostname"

    # Tries to set the timezone
    "testWithoutAssumeUtcNaiveIsLocal"
  ];

  pythonImportsCheck = [ "parsedmarc" ];

  passthru = {
    tests = nixosTests.parsedmarc;
  };

  meta = {
    description = "Python module and CLI utility for parsing DMARC reports";
    homepage = "https://domainaware.github.io/parsedmarc/";
    changelog = "https://github.com/domainaware/parsedmarc/blob/${src.tag}/CHANGELOG.md";
    license = lib.licenses.asl20;
    maintainers = with lib.maintainers; [ talyz ];
    mainProgram = "parsedmarc";
  };
}
