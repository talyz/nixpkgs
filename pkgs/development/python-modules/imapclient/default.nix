{
  lib,
  buildPythonPackage,
  fetchFromGitHub,
  setuptools,
  six,
  pytestCheckHook,
}:

buildPythonPackage rec {
  pname = "imapclient";
  version = "4.1.0";
  pyproject = true;

  src = fetchFromGitHub {
    owner = "mjs";
    repo = "imapclient";
    tag = version;
    hash = "sha256-ISlu27FRFHNvPaMyvtCY3izwYDx9Vd5BXTWjklZ5+ZE=";
  };

  build-system = [ setuptools ];

  propagatedBuildInputs = [ six ];

  nativeCheckInputs = [ pytestCheckHook ];

  preCheck = ''
    # NIX_SSL_CERT_FILE is set to an invalid path (/no-cert-file.crt)
    # by default and overrides SSL_CERT_FILE when it's set. This
    # results in the tests relying on modifying SSL_CERT_FILE failing.
    unset NIX_SSL_CERT_FILE
  '';

  pythonImportsCheck = [
    "imapclient"
    "imapclient.response_types"
    "imapclient.exceptions"
    "imapclient.testable_imapclient"
    "imapclient.tls"
  ];

  meta = {
    homepage = "https://imapclient.readthedocs.io";
    description = "Easy-to-use, Pythonic and complete IMAP client library";
    license = lib.licenses.bsd3;
    maintainers = with lib.maintainers; [
      almac
      dotlambda
    ];
  };
}
