{ lib
, buildPythonPackage
, fetchFromGitHub
, unstableGitUpdater
, poetry-core
, nixops
}:

buildPythonPackage {
  pname = "nixops-encrypted-links";
  version = "unstable-2021-02-16";
  pyproject = true;

  src = fetchFromGitHub {
    owner = "talyz";
    repo = "nixops-encrypted-links";
    rev = "fac1bbf61804297dde599b9e13c1d0e55a9c08a0";
    hash = "sha256-VCHf2bUa58JpFuW7RGw9ULymBBOjY3YNvJvhQCTnDNY=";
  };

  postPatch = ''
    substituteInPlace pyproject.toml \
    --replace poetry.masonry.api poetry.core.masonry.api \
    --replace "poetry>=" "poetry-core>="
  '';

  nativeBuildInputs = [
    poetry-core
  ];

  buildInputs = [
    nixops
  ];

  pythonImportsCheck = [ "nixops_encrypted_links" ];

  passthru.updateScript = unstableGitUpdater {};

  meta = with lib; {
    description = "EncryptedLinksTo from Nixops 1 module port";
    homepage = "https://github.com/nix-community/nixops-encrypted-links";
    license = licenses.mit;
    maintainers = with maintainers; [ ];
  };
}
