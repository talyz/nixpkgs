{ lib
, buildPythonPackage
, fetchFromGitHub
, unstableGitUpdater
, poetry-core
, boto
, boto3
, nixops
, nixos-modules-contrib
, typing-extensions
}:

buildPythonPackage {
  pname = "nixops-aws";
  version = "unstable-2024-02-29";
  pyproject = true;

  src = fetchFromGitHub {
    owner = "talyz";
    repo = "nixops-aws";
    rev = "898383bf903ab1dcdd824e39a3e8101bdb5438aa";
    hash = "sha256-6zLZf16+Bria81rlOXH/4XU81zoKlSewLljl1lN0gv8=";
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

  propagatedBuildInputs = [
    (boto.overridePythonAttrs (
      _: {
        patches = [ ./boto-endpoints.patch ];
      }
    ))
    boto3
    nixos-modules-contrib
    typing-extensions
  ];

  pythonImportsCheck = [ "nixops_aws" ];

  passthru.updateScript = unstableGitUpdater {};

  meta = with lib; {
    description = "AWS plugin for NixOps";
    homepage = "https://github.com/NixOS/nixops-aws";
    license = licenses.lgpl3Only;
    maintainers = nixops.meta.maintainers;
  };
}
