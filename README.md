# OpenDRP connectors

Independent packages for a single OpenDRP installation. Each package owner maintains the adapter, tests, upstream terms, locked requirements and change history. Code is licensed under AGPL-3.0. Keep the license, copyright notices, source revision and upstream attribution when moving code. Provider data is subject to separate terms.

## Inventory and availability

Run `python -m tools.catalog` with the SDK installed to validate the local catalog. Entries under `catalog/` document providers whose permissions have yet to be confirmed. Their local tests and data transformations do not grant access. Shodan and Netlas under `packages/` model function selection and shared quotas offline only. Neither package may be released or activated.

HIBP and the separate URLhaus, OpenPhish and Ransomware.live packages require a compatible verified release, consent and individual approval. Feed workers only process an authorized local snapshot. Each uses a separate read-only mount and budget. No package is enabled by default.

## Build and check

Use Python 3.12. Obtain the SDK kit from the platform maintainer and verify its SHA256SUMS against the trusted release. Set SDK_KIT to its absolute path. Install requirements.txt with pip --require-hashes, then install the matching wheel with --no-index --no-deps. Install requirements-test.txt with --require-hashes for development. Run python -m pytest tests template and python -m unittest discover -s "$SDK_KIT". Use python -m tools.package example "$SDK_KIT" build/example and docker build build/example/context. Use a fresh output directory for each build.

## Package format

Copy template into packages/<id>. Keep the shared Dockerfile. connector.yaml uses the JSON subset of YAML 1.2 with unique fields. Declare schema, protocol, SDK, platform and package versions independently. Each package uses a unique lowercase hyphenated name, the corresponding ghcr.io/opendrp/opendrp-connectors/<id> image, state "stateless", a closed list of settings and unique functions. The template lists every required field for each function. Declare terms, review interval (UTC calendar days), evidence, data recipients, usage limits, retention, display and attribution by API and plan. Use unverified if evidence is incomplete. A manifest cannot authorize use or run commands.

Each catalog record is created after the build, with its immutable image digest. Activation requires an independent operator decision for the reviewed record, appropriate credentials and a verified entitlement for licensed plans. Deny unknown versions and expired reviews. Never include secrets in files or artifacts.

## Independent releases

Protect main and package tags such as `hibp-v*`. Require `ci-required` on main. CI builds the SDK from a pinned OpenDRP commit, checks `sdk.lock` and passes that same kit to all selected packages. Update the checkout SHA and review the SDK checksums together. A provider release still requires the matching published SDK. The CI artifacts contain validation evidence only. Do not use a CI build as a published provider. Shared changes test every provider. Package-only changes test the affected packages.

A tag of the form `<package>-v<version>` must match the manifest and a successful push CI run on current main. The release workflow scans and runs the candidate by digest. Keep the candidate in the registry while its digest is referenced. A versioned release contains the package archive, checks, OCI index, attestation descriptor and catalog fragment. Verify these together before activation. For rollback, restore the previously verified fragment and its digest or remove the selection if none existed. Never change an existing version.
