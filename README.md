# OpenDRP connectors

Independent packages for a single OpenDRP installation. Each package owner maintains the adapter, tests, upstream terms, locked requirements and change history.

**Source-available under the [Elastic License 2.0](LICENSE).** Askar Dyussekeyev licenses the original OpenDRP work in this revision. See [license scope and earlier releases](LICENSING.md) and [attribution](NOTICE). Earlier AGPL copies keep their terms. Provider access, data use and redistribution require separate authorization.

Version 0.2.0 is available for [HIBP](https://github.com/OpenDRP/opendrp-connectors/releases/tag/hibp-v0.2.0), [URLhaus](https://github.com/OpenDRP/opendrp-connectors/releases/tag/urlhaus-v0.2.0), [OpenPhish](https://github.com/OpenDRP/opendrp-connectors/releases/tag/openphish-v0.2.0) and [Ransomware.live](https://github.com/OpenDRP/opendrp-connectors/releases/tag/ransomware-live-v0.2.0). The new platform line does not support 0.1.x packages. Review and approve the new packages before enabling them. The SDK lock matches the [official SDK 0.12.0 release](https://github.com/OpenDRP/opendrp/releases/tag/sdk-v0.12.0). CI rebuilds that kit from the same pinned platform commit.

See [Contributing](CONTRIBUTING.md) for feedback and local development.

## Inventory and availability

Run `python -m tools.catalog` with the SDK installed to validate the local catalog. Entries under `catalog/` document providers whose permissions have yet to be confirmed. Their local tests and data transformations do not grant access. Shodan and Netlas under `packages/` model function selection and shared quotas offline only. Neither package may be released or activated.

HIBP and the separate URLhaus, OpenPhish and Ransomware.live packages require a compatible verified release, consent and individual approval. Feed workers only process an authorized local snapshot. Each uses a separate read-only mount and budget. No package is enabled by default.

## Build and check

Use Python 3.12 in a fresh virtual environment. Export SDK_KIT as the absolute path to an existing, verified kit outside the checkout. Run `bash tools/sdk.sh` from the repository root. An existing directory is verified in place. A missing directory triggers a download from the exact sdk-v0.12.0 release. The check requires LICENSE, requirements.txt, test_contract.py, opendrp_connector_sdk-0.12.0-py3-none-any.whl and SHA256SUMS. It compares all four payloads with sdk.lock before installation, checks dependencies and runs the portable SDK tests.

Run `python -m tools.catalog` and `python -m pytest -q tests template packages`. Use python -m tools.package example "$SDK_KIT" build/example and docker build build/example/context. Use a fresh output directory for each build.

## Package format

Copy template into packages/<id>. Keep the shared Dockerfile. connector.yaml uses the JSON subset of YAML 1.2 with unique fields. Declare schema, protocol, SDK, platform and package versions independently. Each package uses a unique lowercase hyphenated name, the corresponding ghcr.io/opendrp/opendrp-connectors/<id> image, state "stateless", a closed list of settings and unique functions. The template lists every required field for each function. Declare terms, review interval (UTC calendar days), evidence, data recipients, usage limits, retention, display and attribution by API and plan. Use unverified if evidence is incomplete. A manifest cannot authorize use or run commands.

Each catalog record is created after the build, with its immutable image digest. Activation requires an independent operator decision for the reviewed record, appropriate credentials and a verified entitlement for licensed plans. Deny unknown versions and expired reviews. Never include secrets in files or artifacts.

## Independent releases

Protect main and package tags such as `hibp-v*`. Require `ci-required` on main. CI builds the SDK from a pinned OpenDRP commit, checks `sdk.lock` and passes that same kit to all selected packages. Update the checkout SHA and review the SDK checksums together. A provider release still requires the matching published SDK. The CI artifacts contain validation evidence only. Do not use a CI build as a published provider. Shared changes test every provider. Package-only changes test the affected packages.

A tag of the form `<package>-v<version>` must match the manifest and a successful push CI run on current main. The release workflow scans and runs the candidate by digest. Keep the candidate in the registry while its digest is referenced. A versioned release contains the package archive, checks, OCI index, attestation descriptor and catalog fragment. Verify these together before activation. For rollback, restore the previously verified fragment and its digest or remove the selection if none existed. Never change an existing version.
