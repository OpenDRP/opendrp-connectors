# OpenDRP connectors

## Licensing and distribution

Before adding or changing a file, snippet, fixture, template, font or image,
record the source, exact revision or hash, author, license and permission for
the intended use and distribution. Check original terms and permissions for
material from issues, forks and generators. Public access, missing headers,
AI output and blank scanner fields do not establish rights.

Keep the approved [Elastic License 2.0](LICENSE) (SPDX `Elastic-2.0`) unchanged
for the original work covered by [LICENSING.md](LICENSING.md). Add no extra
restrictions, logos or metadata to LICENSE. Give recipients of any covered
part the terms and accessible notices. Mark modified copies prominently.
Preserve earlier release terms and third-party rights. Never apply ELv2 to
someone else's files or assume it covers an entire OS, library, document
or report. Check data, keys, APIs, logos and other third-party rights separately.

Review the actual MIT, BSD, ISC, Apache-2.0, SIL OFL, CC BY or other terms
for each component. For GPL, AGPL, LGPL, MPL and other restrictions, examine
how parts are combined, distributed, modified and used over a network.
Check source obligations and library replacement and debugging rights where
applicable. Decide compatibility per use and artifact.

### Checks by change

- **Documentation only.** For a typo that leaves rights and contents unchanged,
  check the affected facts and links. Rebuild only outputs affected by a change.
- **Adapters, fixtures or catalog.** Trace the HIBP adapter and tests to the
  platform revision in [NOTICE](NOTICE). Preserve adaptation credits, changes,
  the [CC BY 4.0 text](licenses/CC-BY-4.0.txt) for adapted API examples and
  visible linked credit for HIBP results. Use offline fixtures only, with
  no live credentials or provider calls.
  Review `template/`, `connector.yaml` files and plan records together.
  Check each function's evidence, review dates, recipients, retention, usage
  and attribution. Adapter rights and catalog flags grant no provider access
  or permission to redistribute data. Keep unverified and offline-only entries
  out of releases.
- **SDK or contract.** Use the approved immutable OpenDRP platform revision
  and matching SDK release. Check the CI sparse checkout and imports. Keep
  rehearsal kits separate from published assets. Match the manifest contract,
  SDK version, requirements and shared Dockerfile against their approved inputs.
  Reject drift in `sdk.lock`, `SHA256SUMS` or the exact kit (one wheel,
  `LICENSE`, `requirements.txt`, `test_contract.py` and `SHA256SUMS`).
  Check the wheel's five modules, METADATA Version, License-Expression
  (`Elastic-2.0`), License-File (`LICENSE`), embedded license and RECORD.
- **Dependency, lockfile, base image, packaging or delivery changes.** Compare
  actual contents before and after, including transitive, embedded and native
  parts and files hidden in lower layers. Separate build-only tools from
  delivered components. Update `licenses/runtime.json`, `licenses/sources.json`,
  required texts, attribution and modification notices together as applicable.

### Local checks and release evidence

From the repository root use Python 3.12 in an isolated environment. Export
`SDK_KIT` as the absolute path to an existing approved kit outside the checkout.
Run `python -B -m tools.sdk "$SDK_KIT"` first. To prepare the environment,
`bash tools/sdk.sh` verifies, installs and tests the kit. A missing directory
triggers a download. With the verified SDK installed, run:

```sh
python -c 'from tools.materials import inputs; inputs()'
python -m tools.catalog
python -m pytest -q tests template packages
```

For each affected package, set `PACKAGE` to its manifest name and `OUT` to a
new, nonexistent absolute path outside the checkout and kit. Use a local
Linux amd64 builder. The candidate helper fetches pinned source materials,
exports OCI locally, verifies it and loads the checked runtime into Docker.

```sh
python -m tools.package "$PACKAGE" "$SDK_KIT" "$OUT"
bash tools/candidate.sh "$OUT" "$PACKAGE"
(cd "$OUT" && sha256sum --check evidence/source.sha256)
docker run --rm --network none "local/$PACKAGE:ci" python -B -c 'import main'
```

Match all eight `source.zip` entries to the source tree, including LICENSE
and NOTICE. Keep the SDK wheel out of this archive. `tools/package.py` builds
it and `tools/candidate.py` uses `tools/proof.py` to check its contents and
checksum against the evidence. In `tools/candidate.sh`, `out` and `package`
are the two positional arguments. The helper runs
`python -m tools.materials "$package" "$out"` before Buildx and
`python -m tools.oci "$out" "$package" "$revision"` with the checkout SHA
after export. Check all layers, SBOM, provenance and `evidence/verified.json`.
Verify the final image's `/usr/share/doc/opendrp/` offline following
[SOURCES.md](licenses/SOURCES.md), including SHA256SUMS and every required
source in `sources.zip`.

Before any external transfer, including a candidate, require complete materials
and recipient access to the exact sources. Require the reviewed package tag,
current main commit, successful push CI and ci-required, and valid provider
reviews. Keep ordinary CI local. In the release workflow, verify the same OCI
graph by digest before transfer and on readback. Bind scan, smoke, archive
and attestations to that digest and commit. Only after those checks succeed,
the release job runs
`python -m tools.proof "$DIGEST" "$RUN" proof "$RUNNER_TEMP/output/evidence/verified.json"`
with the verified CI run ID and archive in `proof/`. Require
`python -m tools.release verify "$PACKAGE" "$DIGEST" proof` and check the
catalog digest and all five assets against `tools/publish.py` before publication.

Block the affected delivery for unresolved provenance, incompatible terms,
missing required texts, unavailable required sources or failed checks. Report
the component, artifact, evidence and remedy. Continue independent checks.
Never disable gates, overwrite a reference hash to hide a mismatch or count
SKIPPED as PASS. CI enforces publication checks.

End the Codex report with one line on applicable licenses, notices updated,
checks run and remaining risks.
