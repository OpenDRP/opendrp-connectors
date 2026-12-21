# License scope

Askar Dyussekeyev licenses the original OpenDRP work in this revision under the
[Elastic License 2.0](LICENSE) (`Elastic-2.0`). This includes the adapters in
`packages/`, the example in `template/`, the offline catalog and transformations
in `catalog/`, the tools, workflows, tests and documentation, subject to the
exceptions below. The first planned releases on this line are version 0.2.0
of HIBP, URLhaus, OpenPhish and Ransomware.live.

Read the full license before using or distributing a copy. Include it and the
[NOTICE](NOTICE) with distributions, retain applicable notices and prominently
identify modified copies. The license limits hosted or managed services,
protects license key functionality where present and preserves trademark rights.

## Adaptations and test material

The HIBP adapter and tests were adapted for independent installation from
[OpenDRP at 61d8c656](https://github.com/OpenDRP/opendrp/tree/61d8c656f0494342a76b58b5b73d3a901c62f108/connectors/hibp).
The same source tree contains the earlier feed processing, provider
normalization and test code used in this repository. The license here applies
to the rights the licensor holds in that work. It does not change the terms
of the earlier tree or cover independent changes in other forks.

The test cases in `packages/hibp/test_hibp.py` and
`packages/hibp/test_runtime.py` use published integration identifiers and
adapted examples from [Have I Been Pwned](https://haveibeenpwned.com/).
See the [API documentation](https://haveibeenpwned.com/API/v3), the
[credit and changes](NOTICE) and the [CC BY 4.0 text](licenses/CC-BY-4.0.txt).
The tests simulate responses locally. Keep the source and credit when
reusing those examples. The test code itself is covered by the project license.

## Separate terms

- A provider name, plan description or `licensed` catalog field does not grant
  access, commercial use, storage, export or redistribution rights. Verify the
  applicable agreement and the operator's permissions before activation.
  Provider data, including locally supplied snapshots, falls outside the
  project license. Preserve required attribution in displayed results.
- Use the license accompanying the exact Connector SDK release. The planned
  0.2.0 packages require the separately versioned SDK 0.12.0. The
  [SDK 0.11.1 sources](https://github.com/OpenDRP/opendrp/blob/sdk-v0.11.1/LICENSE)
  remain under AGPLv3. Do not substitute that wheel in a new release.
- Dependency pins identify separate packages. Python, its bundled components,
  third-party libraries, base images and operating system packages retain
  their own licenses. When distributing a build, supply the notices, license
  texts and corresponding sources required for its actual contents. A source
  archive alone does not account for every component of an image.

## Earlier releases

Copies received under AGPLv3 remain available under their original terms
subject to compliance. See the licenses for
[HIBP 0.1.1](https://github.com/OpenDRP/opendrp-connectors/blob/hibp-v0.1.1/LICENSE),
[URLhaus 0.1.0](https://github.com/OpenDRP/opendrp-connectors/blob/urlhaus-v0.1.0/LICENSE),
[OpenPhish 0.1.0](https://github.com/OpenDRP/opendrp-connectors/blob/openphish-v0.1.0/LICENSE)
and [Ransomware.live 0.1.0](https://github.com/OpenDRP/opendrp-connectors/blob/ransomware-live-v0.1.0/LICENSE).
Use the matching source revision, notices and build inputs for each earlier
artifact. A later release cannot replace those materials.
