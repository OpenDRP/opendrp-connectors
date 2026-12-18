#!/usr/bin/env bash
set -euo pipefail
: "${SDK_KIT:?missing kit directory}"
if [ ! -d "$SDK_KIT" ]; then
  mkdir -p "$SDK_KIT"
  gh release download sdk-v0.11.1 --repo OpenDRP/opendrp --dir "$SDK_KIT" \
    --pattern 'opendrp_connector_sdk-0.11.1-py3-none-any.whl' --pattern requirements.txt \
    --pattern test_contract.py --pattern SHA256SUMS
fi
cmp sdk.lock "$SDK_KIT/SHA256SUMS"
(cd "$SDK_KIT" && sha256sum --check SHA256SUMS)
python -m pip install --require-hashes -r "$SDK_KIT/requirements.txt" -r requirements-test.txt
python -m pip install --no-deps --no-index "$SDK_KIT"/opendrp_connector_sdk-0.11.1-py3-none-any.whl
python -m pip check
python -B -m unittest discover -s "$SDK_KIT"
