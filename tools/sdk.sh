#!/usr/bin/env bash
set -euo pipefail
: "${SDK_KIT:?missing kit directory}"
export PYTHONDONTWRITEBYTECODE=1
if [[ ! -e "$SDK_KIT" && ! -L "$SDK_KIT" ]]; then
  mkdir -p -- "$(dirname -- "$SDK_KIT")"
  mkdir -- "$SDK_KIT"
  # Fetch every release asset so the closed inventory also catches extras.
  gh release download sdk-v0.12.0 --repo OpenDRP/opendrp --dir "$SDK_KIT"
fi
wheel=$(python -B -m tools.sdk "$SDK_KIT")
cmp sdk.lock "$SDK_KIT/SHA256SUMS"
(cd "$SDK_KIT" && sha256sum --check SHA256SUMS)
python -m pip install --require-hashes -r "$SDK_KIT/requirements.txt" -r requirements-test.txt
python -m pip install --no-deps --no-index "$SDK_KIT/$wheel"
python -m pip check
python -B -m unittest discover -s "$SDK_KIT"
