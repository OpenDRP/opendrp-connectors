#!/usr/bin/env bash
# Inspect, load and test the same runtime. No registry output.
set -euo pipefail
out=$1
verifier=$2
package=$3
[[ $package =~ ^[a-z0-9-]+$ ]] || exit 2
revision=$(git rev-parse HEAD)
docker buildx build --platform linux/amd64 \
  --label "org.opencontainers.image.revision=$revision" \
  --sbom=true --provenance=mode=max --metadata-file "$out/meta.json" \
  --output "type=oci,name=localhost/opendrp/$package,dest=$out/layout,tar=false,compression=gzip" \
  "$out/context"
python "$verifier" "$out/layout" "$out/meta.json" "$revision" "$out/evidence"
python -m tools.candidate "$out" "$package"
