#!/usr/bin/env bash
# Assemble the kit, export locally and verify all layers before any registry write.
set -euo pipefail
out=$1
package=$2
[[ $package =~ ^[a-z0-9-]+$ ]] || exit 2
revision=$(git rev-parse HEAD)
python -m tools.materials "$package" "$out"
docker buildx build --platform linux/amd64 \
  --label "org.opencontainers.image.revision=$revision" \
  --sbom=true --provenance=mode=max --metadata-file "$out/meta.json" \
  --build-context "notices=$out/notices" --build-context "corresponding=$out/corresponding" \
  -f "$out/Dockerfile.delivery" \
  --output "type=oci,name=localhost/opendrp/$package:local-check,dest=$out/layout,tar=false,compression=gzip" \
  "$out/context"
python -m tools.oci "$out" "$package" "$revision"
python -m tools.candidate "$out" "$package"
