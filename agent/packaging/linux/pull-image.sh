#!/usr/bin/env bash
# Pulls a test image, for CI. Registries refuse shared runners that have pulled
# too much, so it tries each name given in turn, and goes round again after a
# wait. The first argument is the name the image is tagged with afterwards.
#
#   packaging/linux/pull-image.sh <tag> <image>...
set -euo pipefail
tag="${1:?usage: pull-image.sh <tag> <image>...}"
shift
for wait in 10 20 40 60 0; do
  for image in "$@"; do
    if docker pull --quiet "$image"; then
      docker tag "$image" "$tag"
      exit 0
    fi
  done
  sleep "$wait"
done
echo "::error::couldn't pull any of: $*"
exit 1
