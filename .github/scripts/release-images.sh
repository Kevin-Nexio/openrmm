#!/usr/bin/env bash
# Succeeds once the server and console images of a release tag are ready:
# "Container images" (images.yml), which the same tag push starts, has passed
# with its vulnerability scans, and each image is in the registry with a
# provenance that names this tag and commit.
#
# release.yml runs it before the job that asks for approval. v0.15.0 was
# approved and published while its images had failed to build, so nobody could
# install it.
#
# Usage: release-images.sh <owner/repo> <tag> <commit>
#   WAIT_MINUTES   how long to wait for the run to finish (default 60)
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 <owner/repo> <tag> <commit>" >&2
  exit 2
fi
repo=$1 tag=$2 commit=$3
owner=${repo%%/*}
wait_minutes=${WAIT_MINUTES:-60}

waited=0
while :; do
  run=$(gh run list --repo "$repo" --workflow images.yml --event push --commit "$commit" \
    --json databaseId,status,conclusion,headBranch \
    | jq -c --arg tag "$tag" '[.[] | select(.headBranch == $tag)][0] // empty')
  if [ -n "$run" ] && [ "$(jq -r .status <<<"$run")" = completed ]; then
    break
  fi
  if [ "$waited" -ge "$wait_minutes" ]; then
    echo "::error::no finished Container images run for $tag after $wait_minutes minutes"
    exit 1
  fi
  sleep 60
  waited=$((waited + 1))
done
conclusion=$(jq -r .conclusion <<<"$run")
if [ "$conclusion" != success ]; then
  echo "::error::Container images for $tag ended '$conclusion' (run $(jq -r .databaseId <<<"$run")): fix it, then re-run this job"
  exit 1
fi

for name in server frontend; do
  image="ghcr.io/${owner,,}/openrmm-$name"
  digest=$(docker buildx imagetools inspect "$image:${tag#v}" --format '{{json .Manifest}}' | jq -r .digest)
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::no digest for $image:${tag#v}"; exit 1; }
  built=$(gh attestation verify "oci://$image@$digest" --repo "$repo" \
    --cert-identity "https://github.com/$repo/.github/workflows/images.yml@refs/tags/$tag" \
    --deny-self-hosted-runners --format json \
    --jq '[.[].verificationResult.signature.certificate.sourceRepositoryDigest] | unique | join(" ")')
  [ "$built" = "$commit" ] || { echo "::error::$image@$digest: built from '$built', not $commit"; exit 1; }
  echo "$image:${tag#v}@$digest is ready"
done
