#!/usr/bin/env bash
# Run this before the first pull of a job from Docker Hub.
#
# The hosted runners come signed in to Docker Hub with an account of GitHub, which spares
# the job the limit for pulls without a sign-in (counted per IP address). While Docker Hub
# refuses that account (401, then 429 "too many failed login attempts"), every pull and
# build fails, although the same pull works without a sign-in.
#
# So the job asks for the manifest of a small pinned image and signs out of Docker Hub only
# when the token service of Docker Hub refuses it. Any other error (network, registry)
# leaves the sign-in alone. Sign-ins to other registries stay, and nothing of the Docker
# configuration is printed.
set -euo pipefail

image="docker.io/library/registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
refused='https://auth\.docker\.io/token[^ ]*: (401|403|429) '

request() { timeout 60 docker buildx imagetools inspect --raw "$image" 2>&1; }

for attempt in 1 2 3; do
  if error="$(request)"; then
    echo "Docker Hub serves this runner as it is set up"
    exit 0
  fi
  if [[ "$error" =~ $refused ]]; then
    echo "Docker Hub refuses the sign-in of this runner (status ${BASH_REMATCH[1]})"
    docker logout
    if error="$(request)"; then
      echo "::notice::Docker Hub refuses the sign-in of the runner; this job pulls without one"
    else
      echo "::warning::Docker Hub does not serve this runner without a sign-in either: ${error##*$'\n'}"
    fi
    exit 0
  fi
  echo "attempt ${attempt}: no answer from Docker Hub: ${error##*$'\n'}"
  sleep $((attempt * 5))
done
echo "::warning::Docker Hub could not be checked; the sign-in of the runner stays"
