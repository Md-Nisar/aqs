#!/usr/bin/env bash
# Looks for known vulnerabilities in aqs:local and in every image that the Compose files use.
# Lists the high and critical ones that have a fix. Fails for critical ones, and in our own
# image for high ones too. Exceptions are in .trivyignore.yaml.
set -euo pipefail
cd "$(dirname "$0")/.."

TRIVY=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The scanner gets a copy of our image, not access to Docker.
docker save aqs:local -o "$tmp/aqs.tar"
chmod 755 "$tmp"; chmod 644 "$tmp/aqs.tar"
docker volume create aqs-scan >/dev/null

scan() { # severities that fail, then what to scan
    local fail=$1; shift
    # shellcheck disable=SC2086
    trivy() {
        docker run --rm ${SCAN_DOCKER_ARGS:-} -v aqs-scan:/root/.cache -v "$tmp:/in:ro" \
            -v "$PWD/.trivyignore.yaml:/ignore.yaml:ro" "$TRIVY" image --quiet --scanners vuln \
            --ignore-unfixed --ignorefile /ignore.yaml "$@"
    }
    trivy --severity HIGH,CRITICAL "$@"
    trivy --severity "$fail" --exit-code 1 "$@" >/dev/null
}

images=$(sed -nE 's/^ *image: *([^ ]+@sha256:[0-9a-f]{64}).*/\1/p' compose.yaml compose.*.yaml | sort -u)
[ -n "$images" ]
bad=()
echo "== aqs:local"
scan HIGH,CRITICAL --input /in/aqs.tar || bad+=(aqs:local)
for image in $images; do
    echo "== $image"
    scan CRITICAL --image-src remote "$image" || bad+=("$image")
done
if [ ${#bad[@]} -gt 0 ]; then
    printf 'FAILED: %s\n' "${bad[@]}"
    exit 1
fi
echo "no vulnerabilities that must be fixed"
