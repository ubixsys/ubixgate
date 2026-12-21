#!/usr/bin/env bash
# keycloak.sh: run token exchange against a real Keycloak in a container, with the realm in
# test/keycloak. Used by the keycloak CI job; runs anywhere with Docker. Publishes no host
# ports and uses its own network.
#
# Everything here is throwaway: the admin password and the client secrets are fixed values
# for a container that lives for one run on a private network.
set -euo pipefail

suffix="${CI_JOB_ID:-local$$}"
net="ubixgate-keycloak-$suffix"
kc="ubixgate-keycloak-$suffix"
KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.4}"
GO_IMAGE="${GO_IMAGE:-golang:1.27}"

cleanup() {
	local rc=$?
	[ "$rc" -eq 0 ] || docker logs --tail 80 "$kc" 2>&1 | sed 's/^/keycloak: /' || true
	docker rm -f "$kc" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	exit "$rc"
}
trap cleanup EXIT

docker network create "$net" >/dev/null
docker run -d --name "$kc" --network "$net" --network-alias keycloak \
	-v "$PWD/test/keycloak:/opt/keycloak/data/import:ro" \
	-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin-pass \
	"$KEYCLOAK_IMAGE" start-dev --import-realm >/dev/null
docker exec "$kc" /opt/keycloak/bin/kc.sh --version 2>/dev/null | head -1 || true

mkdir -p "$HOME/.cache/ubixgate-go"
docker run --rm --network "$net" -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" \
	-v "$HOME/.cache/ubixgate-go:/cache" \
	-e HOME=/tmp -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOFLAGS=-buildvcs=false \
	-e KEYCLOAK_URL=http://keycloak:8080 \
	"$GO_IMAGE" go test -count=1 -v -run TestKeycloak ./test | tee keycloak-output.txt
grep -qF -- "--- PASS: TestKeycloak" keycloak-output.txt || { echo "keycloak: TestKeycloak did not pass"; exit 1; }
echo "keycloak: token exchange worked against Keycloak."
