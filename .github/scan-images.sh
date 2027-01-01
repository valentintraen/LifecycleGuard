#!/bin/sh
# Search the images of the installation for known CVEs: see "CVEs of the images" in docs/architecture.md.
# usage: .github/scan-images.sh IMAGE...    The images are already on this machine.
set -eu
cd "$(dirname "$0")"
[ $# -gt 0 ] || { echo "No image to scan." >&2; exit 2; }

SCANNED=$(mktemp -d)
export SCANNED
trap 'rm -rf "$SCANNED"' EXIT
chmod 755 "$SCANNED"
grype() { docker compose --file tools/compose.yaml run --rm --quiet-pull -T grype "$@"; }

scan() {
  docker save --output "$SCANNED/$2.tar" "$1"
  chmod 644 "$SCANNED/$2.tar"
  grype "docker-archive:/scanned/$2.tar" --output json --quiet > "$SCANNED/$2.json"
}

grype db update >&2
number=0 running=""
for image in "$@"; do
  number=$((number + 1))
  scan "$image" "$number" &
  running="$running $!"
  set -- "$@" "$image=$SCANNED/$number.json"
  shift
done
for one in $running; do wait "$one"; done # a scan that fails stops everything
python3 scan_images.py image-cves.toml "$@"
