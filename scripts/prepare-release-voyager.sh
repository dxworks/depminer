#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:?Usage: prepare-release-voyager.sh <version>}"

# The platforms and their syft/trivy assets
. "$(cd "$(dirname "$0")" && pwd)/voyager-platforms.sh"

# Pinned tool versions bundled into the Voyager instrument.
SYFT_VERSION="1.58.0"
TRIVY_VERSION="0.77.0"

# Official sha256 checksums for the pinned versions, taken from each project's release
# checksums file (syft_<v>_checksums.txt / trivy_<v>_checksums.txt on the GitHub release).
# Bump these together with the versions above — a version bump without new checksums
# fails fast with "no pinned checksum".
CHECKSUMS="
8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8  syft_1.58.0_linux_amd64.tar.gz
3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2  syft_1.58.0_linux_arm64.tar.gz
2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4  syft_1.58.0_darwin_amd64.tar.gz
24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053  syft_1.58.0_darwin_arm64.tar.gz
ded1dc54ffa38b527ec49d075ae3725ed1b772582c0388a848cfdaebbae73d5f  syft_1.58.0_windows_amd64.zip
c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  trivy_0.77.0_Linux-64bit.tar.gz
fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595  trivy_0.77.0_Linux-ARM64.tar.gz
80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7  trivy_0.77.0_macOS-64bit.tar.gz
83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5  trivy_0.77.0_macOS-ARM64.tar.gz
a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb  trivy_0.77.0_windows-64bit.zip
"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Download <base>/<asset> to <dest> and verify it against the pinned checksum above.
fetch_verified() {
  local base="$1" asset="$2" dest="$3" expected actual
  echo "fetching ${asset}"
  curl -fsSL "${base}/${asset}" -o "$dest"
  expected="$(printf '%s\n' "$CHECKSUMS" | awk -v a="$asset" '$2 == a {print $1}')"
  if [ -z "$expected" ]; then
    echo "ERROR: no pinned checksum for ${asset} - update CHECKSUMS when bumping versions" >&2
    exit 1
  fi
  actual="$(sha256 "$dest")"
  if [ "$actual" != "$expected" ]; then
    echo "ERROR: checksum mismatch for ${asset}" >&2
    echo "  expected: ${expected}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi
}

# Start from a clean slate: zip -r appends into an existing archive, and stale files
# in a leftover staging dir would otherwise survive local re-runs.
rm -rf depminer depminer-voyager.zip

mkdir -p depminer/results/depminer depminer/results/syft depminer/results/trivy depminer/bin
mkdir -p depminer/lib/templates
cp README.md depminer/README.md
cp PREP_GUIDE.md depminer/PREP_GUIDE.md
cp target/depminer.jar depminer/depminer.jar
cp instrument.yml depminer/instrument.yml
cp instrument.v2.yml depminer/instrument.v2.yml

# The tool's version, from the release tag, in both manifests (V1 and V2)
for f in depminer/instrument.yml depminer/instrument.v2.yml; do
  awk -v v="$VERSION" '!/^version:/ {print} /^name:/ {print "version: " v}' "$f" > "$f.tmp"
  mv "$f.tmp" "$f"
done

cp depminer.yml depminer/depminer.yml
cp sanitize.yml depminer/sanitize.yml
cp .ignore.yml depminer/.ignore.yml
cp lib/*.py depminer/lib
cp lib/templates/*.html depminer/lib/templates
cp dependency-manager-map.yml depminer/dependency-manager-map.yml

cp bin/syft-wrapper.sh depminer/bin/syft-wrapper.sh
cp bin/syft-wrapper.ps1 depminer/bin/syft-wrapper.ps1
cp bin/trivy-wrapper.sh depminer/bin/trivy-wrapper.sh
cp bin/trivy-wrapper.ps1 depminer/bin/trivy-wrapper.ps1
chmod +x depminer/bin/*.sh

# --- Syft and Trivy binaries: one self-contained executable per tool and platform ---
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Download <base>/<asset>, verify it, and install its <tool> executable as <dest>.
install_tool() {
  local base="$1" asset="$2" tool="$3" dest="$4"
  rm -rf "$WORK/x" && mkdir "$WORK/x"
  fetch_verified "$base" "$asset" "$WORK/$asset"
  case "$asset" in
    *.zip) unzip -o -q "$WORK/$asset" "$tool.exe" -d "$WORK/x"; mv "$WORK/x/$tool.exe" "$dest" ;;
    *)     tar -xzf "$WORK/$asset" -C "$WORK/x" "$tool"; mv "$WORK/x/$tool" "$dest" ;;
  esac
  rm -f "$WORK/$asset"
  chmod +x "$dest"
}

sbase="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}"
tbase="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
while read -r platform suffix syft_tail trivy_tail; do
  [ -n "$platform" ] || continue
  install_tool "$sbase" "syft_${SYFT_VERSION}_${syft_tail}"   syft  "depminer/bin/syft-${suffix}"
  install_tool "$tbase" "trivy_${TRIVY_VERSION}_${trivy_tail}" trivy "depminer/bin/trivy-${suffix}"
done <<< "$VOYAGER_PLATFORMS"

zip -r depminer-voyager.zip depminer
