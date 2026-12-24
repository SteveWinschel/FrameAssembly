#!/usr/bin/env bash
# FrameAssembly Manifest Checksum Updater
# Stamps release SHA-256 hashes across Homebrew and Scoop manifests.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION=""
SUMS_FILE=""
REPO_ROOT="${DEFAULT_REPO_ROOT}"
TEMP_SUMS=""

show_help() {
    cat <<'EOF'
FrameAssembly Manifest Checksum Updater

Usage:
  ./contrib/packaging/update-checksums.sh [OPTIONS] [VERSION|TAG]

Arguments:
  VERSION | TAG            Release version (e.g. '3.8.0' or 'v3.8.0').
                           If omitted, auto-detected from Cargo.toml.

Options:
  -s, --sums-file <PATH>   Path to local SHA256SUMS.txt file.
                           If omitted, downloads from GitHub Releases for TAG.
  -r, --repo-root <PATH>   Path to repository root (defaults to auto-detected root).
  -h, --help               Show this help message and exit.

Manifests Updated:
  1. Homebrew Formula:     contrib/packaging/homebrew/Formula/frameassembly.rb
  2. Windows Scoop:        contrib/packaging/scoop/frameassembly.json
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            show_help
            exit 0
            ;;
        -s|--sums-file)
            if [[ $# -lt 2 ]]; then
                echo "Error: --sums-file requires a file path argument" >&2
                exit 1
            fi
            SUMS_FILE="$2"
            shift 2
            ;;
        -r|--repo-root|--root)
            if [[ $# -lt 2 ]]; then
                echo "Error: --repo-root requires a directory path argument" >&2
                exit 1
            fi
            REPO_ROOT="$2"
            shift 2
            ;;
        -*)
            echo "Error: Unknown option '$1'" >&2
            echo "Run '$0 --help' for usage." >&2
            exit 1
            ;;
        *)
            if [[ -z "$VERSION" ]]; then
                VERSION="$1"
                shift
            else
                echo "Error: Unexpected positional argument '$1'" >&2
                echo "Run '$0 --help' for usage." >&2
                exit 1
            fi
            ;;
    esac
done

if [[ -z "$VERSION" ]] && [[ -f "${REPO_ROOT}/Cargo.toml" ]]; then
    VERSION="$(grep -m1 '^version[[:space:]]*=' "${REPO_ROOT}/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/' || true)"
fi

if [[ -z "$VERSION" ]]; then
    echo "Error: Version could not be determined. Specify VERSION (e.g. 3.8.0 or v3.8.0)." >&2
    exit 1
fi

VERSION="${VERSION#v}"
TAG="v${VERSION}"

echo "==> FrameAssembly Release Checksum Updater (${VERSION} / ${TAG})"

if [[ -n "$SUMS_FILE" ]]; then
    if [[ ! -f "$SUMS_FILE" ]]; then
        echo "Error: Specified checksums file not found: '$SUMS_FILE'" >&2
        exit 1
    fi
else
    SUMS_URL="https://github.com/SteveWinschel/FrameAssembly/releases/download/${TAG}/SHA256SUMS.txt"
    TEMP_SUMS="$(mktemp -t frameassembly-sums-XXXXXX.txt)"
    trap 'rm -f "$TEMP_SUMS"' EXIT

    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 -fsSL "$SUMS_URL" -o "$TEMP_SUMS" || true
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 --timeout=60 -qO "$TEMP_SUMS" "$SUMS_URL" || true
    else
        echo "Error: Neither curl nor wget is available to download SHA256SUMS.txt" >&2
        exit 1
    fi

    if [[ ! -s "$TEMP_SUMS" ]]; then
        echo "Error: Failed to fetch SHA256SUMS.txt from ${SUMS_URL}" >&2
        exit 1
    fi
    SUMS_FILE="$TEMP_SUMS"
fi

extract_hash() {
    local fname="$1"
    local line hash
    line="$(tr -d '\r' < "$SUMS_FILE" | grep -Ei "^[0-9a-f]{64}[[:space:]]+(\*|\./)?([^[:space:]]*/)?${fname}([[:space:]]|\$)" | head -n1 || true)"
    [[ -z "$line" ]] && return 0
    hash="$(echo "$line" | awk '{print tolower($1)}')"
    if [[ "$hash" =~ ^[0-9a-f]{64}$ ]]; then
        echo "$hash"
    fi
}

HASH_LINUX_X86_64="$(extract_hash 'frameassembly-linux-x64\.tar\.gz')"
HASH_LINUX_AARCH64="$(extract_hash 'frameassembly-linux-arm64\.tar\.gz')"
HASH_DARWIN_X86_64="$(extract_hash 'frameassembly-macos-x64\.tar\.gz')"
HASH_DARWIN_AARCH64="$(extract_hash 'frameassembly-macos-arm64\.tar\.gz')"
HASH_WINDOWS_X86_64="$(extract_hash 'frameassembly-windows-x64\.zip')"
HASH_WINDOWS_AARCH64="$(extract_hash 'frameassembly-windows-arm64\.zip')"

MISSING_HASHES=0
check_hash() {
    local name="$1"
    local val="$2"
    if [[ -z "$val" ]]; then
        echo "  [FAIL] Missing or invalid SHA-256 for: ${name}" >&2
        MISSING_HASHES=1
    else
        echo "  [OK]   ${name}: ${val}"
    fi
}

check_hash "frameassembly-linux-x64.tar.gz" "$HASH_LINUX_X86_64"
check_hash "frameassembly-linux-arm64.tar.gz" "$HASH_LINUX_AARCH64"
check_hash "frameassembly-macos-x64.tar.gz" "$HASH_DARWIN_X86_64"
check_hash "frameassembly-macos-arm64.tar.gz" "$HASH_DARWIN_AARCH64"
check_hash "frameassembly-windows-x64.zip" "$HASH_WINDOWS_X86_64"
check_hash "frameassembly-windows-arm64.zip" "$HASH_WINDOWS_AARCH64"

if [[ $MISSING_HASHES -ne 0 ]]; then
    echo "Error: One or more target archive hashes could not be found in '${SUMS_FILE}'." >&2
    exit 1
fi

HOMEBREW_FORMULA="${REPO_ROOT}/contrib/packaging/homebrew/Formula/frameassembly.rb"
if [[ -f "$HOMEBREW_FORMULA" ]]; then
    awk -v h_mac_arm="$HASH_DARWIN_AARCH64" \
        -v h_mac_x86="$HASH_DARWIN_X86_64" \
        -v h_lin_arm="$HASH_LINUX_AARCH64" \
        -v h_lin_x86="$HASH_LINUX_X86_64" \
        -v ver="$VERSION" '
        /^[[:space:]]*version[[:space:]]+"[^"]*"/ {
            sub(/version[[:space:]]+"[^"]*"/, "version \"" ver "\"")
        }
        /\/v[0-9.]+\/frameassembly-(linux|macos)-/ {
            gsub(/\/v[0-9.]+\/frameassembly-/, "/v" ver "/frameassembly-")
        }
        /assert_match[[:space:]]+"frameassembly[[:space:]][0-9.]+"/ {
            sub(/frameassembly[[:space:]][0-9.]+/, "frameassembly " ver)
        }
        /frameassembly-macos-arm64\.tar\.gz/ { target="mac_arm" }
        /frameassembly-macos-x64\.tar\.gz/   { target="mac_x86" }
        /frameassembly-linux-arm64\.tar\.gz/ { target="lin_arm" }
        /frameassembly-linux-x64\.tar\.gz/   { target="lin_x86" }
        target == "mac_arm" && /sha256/ { sub(/sha256[[:space:]]+"[^"]*"/, "sha256 \"" h_mac_arm "\""); target="" }
        target == "mac_x86" && /sha256/ { sub(/sha256[[:space:]]+"[^"]*"/, "sha256 \"" h_mac_x86 "\""); target="" }
        target == "lin_arm" && /sha256/ { sub(/sha256[[:space:]]+"[^"]*"/, "sha256 \"" h_lin_arm "\""); target="" }
        target == "lin_x86" && /sha256/ { sub(/sha256[[:space:]]+"[^"]*"/, "sha256 \"" h_lin_x86 "\""); target="" }
        { print }
    ' "$HOMEBREW_FORMULA" > "${HOMEBREW_FORMULA}.tmp" && mv "${HOMEBREW_FORMULA}.tmp" "$HOMEBREW_FORMULA"
    echo "  [OK] Updated Homebrew Formula: ${HOMEBREW_FORMULA}"
fi

SCOOP_JSON="${REPO_ROOT}/contrib/packaging/scoop/frameassembly.json"
if [[ -f "$SCOOP_JSON" ]]; then
    awk -v h_64="$HASH_WINDOWS_X86_64" -v h_arm="$HASH_WINDOWS_AARCH64" -v ver="$VERSION" '
        /"version":[[:space:]]*"[^"]*"/ {
            sub(/"version":[[:space:]]*"[^"]*"/, "\"version\": \"" ver "\"")
        }
        /\/v[0-9.]+\/frameassembly-windows-/ {
            gsub(/\/v[0-9.]+\/frameassembly-windows-/, "/v" ver "/frameassembly-windows-")
        }
        /"autoupdate":[[:space:]]*\{/ { in_auto=1 }
        !in_auto && /"64bit":[[:space:]]*\{/ { in_64=1; in_arm=0 }
        !in_auto && /"arm64":[[:space:]]*\{/ { in_arm=1; in_64=0 }
        in_64 && /"hash":[[:space:]]*"[^"]*"/ {
            sub(/"hash":[[:space:]]*"[^"]*"/, "\"hash\": \"" h_64 "\"")
            in_64=0
        }
        in_arm && /"hash":[[:space:]]*"[^"]*"/ {
            sub(/"hash":[[:space:]]*"[^"]*"/, "\"hash\": \"" h_arm "\"")
            in_arm=0
        }
        { print }
    ' "$SCOOP_JSON" > "${SCOOP_JSON}.tmp" && mv "${SCOOP_JSON}.tmp" "$SCOOP_JSON"
    echo "  [OK] Updated Scoop Manifest: ${SCOOP_JSON}"
fi

echo "Updated Homebrew and Scoop manifests for FrameAssembly ${VERSION}."
