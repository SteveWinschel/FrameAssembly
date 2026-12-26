#!/usr/bin/env sh
# FrameAssembly POSIX Installer (https://frameassembly-lang.dev/)
set -eu
umask 077

REPO="https://github.com/SteveWinschel/FrameAssembly"
BIN="frameassembly"
CALLER_PATH="${PATH:-}"
VER="${FRAMEASSEMBLY_VERSION:-}"
DIR=""
TMP=""

log() { printf '[FrameAssembly] %s\n' "$*"; }
err() { printf '[FrameAssembly ERROR] %s\n' "$*" >&2; }
has() { command -v "$1" >/dev/null 2>&1; }
cleanup() { [ -z "${TMP:-}" ] || rm -rf -- "$TMP"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
    cat <<'EOF'
FrameAssembly Installer (Rust: cargo install frameassembly)
Usage: curl -fsSL https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.sh | sh
       sh install.sh [--version <ver>|FRAMEASSEMBLY_VERSION] [--install-dir <dir>] [-h|--help]
EOF
}

need() { [ "$2" -ge 2 ] || { err "$1 requires a value"; exit 1; }; }
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)       need "$1" "$#"; VER="$2"; shift 2 ;;
        --version=*)     VER="${1#*=}"; shift ;;
        --install-dir)   need "$1" "$#"; DIR="$2"; shift 2 ;;
        --install-dir=*) DIR="${1#*=}"; shift ;;
        -h|--help)       usage; exit 0 ;;
        *)               err "Unknown option: $1"; usage >&2; exit 1 ;;
    esac
done

detect_arc() {
    case "$(uname -s 2>/dev/null):$(uname -m 2>/dev/null)" in
        Linux:x86_64|Linux:amd64)   printf 'frameassembly-linux-x64.tar.gz' ;;
        Linux:aarch64|Linux:arm64)  printf 'frameassembly-linux-arm64.tar.gz' ;;
        Darwin:x86_64)              printf 'frameassembly-macos-x64.tar.gz' ;;
        Darwin:arm64|Darwin:aarch64) printf 'frameassembly-macos-arm64.tar.gz' ;;
        *) return 1 ;;
    esac
}

bin_dir() {
    [ -n "$DIR" ] && { printf '%s' "$DIR"; return 0; }
    [ -n "${HOME:-}" ] || { err "HOME is unset; pass --install-dir <dir>."; return 1; }
    ch="${CARGO_HOME:-$HOME/.cargo}"
    if [ -d "${ch}/bin" ] || [ -f "${ch}/env" ]; then printf '%s' "${ch}/bin"; else printf '%s' "$HOME/.local/bin"; fi
}

fetch() {
    if has curl; then
        curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -fsSL "$1" -o "$2"
    else
        err "'curl' is required."
        return 1
    fi
}

resolve_latest_tag() {
    eff="$(curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 30 -fsSLI -o /dev/null -w '%{url_effective}' "${REPO}/releases/latest" 2>/dev/null || true)"
    case "$eff" in
        */releases/tag/v*)
            t="${eff##*/releases/tag/}"
            t="${t%%[/?#]*}"
            printf '%s' "$t"
            return 0
            ;;
    esac
    return 1
}

sha256_of() {
    if has sha256sum; then sha256sum "$1" | awk '{print tolower($1)}'
    elif has shasum; then shasum -a 256 "$1" | awk '{print tolower($1)}'
    else return 1; fi
}

verify_sums() {
    [ -f "$3" ] && [ -s "$3" ] || { err "SHA256SUMS.txt missing or empty ($3)."; return 1; }
    exp="$(awk -v f="$2" '{sub(/\r$/,""); h=tolower($1); p=$2; sub(/^[*./]+/,"",p); n=split(p,a,"/"); if(length(h)==64 && h~/^[0-9a-f]+$/ && a[n]==f){print h; exit}}' "$3")"
    [ -n "$exp" ] || { err "No SHA-256 entry for '$2' in SHA256SUMS.txt."; return 1; }
    act="$(sha256_of "$1")" || { err "No SHA-256 tool found (sha256sum/shasum)."; return 1; }
    [ "$act" = "$exp" ] || { err "SHA-256 checksum mismatch for $2 ($act != $exp)."; return 1; }
    log "Verified SHA-256 checksum for $2."
}

has tar || { err "'tar' is required."; exit 1; }
has mktemp || { err "'mktemp' is required."; exit 1; }

bdir="$(bin_dir)"
arc="$(detect_arc)" || { err "Unsupported OS/arch; try: cargo install frameassembly"; exit 1; }
if [ -z "$VER" ] || [ "$VER" = "latest" ]; then
    if tag="$(resolve_latest_tag)"; then lbl="$tag"; base="${REPO}/releases/download/${tag}"
    else lbl="latest"; base="${REPO}/releases/latest/download"; fi
else
    v="${VER#v}"; lbl="v${v}"; base="${REPO}/releases/download/v${v}"
fi

log "Starting FrameAssembly ($lbl) installer..."
TMP="$(mktemp -d "${TMPDIR:-/tmp}/${BIN}-install.XXXXXX")" || { err "Failed to create temp directory."; exit 1; }
sums="${TMP}/SHA256SUMS.txt"
arc_p="${TMP}/${arc}"
fetch "${base}/SHA256SUMS.txt" "$sums" || { err "Failed to fetch SHA256SUMS.txt"; exit 1; }
fetch "${base}/${arc}" "$arc_p" || { err "Failed to fetch ${arc}"; exit 1; }
verify_sums "$arc_p" "$arc" "$sums" || exit 1

ext="${TMP}/extract"
mkdir -p "$ext" "$bdir"
tar -xzf "$arc_p" -C "$ext" || { err "Failed to extract ${arc}."; exit 1; }
src="$(find "$ext" -type f -name "$BIN" 2>/dev/null | head -n 1 || true)"
[ -n "$src" ] && [ -f "$src" ] || { err "'${BIN}' not found in ${arc}."; exit 1; }

stg="$(mktemp "${bdir}/.${BIN}.install.XXXXXX")" || { err "Failed to create staging file in ${bdir}."; exit 1; }
if ! cp -f "$src" "$stg" || ! chmod 0755 "$stg" || ! mv -f "$stg" "${bdir}/${BIN}"; then
    rm -f -- "$stg"
    err "Failed to install ${BIN} to ${bdir}/${BIN}."
    exit 1
fi

ver_out="$("${bdir}/${BIN}" --version 2>/dev/null || printf '%s %s' "$BIN" "$lbl")"
log "Installed ${ver_out} to ${bdir}/${BIN}."
case ":${CALLER_PATH}:" in *":${bdir}:"*) ;; *) log "Add to PATH: export PATH=\"${bdir}:\$PATH\"" ;; esac
log "Quickstart: frameassembly show quickstart.frasm | Learn: https://frameassembly-lang.dev/learn"
