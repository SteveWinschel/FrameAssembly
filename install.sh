#!/usr/bin/env sh
# FrameAssembly POSIX Installer (https://frameassembly-lang.dev/)
set -eu

REPO="https://github.com/SteveWinschel/FrameAssembly"
BIN="frameassembly"
CALLER_PATH="${PATH:-}"
VER="${FRAMEASSEMBLY_VERSION:-}"
DIR=""; OFF=""; SUM=""; DRY=0; NC=0; TMP=""

log() { printf '[FrameAssembly] %s\n' "$*"; }
err() { printf '[FrameAssembly ERROR] %s\n' "$*" >&2; }
has() { command -v "$1" >/dev/null 2>&1; }
trap '[ -z "${TMP:-}" ] || rm -rf -- "$TMP"' EXIT

usage() {
    cat <<'EOF'
FrameAssembly Installer (Rust: cargo install frameassembly)
Usage: curl -fsSL https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.sh | sh
       sh install.sh [--version <ver>|FRAMEASSEMBLY_VERSION] [--install-dir <dir>] [--offline <tgz>] [--checksums <file>] [--dry-run] [--no-completions] [-h|--help]
EOF
}

need() { [ "$2" -ge 2 ] || { err "$1 requires a value"; exit 1; }; }
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)        need "$1" "$#"; VER="$2"; shift 2 ;;
        --version=*)      VER="${1#*=}"; shift ;;
        --install-dir)    need "$1" "$#"; DIR="$2"; shift 2 ;;
        --install-dir=*)  DIR="${1#*=}"; shift ;;
        --offline)        need "$1" "$#"; OFF="$2"; shift 2 ;;
        --offline=*)      OFF="${1#*=}"; shift ;;
        --checksums)      need "$1" "$#"; SUM="$2"; shift 2 ;;
        --checksums=*)    SUM="${1#*=}"; shift ;;
        --dry-run)        DRY=1; shift ;;
        --no-completions) NC=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                err "Unknown option: $1"; usage >&2; exit 1 ;;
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
    ch="${CARGO_HOME:-$HOME/.cargo}"
    if [ -d "${ch}/bin" ] || [ -f "${ch}/env" ]; then printf '%s' "${ch}/bin"; else printf '%s' "$HOME/.local/bin"; fi
}

fetch() {
    if has curl; then curl -fsSL "$1" -o "$2"
    elif has wget; then wget -qO "$2" "$1"
    else err "curl or wget required."; return 1; fi
}

sha256_of() {
    if has sha256sum; then sha256sum "$1" | awk '{print tolower($1)}'
    elif has shasum; then shasum -a 256 "$1" | awk '{print tolower($1)}'
    elif has openssl; then openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
    else return 1; fi
}

verify_sums() {
    [ -f "$3" ] && [ -s "$3" ] || { err "SHA256SUMS.txt missing or empty ($3)."; return 1; }
    exp="$(awk -v f="$2" '{h=tolower($1); p=$2; sub(/^[*./]+/,"",p); n=split(p,a,"/"); if(h~/^[0-9a-f]{64}$/ && a[n]==f){print h; exit}}' "$3")"
    [ -n "$exp" ] || { err "No SHA-256 entry for '$2' in SHA256SUMS.txt."; return 1; }
    act="$(sha256_of "$1")" || { err "No SHA-256 tool found (sha256sum/shasum/openssl)."; return 1; }
    [ "$act" = "$exp" ] || { err "SHA-256 checksum mismatch for $2 ($act != $exp)."; return 1; }
    log "Verified SHA-256 checksum for $2."
}

copy_comp() {
    [ "$NC" -eq 0 ] && [ -n "${HOME:-}" ] || return 0
    cd="$(find "$1" -type d -name completions 2>/dev/null | head -n 1 || true)"
    [ -n "$cd" ] || [ ! -d "contrib/completions" ] || cd="contrib/completions"
    [ -n "$cd" ] || return 0
    xd="${XDG_DATA_HOME:-$HOME/.local/share}"; xc="${XDG_CONFIG_HOME:-$HOME/.config}"
    zd="${xd}/zsh/site-functions"
    [ -d "${ZDOTDIR:-$HOME}/.zfunc" ] && [ -w "${ZDOTDIR:-$HOME}/.zfunc" ] && zd="${ZDOTDIR:-$HOME}/.zfunc"
    for p in "frameassembly.bash:${xd}/bash-completion/completions/frameassembly" "_frameassembly:${zd}/_frameassembly" "frameassembly.fish:${xc}/fish/completions/frameassembly.fish"; do
        s="${cd}/${p%%:*}"; d="${p#*:}"
        [ -f "$s" ] && mkdir -p "$(dirname "$d")" 2>/dev/null && cp -f "$s" "$d" 2>/dev/null || true
    done
    log "Installed bundled shell completions."
}

bdir="$(bin_dir)"
if [ -z "$VER" ] || [ "$VER" = "latest" ]; then lbl="latest"; base="${REPO}/releases/latest/download"
else v="${VER#v}"; lbl="v${v}"; base="${REPO}/releases/download/v${v}"; fi

if [ -n "$OFF" ]; then
    arc="$(basename "$OFF")"; sums="${SUM:-$(dirname "$OFF")/SHA256SUMS.txt}"
    log "Starting FrameAssembly offline installer ($arc)..."
    [ "$DRY" -eq 1 ] && { log "[dry-run] Verify $OFF against $sums -> ${bdir}/${BIN}"; log "Dry run completed successfully."; exit 0; }
    [ -f "$OFF" ] || { err "Offline archive not found: $OFF"; exit 1; }
    arc_p="$OFF"
else
    arc="$(detect_arc)" || { err "Unsupported OS/arch; try: cargo install frameassembly"; exit 1; }
    log "Starting FrameAssembly ($lbl) installer..."
    [ "$DRY" -eq 1 ] && { log "[dry-run] Checksums: ${SUM:-${base}/SHA256SUMS.txt}"; log "[dry-run] Archive:   ${base}/${arc} -> ${bdir}/${BIN}"; log "Dry run completed successfully."; exit 0; }
    TMP="${TMPDIR:-/tmp}/${BIN}-install-$$"; mkdir -p "$TMP"; arc_p="${TMP}/${arc}"
    if [ -n "$SUM" ]; then sums="$SUM"
    else sums="${TMP}/SHA256SUMS.txt"; fetch "${base}/SHA256SUMS.txt" "$sums" || { err "Failed to fetch SHA256SUMS.txt"; exit 1; }; fi
    fetch "${base}/${arc}" "$arc_p" || { err "Failed to fetch ${arc}"; exit 1; }
fi

has tar || { err "'tar' is required."; exit 1; }
verify_sums "$arc_p" "$arc" "$sums" || exit 1
[ -n "$TMP" ] || TMP="${TMPDIR:-/tmp}/${BIN}-install-$$"
ext="${TMP}/extract"; mkdir -p "$ext" "$bdir"
tar -xzf "$arc_p" -C "$ext" || { err "Failed to extract ${arc}."; exit 1; }
src="$(find "$ext" -type f -name "$BIN" 2>/dev/null | head -n 1 || true)"
[ -n "$src" ] && [ -f "$src" ] || { err "'${BIN}' not found in ${arc}."; exit 1; }

stg="${bdir}/.${BIN}.install.$$.tmp"
if ! cp -f "$src" "$stg" || ! chmod 0755 "$stg" || ! mv -f "$stg" "${bdir}/${BIN}"; then
    rm -f -- "$stg"; err "Failed to install ${BIN} to ${bdir}/${BIN}."; exit 1
fi
copy_comp "$ext"
ver_out="$("${bdir}/${BIN}" version 2>/dev/null || printf '%s %s' "$BIN" "$lbl")"
log "Installed ${ver_out} to ${bdir}/${BIN}."
case ":${CALLER_PATH}:" in *":${bdir}:"*) ;; *) log "Add to PATH: export PATH=\"${bdir}:\$PATH\"" ;; esac
log "Quickstart: frameassembly show quickstart.frasm | Learn: https://frameassembly-lang.dev/learn"
