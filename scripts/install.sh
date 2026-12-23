#!/bin/sh
# Installer for runneld (macOS & Linux)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/contention/runneld/main/scripts/install.sh | sh
#
# Optional env vars:
#   RUNNELD_VERSION   Release tag (e.g. v0.1.0), defaults to latest release
#   RUNNELD_DIR       Install directory (default: ~/.local/bin or /usr/local/bin if root)
#   RUNNELD_NO_SETUP  Set to 1 to skip interactive init/service setup

set -eu

REPO="contention/runneld"
BIN_NAME="runneld"

info()  { printf '%s\n' "$*"; }
warn()  { printf 'Warning: %s\n' "$*" >&2; }
error() { printf 'Error: %s\n' "$*" >&2; exit 1; }

has_tty() {
    [ -t 1 ] && [ -z "${RUNNELD_NO_SETUP:-}" ] && ( : < /dev/tty ) 2>/dev/null
}

prompt_yes_no() {
    prompt="$1"
    printf '%s' "$prompt"
    if ! IFS= read -r reply < /dev/tty; then
        return 1
    fi
    case "$reply" in
        ''|[Yy]|[Yy][Ee][Ss]) return 0 ;;
        *) return 1 ;;
    esac
}

detect_os() {
    case "$(uname -s)" in
        Linux*)  echo "linux" ;;
        Darwin*) echo "darwin" ;;
        *)       error "Unsupported OS: $(uname -s). Supported: Linux, macOS." ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  echo "amd64" ;;
        arm64|aarch64) echo "arm64" ;;
        *)             error "Unsupported architecture: $(uname -m). Supported: amd64, arm64." ;;
    esac
}

verify_sha256() {
    file="$1"
    expected="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
        error "Neither sha256sum nor shasum found; refusing to install unverified binary."
    fi
    if [ "$actual" != "$expected" ]; then
        error "Checksum mismatch for $file (expected $expected, got $actual)"
    fi
}

validate_version() {
    case "$1" in
        ''|*[!a-zA-Z0-9._+-]*|*..*|/*)
            error "Invalid RUNNELD_VERSION: $1"
            ;;
    esac
}

install_from_source() {
    install_dir="$1"
    if ! command -v go >/dev/null 2>&1; then
        error "No prebuilt release found and Go is not installed. Install Go or publish a GitHub release first."
    fi
    if ! command -v git >/dev/null 2>&1; then
        error "git is required to build from source."
    fi
    info "Building runneld from source..."
    src_dir="$TMP_DIR/src"
    git clone --depth 1 "https://github.com/${REPO}.git" "$src_dir"
    (cd "$src_dir" && CGO_ENABLED=0 go build -o "$TMP_DIR/$BIN_NAME" .)
    mkdir -p "$install_dir"
    install -m 0755 "$TMP_DIR/$BIN_NAME" "$install_dir/$BIN_NAME"
}

detect_shell_profile() {
    case "${SHELL:-}" in
        */zsh)  echo "${HOME}/.zshrc" ;;
        */bash) echo "${HOME}/.bashrc" ;;
        *)
            if [ "$OS" = "darwin" ]; then
                echo "${HOME}/.zshrc"
            else
                echo "${HOME}/.profile"
            fi
            ;;
    esac
}

service_already_installed() {
    if [ "$OS" = "darwin" ]; then
        [ -f "${HOME}/Library/LaunchAgents/com.contention.runneld.plist" ]
    else
        [ -f "${HOME}/.config/systemd/user/runneld.service" ]
    fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

if [ -n "${RUNNELD_DIR:-}" ]; then
    INSTALL_DIR="$RUNNELD_DIR"
elif [ "$(id -u)" = "0" ]; then
    INSTALL_DIR="/usr/local/bin"
else
    INSTALL_DIR="${HOME}/.local/bin"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

if ! command -v curl >/dev/null 2>&1; then
    error "curl is required."
fi

VERSION="${RUNNELD_VERSION:-}"
if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
        | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1 || true)"
fi

if [ -n "$VERSION" ]; then
    validate_version "$VERSION"
    VER_NUM="${VERSION#v}"
    ARCHIVE="${BIN_NAME}_${VER_NUM}_${OS}_${ARCH}.tar.gz"
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    info "Downloading ${BIN_NAME} ${VERSION} (${OS}/${ARCH})..."
    if curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"; then
        if ! curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"; then
            error "Failed to download checksums.txt; refusing to install unverified binary."
        fi
        EXPECTED="$(awk -v f="${ARCHIVE}" '$2 == f || $2 == ("./" f) {print $1; exit}' "${TMP_DIR}/checksums.txt")"
        if [ -z "$EXPECTED" ]; then
            error "No SHA-256 checksum entry found for ${ARCHIVE} in checksums.txt; refusing to install."
        fi
        verify_sha256 "${TMP_DIR}/${ARCHIVE}" "$EXPECTED"
        info "✓ Verified SHA-256 checksum"
        tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
        mkdir -p "$INSTALL_DIR"
        install -m 0755 "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"
    else
        warn "Prebuilt release asset ${ARCHIVE} was not available; attempting source build."
        install_from_source "$INSTALL_DIR"
    fi
else
    warn "No GitHub Release published yet; attempting source build."
    install_from_source "$INSTALL_DIR"
fi

BIN_PATH="${INSTALL_DIR}/${BIN_NAME}"
info "✓ Installed ${BIN_NAME} to ${BIN_PATH}"

# Ensure INSTALL_DIR is on PATH (offer to add to shell profile when interactive).
PATH_UPDATED=0
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        export PATH="${INSTALL_DIR}:${PATH}"
        PROFILE="$(detect_shell_profile)"
        PATH_LINE="export PATH=\"${INSTALL_DIR}:\$PATH\""
        if [ -f "$PROFILE" ] && grep -F "${INSTALL_DIR}" "$PROFILE" >/dev/null 2>&1; then
            info "  (Note: open a new terminal or run 'source ${PROFILE}' to use 'runneld' without a full path.)"
        elif has_tty; then
            if prompt_yes_no "Add ${INSTALL_DIR} to ${PROFILE} so 'runneld' is on your PATH? [Y/n] "; then
                printf '\n# runneld\n%s\n' "$PATH_LINE" >> "$PROFILE"
                info "✓ Added ${INSTALL_DIR} to ${PROFILE}"
                PATH_UPDATED=1
            else
                info "Add this line to ${PROFILE} later:"
                info "  ${PATH_LINE}"
            fi
        else
            warn "${INSTALL_DIR} is not in your PATH."
            info "Add this line to your shell profile (~/.bashrc or ~/.zshrc):"
            info "  ${PATH_LINE}"
        fi
        ;;
esac

# Check tmux prerequisite.
if ! command -v tmux >/dev/null 2>&1; then
    info ""
    if [ "$OS" = "darwin" ] && command -v brew >/dev/null 2>&1 && has_tty; then
        if prompt_yes_no "tmux is required by runneld. Install it now with 'brew install tmux'? [Y/n] "; then
            brew install tmux < /dev/tty || warn "brew install tmux failed; install tmux manually before connecting."
        fi
    else
        warn "tmux is not installed yet! Install it before connecting:"
        if [ "$OS" = "darwin" ]; then
            info "  brew install tmux"
        elif command -v apt-get >/dev/null 2>&1; then
            info "  sudo apt-get update && sudo apt-get install -y tmux git"
        elif command -v dnf >/dev/null 2>&1; then
            info "  sudo dnf install -y tmux git"
        elif command -v pacman >/dev/null 2>&1; then
            info "  sudo pacman -S tmux git"
        else
            info "  Install tmux using your system package manager."
        fi
    fi
fi

# Upgrade path vs first-time interactive setup.
if service_already_installed; then
    info ""
    info "Existing runneld service detected; restarting..."
    if "$BIN_PATH" service start >/dev/null 2>&1; then
        info "✓ Restarted runneld service."
    else
        warn "Could not restart runneld service automatically. Run: ${BIN_PATH} service install"
    fi
    if [ "$OS" = "darwin" ]; then
        info "  Tip: if macOS prompts for folder access after an upgrade, run: runneld permissions"
    fi
elif has_tty; then
    info ""
    "$BIN_PATH" init --install-service < /dev/tty || true
    if [ "$PATH_UPDATED" = "1" ]; then
        info ""
        info "Tip: run 'source ${PROFILE}' (or open a new terminal) to use 'runneld' directly."
    fi
else
    info ""
    info "Next steps:"
    info "  1. Initialize token, install background service & show pairing QR code:"
    info "       ${BIN_PATH} init --install-service"
    if [ "$OS" = "darwin" ]; then
        info "  2. Grant macOS folder access (if needed):"
        info "       ${BIN_PATH} permissions"
    fi
fi
