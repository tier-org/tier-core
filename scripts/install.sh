#!/usr/bin/env bash
# Install tierd from a tier-core GitHub Release .deb.
#
# This is the direct-from-release path for clients who do not use the Geek
# Foundation PPA: it downloads the signed-over-TLS .deb attached to a release,
# installs it with apt (so dependencies resolve), and puts the chosen node
# config preset into /etc/tier/tierd.toml. For managed, automatic
# updates use the PPA instead (see GeekFoundation/tier-ppa); here, updates are a
# manual step - run scripts/update.sh.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/tier-org/tier-core/main/scripts/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/tier-org/tier-core/main/scripts/install.sh | sudo bash -s -- --preset=validator
#   curl -fsSL https://raw.githubusercontent.com/tier-org/tier-core/main/scripts/install.sh | sudo bash -s -- --version=v0.7.2
#
# Options:
#   --preset=<name>   Node config preset: client (default) or validator.
#                     Copies /usr/share/tier/tierd.<name>.toml to
#                     /etc/tier/tierd.toml when that file is missing or still
#                     the package's unedited default; an edited config is never
#                     overwritten (the script stops and says what to change).
#   --version=vX.Y.Z  Install this exact release tag (default: latest release).
#   --repo=<owner/n>  Source repository (default: tier-org/tier-core).
#   --proxy=<url>     Route the GitHub requests through a proxy (http://,
#                     https:// or socks5h://). Needed on IPv6-only networks:
#                     GitHub's API and release assets are IPv4-only, so point
#                     this at a dual-stack CONNECT/SOCKS proxy and it tunnels
#                     the TLS straight through to GitHub (integrity preserved -
#                     the proxy never terminates the connection). curl also
#                     honours the https_proxy/ALL_PROXY env vars, but note that
#                     `curl | sudo bash` drops the environment, so pass the flag
#                     (or use `sudo -E`).
#
# Re-running is safe: if the requested version is already installed, the install
# step is skipped.

set -euo pipefail

REPO="tier-org/tier-core"
PACKAGE="tierd"
PRESET="client"
VERSION=""  # empty = latest release
PROXY=""    # empty = direct (or whatever curl reads from the environment)

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------
for arg in "$@"; do
    case "$arg" in
        --preset=client|--preset=validator)
            PRESET="${arg#--preset=}"
            ;;
        --preset=*)
            echo "error: unknown preset '${arg#--preset=}'; valid values: client, validator" >&2
            exit 1
            ;;
        --version=*)
            VERSION="${arg#--version=}"
            ;;
        --repo=*)
            REPO="${arg#--repo=}"
            ;;
        --proxy=*)
            PROXY="${arg#--proxy=}"
            ;;
        *)
            echo "error: unknown argument: $arg" >&2
            exit 1
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
step() { echo "==> $*"; }
skip() { echo "    (skip) $*"; }

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "error: run as root or with sudo" >&2
        exit 1
    fi
}

require() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "error: '$1' is required but not installed" >&2
        exit 1
    }
}

# curl proxy args, empty unless --proxy was given (then: -x <url>).
CURL_PROXY=()

# Latest release tag via the GitHub API (no auth needed for a public repo).
latest_tag() {
    curl -fsSL "${CURL_PROXY[@]}" "https://api.github.com/repos/${REPO}/releases/latest" \
        | grep '"tag_name"' | head -n1 \
        | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/'
}

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
need_root
require curl
require dpkg
require apt-get

ARCH="$(dpkg --print-architecture)"

if [ -n "$PROXY" ]; then
    CURL_PROXY=(-x "$PROXY")
    echo "    using proxy: $PROXY"
fi

# ---------------------------------------------------------------------------
# Step 1: resolve the release tag and the .deb asset name
# ---------------------------------------------------------------------------
if [ -z "$VERSION" ]; then
    step "Resolving the latest release of ${REPO}"
    VERSION="$(latest_tag)"
    if [ -z "$VERSION" ]; then
        echo "error: could not determine the latest release tag" >&2
        echo "       check network access or pass --version=vX.Y.Z" >&2
        exit 1
    fi
fi

# Tag is vX.Y.Z; the Debian package version and asset drop the leading 'v'.
PKGVER="${VERSION#v}"
DEB="${PACKAGE}_${PKGVER}_${ARCH}.deb"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${DEB}"

# ---------------------------------------------------------------------------
# Step 2: install the package (skip if the exact version is already present)
# ---------------------------------------------------------------------------
installed="$(dpkg-query -W -f='${Version}' "$PACKAGE" 2>/dev/null || true)"
if [ "$installed" = "$PKGVER" ]; then
    skip "$PACKAGE $PKGVER is already installed"
else
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT

    step "Downloading ${DEB} (${VERSION})"
    if ! curl -fSL "${CURL_PROXY[@]}" --proto '=https' --tlsv1.2 -o "${tmp}/${DEB}" "$URL"; then
        echo "error: download failed: $URL" >&2
        echo "       releases currently ship ${ARCH}; verify the tag and arch exist." >&2
        echo "       on an IPv6-only network GitHub is unreachable (its release" >&2
        echo "       assets are IPv4-only); route through a proxy with --proxy=<url>." >&2
        exit 1
    fi

    # mktemp -d is 0700/root, so apt's sandbox user (_apt) cannot read the local
    # file and apt falls back to an unsandboxed root fetch with a noisy warning.
    # Make the dir and file readable so the sandbox stays intact (the .deb is a
    # public release artifact anyway).
    chmod 0755 "$tmp"
    chmod 0644 "${tmp}/${DEB}"

    step "Installing ${DEB}"
    # apt-get on a local path resolves dependencies (plain dpkg -i would not).
    apt-get install -y "${tmp}/${DEB}"
fi

# ---------------------------------------------------------------------------
# Step 3: apply the config preset
# ---------------------------------------------------------------------------
# The package creates /etc/tier/tierd.toml (preset "client") on a first install,
# so the file exists after apt. It is replaced only when it is still unedited:
# byte for byte what the package or this script last wrote (recorded in
# CONFIG_RECORD, so a later template with other settings does not make it look
# edited), the same settings as the packaged template (comments aside), or, for
# a config from a release that shipped it as a conffile, the md5 dpkg recorded.
# An operator's edits are never overwritten.
CONFIG_DST="/etc/tier/tierd.toml"
CONFIG_RECORD="/etc/tier/.tierd.toml.installed"
# Presets sit beside the template; releases before 0.9 put them in the doc dir.
CONFIG_SRC="/usr/share/tier/tierd.${PRESET}.toml"
if [ ! -f "$CONFIG_SRC" ] && [ -f "/usr/share/doc/${PACKAGE}/tierd.${PRESET}.toml" ]; then
    CONFIG_SRC="/usr/share/doc/${PACKAGE}/tierd.${PRESET}.toml"
fi
CONFIG_TEMPLATE="/usr/share/tier/tierd.toml"
CONFIG_CHANGED=0

# The preset a config file selects ("" if none).
config_preset() {
    sed -nE 's/^[[:space:]]*preset[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' "$1" | head -n1
}

# A config's settings: its lines without comment-only and blank lines.
config_settings() {
    grep -vE '^[[:space:]]*(#|$)' "$1" || true
}

# Whether the config is still the copy the package installed. Compared by its
# settings, so a config created from an older template (one whose comments
# changed since) still counts as unedited.
config_unedited() {
    local shipped current
    current="$(md5sum "$CONFIG_DST" | awk '{ print $1 }')"
    if [ -f "$CONFIG_RECORD" ] && [ "$(cat "$CONFIG_RECORD")" = "$current" ]; then
        return 0
    fi
    if [ -f "$CONFIG_TEMPLATE" ] &&
       [ "$(config_settings "$CONFIG_TEMPLATE")" = "$(config_settings "$CONFIG_DST")" ]; then
        return 0
    fi
    shipped="$(dpkg-query -W -f='${Conffiles}\n' "$PACKAGE" 2>/dev/null \
        | awk -v f="$CONFIG_DST" '$1 == f { print $2 }')"
    [ -n "$shipped" ] && [ "$shipped" = "$current" ]
}

step "Applying preset '${PRESET}'"
if [ ! -f "$CONFIG_SRC" ]; then
    echo "error: preset file not found: $CONFIG_SRC" >&2
    echo "       the installed package version may not ship this preset" >&2
    exit 1
fi
if [ -f "$CONFIG_DST" ] && [ "$(config_preset "$CONFIG_DST")" = "$PRESET" ]; then
    skip "$CONFIG_DST already uses preset '${PRESET}'"
elif [ ! -f "$CONFIG_DST" ] || config_unedited; then
    mkdir -p "$(dirname "$CONFIG_DST")"
    cp "$CONFIG_SRC" "$CONFIG_DST"
    md5sum "$CONFIG_DST" | awk '{ print $1 }' > "$CONFIG_RECORD"
    CONFIG_CHANGED=1
    echo "    wrote $CONFIG_DST (from preset '${PRESET}')"
else
    echo "error: $CONFIG_DST was edited and selects preset '$(config_preset "$CONFIG_DST")'," >&2
    echo "       not '${PRESET}'; it is not overwritten. Set preset = \"${PRESET}\" in it" >&2
    echo "       (sudoedit $CONFIG_DST), or copy $CONFIG_SRC over it, then rerun." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------
echo
echo "tierd $(dpkg-query -W -f='${Version}' "$PACKAGE") is installed."
echo "Preset: ${PRESET}"
echo
if systemctl is-active --quiet tierd 2>/dev/null; then
    if [ "$CONFIG_CHANGED" = 1 ]; then
        echo "tierd is running with the old config. Restart it to apply the preset:"
        echo "  sudo systemctl restart tierd"
    else
        echo "tierd is running."
    fi
else
    echo "The service is enabled for boot but not started. Review the config, then start:"
    echo "  sudoedit ${CONFIG_DST}"
    echo "  sudo systemctl start tierd"
fi
echo
echo "Update later with:"
echo "  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/update.sh | sudo bash"
