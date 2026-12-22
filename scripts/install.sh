#!/usr/bin/env bash
#
# Tessera standalone installer for Debian/Ubuntu (and other systemd Linux).
# Fetches the latest GitHub release and installs the native package when possible,
# otherwise drops the binary + systemd unit in place. Designed to be trivially
# adaptable to the community-scripts.org (ProxmoxVE Helper-Scripts) framework:
# in a Debian LXC, this is essentially "download the .deb, dpkg -i".
#
#   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/breed007/Tessera/main/scripts/install.sh)"
#
# Every download is checked against the release's checksums.txt before anything
# is installed; a mismatch stops the script with nothing changed.
#
set -euo pipefail

REPO="breed007/Tessera"
APP="tessera"

err() { echo "error: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(id -u)" -eq 0 ] || err "run as root (sudo)."

case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) err "unsupported architecture: $(uname -m)" ;;
esac

if have sha256sum; then
	SHA256="sha256sum"
elif have shasum; then
	SHA256="shasum -a 256"
else
	err "sha256sum (coreutils) is required to verify the download."
fi

echo "==> Resolving latest ${APP} release"
TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep -oE '"tag_name":\s*"[^"]+"' | head -1 | cut -d'"' -f4)"
[ -n "${TAG:-}" ] || err "could not determine the latest release tag"
printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || err "unexpected release tag: ${TAG}"
VER="${TAG#v}"
BASE="https://github.com/${REPO}/releases/download/${TAG}"
echo "    ${TAG}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL -o "${TMP}/checksums.txt" "${BASE}/checksums.txt" || err "could not download checksums.txt for ${TAG}"

# fetch NAME downloads one release asset into $TMP and checks it against
# checksums.txt. A missing entry or a mismatch is fatal.
fetch() {
	local name="$1" want got
	curl -fsSL -o "${TMP}/${name}" "${BASE}/${name}" || err "could not download ${name}"
	want="$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1; exit }' "${TMP}/checksums.txt")"
	[ -n "$want" ] || err "${name} is not listed in the release's checksums.txt"
	got="$(cd "$TMP" && $SHA256 "$name" | awk '{ print $1 }')"
	[ "$want" = "$got" ] || err "checksum mismatch for ${name}; nothing was installed"
	echo "    verified ${name}"
}

if have dpkg && have apt-get; then
	DEB="${APP}_${VER}_linux_${ARCH}.deb"
	echo "==> Installing ${DEB} via apt"
	fetch "$DEB"
	apt-get install -y "${TMP}/${DEB}"
elif have rpm; then
	RPM="${APP}_${VER}_linux_${ARCH}.rpm"
	echo "==> Installing ${RPM}"
	fetch "$RPM"
	rpm -Uvh "${TMP}/${RPM}"
else
	echo "==> No package manager detected; installing the tarball manually"
	TGZ="${APP}_${VER}_linux_${ARCH}.tar.gz"
	fetch "$TGZ"
	tar -xzf "${TMP}/${TGZ}" -C "${TMP}"
	install -m 0755 "${TMP}/${APP}" /usr/bin/${APP}
	mkdir -p /etc/tessera
	# The minimal config keeps the database in /var/lib/tessera, the one
	# directory the unit may write.
	[ -f /etc/tessera/config.yaml ] || install -m 0640 "${TMP}/tessera.minimal.yaml" /etc/tessera/config.yaml
	# The unit and the setup script come from the verified archive, never
	# from a separate unverified download.
	install -m 0644 "${TMP}/deploy/tessera.service" /lib/systemd/system/tessera.service
	sh "${TMP}/deploy/scripts/postinstall.sh"
fi

echo "${VER}" > /etc/tessera/version
echo "==> Done. Review /etc/tessera/config.yaml, then: systemctl start tessera"
