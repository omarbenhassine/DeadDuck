#!/bin/sh
# Installs DeadDuck from this folder. It needs Docker, and no network.
set -eu

prefix="${HOME}/.local"
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) prefix="${2:?--prefix needs a folder}"; shift 2 ;;
        *) echo "usage: ./install.sh [--prefix FOLDER]   (default: ~/.local)" >&2; exit 2 ;;
    esac
done
fail() { echo "install: $1" >&2; exit 1; }

cd "$(dirname "$0")"
[ "$(uname -s) $(uname -m)" = "Linux x86_64" ] || fail "this file is for Linux on x86-64 computers"
[ "$(id -u)" -ne 0 ] || [ -n "${DEADDUCK_ALLOW_ROOT:-}" ] ||
    fail "run this as the user who will analyse files, not as root"
command -v docker >/dev/null || fail "Docker is missing. Install it first, see quick-start.md"
docker info >/dev/null 2>&1 ||
    fail "Docker does not answer. Start it, and check that your user may use it (group 'docker')"

echo "1/4  Checking the files"
sha256sum --check --quiet --strict SHA256SUMS || fail "this copy is damaged. Copy it again"

echo "2/4  Loading the analysis tools into Docker"
gunzip -c images.tar.gz | docker load --quiet >/dev/null

echo "3/4  Installing the program in ${prefix}"
target="${prefix}/lib/deadduck"
mkdir -p "${prefix}/lib" "${prefix}/bin"
new=$(mktemp -d "${prefix}/lib/deadduck-new.XXXXXX")
cp -R python LICENSE backup.md file-types.md licences.md quick-start.md safe-handling.md VERSION "${new}/"
chmod 755 "${new}"
if [ -e "${target}" ]; then
    [ -f "${target}/VERSION" ] || fail "${target} exists and is not DeadDuck. Move it away first"
    old=$(mktemp -d "${prefix}/lib/deadduck-old.XXXXXX")
    mv "${target}" "${old}/"
fi
mv "${new}" "${target}"
[ -z "${old:-}" ] || rm -rf "${old:?}"
cat > "${prefix}/bin/deadduck" <<END
#!/bin/sh
exec "${target}/python/bin/python3" -I -m deadduck.cli.main "\$@"
END
chmod 755 "${prefix}/bin/deadduck"

echo "4/4  Allowing the isolation layer"
profile=/etc/apparmor.d/deadduck-worker
if ! docker info --format '{{.SecurityOptions}}' | grep -q apparmor; then
    echo "     Not needed on this computer"
elif cmp -s apparmor.profile "${profile}"; then
    echo "     Already done"
else
    echo "     Ubuntu and Debian block it unless an administrator allows it for DeadDuck's workers."
    echo "     sudo may ask for your password, to write ${profile}"
    sudo install -m 644 apparmor.profile "${profile}"
    sudo apparmor_parser --replace "${profile}"
fi

echo
"${prefix}/bin/deadduck" doctor
case ":${PATH}:" in
    *":${prefix}/bin:"*) ;;
    *) echo "Add ${prefix}/bin to your PATH, or start ${prefix}/bin/deadduck" ;;
esac
