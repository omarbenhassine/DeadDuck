# shellcheck shell=sh
# What install.sh, go-back.sh and remove.sh share. An installation looks like this:
#
#     PREFIX/bin/deadduck                the start command
#     PREFIX/lib/deadduck/installation   marks the folder as DeadDuck's
#     PREFIX/lib/deadduck/lock           held while DeadDuck runs, and while a script changes it
#     PREFIX/lib/deadduck/current        a link to the version in use. Changing it is the one step
#                                        that replaces a version
#     PREFIX/lib/deadduck/versions/ID    a version: its Python, pages, scripts, installed.toml with
#                                        the exact images, and "before" with the ID of the earlier one
#
# Docker counts who needs an image: each version gives its images a tag of its own, and Docker
# deletes an image when its last tag goes. The security profile has the start of its SHA-256 in its
# name, and so do those tags. So a profile is needed for as long as such a tag exists.

fail() { echo "${name}: $1" >&2; exit 1; }
warn() { echo "${name}: $1" >&2; }
step() { :; }  # marks where a test stops the script

# Text as one word for a shell, to print commands that can be copied.
quoted() { printf "'"; printf '%s' "$1" | sed "s/'/'\\\\''/g"; printf "'"; }

as_admin() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

places() {  # the folder that the user chose
    case "$1" in *"
"*) fail "the folder's name must not have a line break" ;; esac
    prefix=$(realpath -m -- "$1")
    root="${prefix}/lib/deadduck"
    start="${prefix}/bin/deadduck"
}

usual_home() {
    if [ -n "${DEADDUCK_HOME:-}" ]; then realpath -m -- "${DEADDUCK_HOME}"
    else realpath -m -- "${XDG_DATA_HOME:-${HOME}/.local/share}/deadduck"; fi
}

starts_deadduck() { grep -qF -- '-I -m deadduck.cli.main' "${start}" 2>/dev/null; }

is_ours() { [ -f "${root}/installation" ] && [ ! -L "${root}" ]; }

version_in_use() { [ ! -L "${root}/current" ] || basename "$(readlink "${root}/current")"; }

is_whole() { [ -n "$1" ] && [ -f "${root}/versions/$1/installed.toml" ]; }

version_before() {  # the version to which one can go back from this one
    [ ! -f "${root}/versions/$1/before" ] || cat "${root}/versions/$1/before"
}

# Nobody else may start or change DeadDuck until this script ends, however it ends.
hold() {
    command -v flock >/dev/null || fail "the program flock is missing. Install the package util-linux"
    exec 9>>"${root}/lock"
    flock --exclusive --nonblock 9 || running
}
not_running() {  # finds also a program from before there was such a lock
    for process in /proc/[0-9]*; do
        case "$(readlink "${process}/exe" 2>/dev/null)" in "${root}/"*) running ;; esac
    done
}
running() {
    fail "DeadDuck is running, or another installer is. Let scans end, close the web interface
(Ctrl-C where 'deadduck gui' runs) and AI programs that use DeadDuck. Then try again. Nothing was changed"
}

docker_answers() {
    docker info >/dev/null 2>&1 </dev/null ||
        fail "Docker does not answer. Start it, for example with: sudo systemctl start docker
Also check that your user may use it (group 'docker'). Nothing was changed"
}

# Security profile

uses_profiles() { docker info --format '{{.SecurityOptions}}' </dev/null | grep -q apparmor; }

profile_of() { sed -n 's/^profile = "\(deadduck-worker-[0-9a-f]*\)"$/\1/p' "$1/installed.toml"; }

allow() {  # loads the profile of the version in this folder
    profile=$(profile_of "$1")
    file="/etc/apparmor.d/${profile}"
    if ! uses_profiles; then
        echo "     Not needed on this computer"
    elif cmp -s "$1/apparmor.profile" "${file}"; then
        echo "     Already done"
    else
        echo "     Ubuntu and Debian block it unless an administrator allows it for DeadDuck's workers."
        echo "     sudo may ask for your password, to write ${file}"
        # The file comes last, so that it is only there if the profile was accepted.
        as_admin apparmor_parser --replace "$1/apparmor.profile" &&
            as_admin install -m 644 "$1/apparmor.profile" "${file}"
    fi
}

forget_profile() {  # unless an installation, of anybody on this computer, still needs it
    file="/etc/apparmor.d/$1"
    if [ ! -e "${file}" ]; then return 0; fi
    needed=$(docker image ls --quiet --filter "reference=deadduck-*:installed-*-${1##*-}" </dev/null) ||
        return 1
    if [ -n "${needed}" ]; then return 0; fi
    echo "     sudo may ask for your password, to delete ${file}"
    as_admin apparmor_parser --remove "${file}" 2>/dev/null || true  # it may not be loaded
    as_admin sh -c 'rm -f -- "$1" /var/cache/apparmor/*/"$2"' - "${file:?}" "${1:?}"
}

# Versions

drop_images() {  # the tags of one version, and what only they kept
    tags=$(docker image ls --format '{{.Repository}}:{{.Tag}}' \
        --filter "reference=deadduck-*:installed-$1-*" </dev/null) || return 1
    # Left over if an installer was stopped before it gave the images their own tags.
    if [ -f "${root}/versions/$1/loading" ]; then
        while read -r _ tag; do
            if docker image inspect "${tag}" >/dev/null 2>&1 </dev/null; then
                tags="${tags} ${tag}"
            fi
        done < "${root}/versions/$1/loading"
    fi
    for tag in ${tags}; do
        docker image rm "${tag}" >/dev/null </dev/null || return 1
    done
}

drop_version() {
    folder="${root}/versions/$1"
    profile=""
    [ ! -f "${folder}/installed.toml" ] || profile=$(profile_of "${folder}")
    if command -v docker >/dev/null; then
        drop_images "$1" || return 1
        [ -z "${profile}" ] || forget_profile "${profile}" || return 1
    fi
    rm -rf -- "${root:?}/versions/${1:?}"
}

# Deletes every version that is neither in use nor the one before it.
tidy() {
    used=$(version_in_use)
    kept=""
    [ -z "${used}" ] || kept=$(version_before "${used}")
    for folder in "${root}/versions"/*; do
        [ -d "${folder}" ] || continue
        found=$(basename "${folder}")
        [ "${found}" != "${used}" ] && [ "${found}" != "${kept}" ] || continue
        drop_version "${found}" ||
            warn "${folder} could not be deleted. The next update, or remove.sh, tries again"
    done
}

use_version() {  # one step: before it, the old version is in use, and after it the new one
    ln -sfn "versions/$1" "${root}/current.new"
    mv -T "${root}/current.new" "${root}/current"
}

# Runs cases.py, which knows the case database, with a packed Python that works.
with_cases() {
    for python in "${python_first:-}" "${root}/current" "${root}/versions"/*; do
        if "${python}/python/bin/python3" -I -B -c 'import sqlite3' 2>/dev/null; then
            "${python}/python/bin/python3" -I -B "${here}/cases.py" "$@"
            return
        fi
    done
    return 9
}
