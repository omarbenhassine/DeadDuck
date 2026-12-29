#!/bin/sh
# Installs or updates DeadDuck from this folder. It needs Docker, and no network.
#
# Nothing is changed before every check has passed. A new version is put next to the old one, and
# one single step makes it the one in use. So if this is stopped, one complete version is there,
# and running it again finishes the work. common.sh describes the folders.
set -eu
name="install"
here=$(dirname "$(realpath "$0")")
. "${here}/common.sh"

usage() {
    echo "usage: ./install.sh [--prefix FOLDER]   (default: ~/.local)"
    echo "go-back.sh returns to the version before an update, and remove.sh removes DeadDuck."
}

options() {
    chosen="${HOME}/.local"
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) chosen="${2:?--prefix needs a folder}"; shift 2 ;;
            --help) usage; exit 0 ;;
            *) usage >&2; exit 2 ;;
        esac
    done
    places "${chosen}"
}

existing() {  # the nearest folder that is there already
    path="$1"
    while [ ! -d "${path}" ]; do path=$(dirname "${path}"); done
    echo "${path}"
}

free_mb() { df -Pk -- "$1" 2>/dev/null | awk 'NR == 2 { print int($4 / 1024) }'; }

room() {
    read -r program images < "${here}/needs"  # in MB
    place=$(existing "${prefix}")
    docker_place=$(docker info --format '{{.DockerRootDir}}' </dev/null)
    there=$(free_mb "${docker_place}")
    if [ -z "${there}" ]; then
        warn "the free space for Docker in ${docker_place} cannot be read. It needs ${images} MB"
    elif [ "$(stat -c %d -- "${place}")" = "$(stat -c %d -- "${docker_place}")" ]; then
        program=$((program + images))
    elif [ "${there}" -lt "${images}" ]; then
        fail "Docker needs ${images} MB in ${docker_place}, and ${there} MB are free. Make room, for
example by deleting images that you do not need any more. Nothing was changed"
    fi
    here_free=$(free_mb "${place}")
    [ "${here_free}" -ge "${program}" ] ||
        fail "DeadDuck needs ${program} MB in ${place}, and ${here_free} MB are free. Make room and
try again. Nothing was changed"
}

check() {
    [ "$(uname -s) $(uname -m)" = "Linux x86_64" ] ||
        fail "this file is for Linux on x86-64 computers. On Windows, use it inside WSL2"
    [ "$(id -u)" -ne 0 ] || [ -n "${DEADDUCK_ALLOW_ROOT:-}" ] ||
        fail "run this as the user who will analyse files, not as root"
    command -v docker >/dev/null || fail "Docker is missing. Install it first, see docs/quick-start.md"
    docker_answers
    ! uses_profiles || [ "$(id -u)" -eq 0 ] || command -v sudo >/dev/null ||
        fail "sudo is missing. An administrator has to allow DeadDuck's isolation layer once"

    place=$(existing "${prefix}")
    if [ -d "${prefix}/lib" ]; then place="${prefix}/lib"; fi
    [ -w "${place}" ] || fail "you may not write in ${place}. Choose another folder with --prefix"
    if [ -e "${root}" ] || [ -L "${root}" ]; then
        is_ours || { [ -f "${root}/VERSION" ] && [ -d "${root}/python" ]; } ||
            fail "${root} exists and is not DeadDuck. Move it away first"
        [ -O "${root}" ] || fail "${root} belongs to somebody else. Run this as that user"
        not_running
        if is_ours; then hold; fi
    fi
    if [ -e "${start}" ] || [ -L "${start}" ]; then
        starts_deadduck || fail "${start} exists and is not from this installer. Move it away first"
    fi
    room

    echo "1/4  Checking the files"
    (cd "${here}" && sha256sum --check --quiet --strict SHA256SUMS) ||
        fail "this copy is damaged. Copy it again. Nothing was changed"
    python_first="${here}"
    with_cases opens "$(usual_home)" "$(cat "${here}/layout")" ||
        fail "the case database does not fit, see above"
}

prepare_root() {
    if is_ours; then return 0; fi
    if [ -e "${root}" ]; then  # DeadDuck 0.0.1, which had no such mark
        : > "${root}/installation.new"
        mv "${root}/installation.new" "${root}/installation"
    else
        made=""
        [ -e "${prefix}/lib" ] || made="${made} lib"
        [ -e "${prefix}/bin" ] || made="${made} bin"
        mkdir -p "${prefix}/lib" "${prefix}/bin"
        mkdir -p "${root}.new"
        echo "made:${made} " > "${root}.new/installation"
        mv -T "${root}.new" "${root}"
    fi
    hold
}

load_images() {
    cp "${here}/images.txt" "${new}/loading"
    step "before the images"
    gunzip -c "${here}/images.tar.gz" | docker load --quiet >/dev/null
    step "images loaded"
    short=$(sha256sum "${here}/apparmor.profile" | cut -c 1-8)
    {
        echo "# Written by the installer. Do not change it."
        echo "profile = \"deadduck-worker-${short}\""
        echo "[images]"
        while read -r image loaded; do
            tag="${image%%:*}:installed-${id}-${short}"
            docker tag "${loaded}" "${tag}" </dev/null || exit 1
            exact=$(docker image inspect --format '{{.Id}}' "${tag}" </dev/null) || exit 1
            echo "\"${image}\" = \"${exact}\""
        done < "${here}/images.txt"
    } > "${new}/record"
    [ "$(grep -c '"sha256:[0-9a-f]\{64\}"$' "${new}/record")" -eq "$(wc -l < "${here}/images.txt")" ] ||
        fail "Docker did not take every analysis tool. Try again"
    while read -r _ loaded; do
        docker image rm "${loaded}" >/dev/null </dev/null || true  # it has the other tag now
    done < "${here}/images.txt"
    rm "${new:?}/loading"
}

write_start() {
    cat > "${start}.new" <<END
#!/bin/sh
# Written by DeadDuck's installer. It holds a lock, so that no update happens while DeadDuck runs.
root=$(quoted "${root}")
exec 9<"\${root}/lock"
flock --shared --nonblock 9 || {
    echo "deadduck: DeadDuck is being installed, updated or removed. Try again in a moment" >&2
    exit 1
}
[ ! -e "\${root}/unfinished" ] || cat "\${root}/unfinished" >&2
exec "\${root}/current/python/bin/python3" -I -m deadduck.cli.main "\$@"
END
    chmod 755 "${start}.new"
    mv -T "${start}.new" "${start}"
}

leftovers() {  # if this stops before the new version is in use
    code=$?
    trap - EXIT
    if [ -n "${new:-}" ] && [ "$(version_in_use)" != "${id}" ]; then
        warn "not finished. Cleaning up"
        drop_version "${id}" || warn "some of it is left. Running this again deletes it"
    fi
    exit "${code}"
}

same_images() { [ "$(grep '^"' "$1/installed.toml")" = "$(grep '^"' "$2/installed.toml")" ]; }

tell_about_before() {
    kept=$(version_before "${id}")
    if ! is_whole "${kept}"; then return 0; fi
    folder="${root}/versions/${kept}"
    size=$(du -sm -- "${folder}" | cut -f 1)
    tools="Its analysis tools are the same as the new ones, and take no extra space."
    if ! same_images "${folder}" "${root}/versions/${id}"; then
        read -r _ most < "${folder}/needs"
        tools="Its analysis tools take up to ${most} MB more, less what both versions share."
    fi
    echo
    echo "Version $(cat "${folder}/VERSION") is kept, so that you can go back once. It takes ${size} MB."
    echo "${tools}"
    echo "  Go back:         $(quoted "${root}/go-back.sh")"
    echo "  Free its space:  $(quoted "${root}/remove.sh") --earlier"
}

main() {
    options "$@"
    check
    trap leftovers EXIT
    trap 'exit 130' INT TERM HUP
    prepare_root
    rm -f -- "${root:?}/unfinished"
    mkdir -p "${root}/versions"
    tidy  # what an interrupted attempt left

    echo "2/4  Loading the analysis tools into Docker"
    old=$(version_in_use)
    release=$(sha256sum "${here}/SHA256SUMS" | cut -d ' ' -f 1)
    id="$(cat "${here}/VERSION")-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"
    new="${root}/versions/${id}"
    mkdir "${new}"
    load_images
    step "images recorded"

    echo "3/4  Installing the program in ${prefix}"
    (cd "${here}" && cp -R python docs tools LICENSE ./*.md VERSION layout needs \
        common.sh cases.py go-back.sh remove.sh "${new}/")
    chmod 755 "${new}"
    echo "${release}" > "${new}/release"
    sed "s/deadduck-worker/deadduck-worker-${short}/g" "${here}/apparmor.profile" \
        > "${new}/apparmor.profile"
    if is_whole "${old}"; then
        # Repairing a version, or replacing one that does not start, must not push out the good
        # one before it.
        if [ "$(cat "${root}/versions/${old}/release")" = "${release}" ] ||
            ! "${root}/versions/${old}/python/bin/python3" -I -B -c 'import deadduck.cli.main' 2>/dev/null
        then version_before "${old}" > "${new}/before"
        else echo "${old}" > "${new}/before"; fi
    fi
    mv "${new}/record" "${new}/installed.toml"  # last, because it says that all is here
    step "program copied"

    echo "4/4  Allowing the isolation layer"
    allow "${new}" || fail "the isolation layer was not allowed. The version in use did not change"
    step "isolation allowed"

    use_version "${id}"
    step "version changed"
    write_start
    step "start command written"
    for script in go-back.sh remove.sh; do ln -sfn "current/${script}" "${root}/${script}"; done
    if [ -d "${root}/python" ]; then
        rm -rf -- "${root:?}/python" "${root:?}/LICENSE" "${root:?}/VERSION" "${root:?}"/*.md
        echo "     DeadDuck 0.0.1 was replaced. There is no way back to it, because it did not record"
        echo "     its analysis tools. Those are still in Docker. docs/quick-start.md says how to delete them."
    fi
    tidy
    step "tidied"
    trap - EXIT

    exec 9>&-  # DeadDuck may start again
    echo
    good=0
    "${start}" doctor || good=1
    tell_about_before
    if [ "${good}" -ne 0 ]; then
        echo
        warn "DeadDuck is installed, but the check above found a problem"
        if is_whole "$(version_before "${id}")"; then
            echo "To go back to the version before, run: $(quoted "${root}/go-back.sh")" >&2
        fi
        exit 1
    fi
    case ":${PATH}:" in
        *":${prefix}/bin:"*) ;;
        *) echo; echo "Add ${prefix}/bin to your PATH, or start $(quoted "${start}")" ;;
    esac
    exit 0
}

main "$@"
