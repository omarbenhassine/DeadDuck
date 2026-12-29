#!/bin/sh
# Removes DeadDuck. Your cases stay, unless you ask for them to be deleted too.
#
# It touches only what an installation recorded as its own: never Docker itself, other images, or a
# folder that is not DeadDuck's. It can run again if it was stopped, also from the unpacked
# installer, and it does not need a DeadDuck that works.
set -eu
name="remove"
here=$(dirname "$(realpath "$0")")
. "${here}/common.sh"

usage() {
    echo "usage: remove.sh [--earlier | --cases] [--home FOLDER] [--prefix FOLDER]"
    echo "--earlier  delete only the version from before the last update"
    echo "--cases    delete all cases and samples as well, after a question"
    echo "--home     the folder with your cases, if you do not use the usual one"
    echo "--prefix   where DeadDuck is installed, if you start this from the unpacked installer"
}

describe_cases() {
    [ -d "${home}/samples" ] && { [ -f "${home}/cases.db" ] || [ -f "${home}/database.toml" ]; } ||
        fail "${home} is not a folder with DeadDuck's cases. Nothing was changed"
    [ -O "${home}" ] || fail "${home} belongs to somebody else. Nothing was changed"
    number=$(with_cases count "${home}" 2>/dev/null) || number="an unknown number of"
    code=0
    with_cases free "${home}" || code=$?
    [ "${code}" -ne 1 ] || exit 1  # another DeadDuck uses them
    echo "This deletes the cases (${number}), their samples and the key in"
    echo "  ${home}"
    echo "Nobody can bring them back. Backups that you made elsewhere stay."
    [ ! -e "${home}/database.toml" ] ||
        echo "The cases themselves are in PostgreSQL. That database is not deleted."
    printf 'To delete them, type the word delete: '
    read -r answer || answer=""
    [ "${answer}" = delete ] || { echo "Nothing was changed."; exit 1; }
}

delete_cases() {  # by name, because somebody may have put other files there
    cd "${home:?}"
    # The key goes first. Then the samples cannot be read, even if this is stopped.
    if [ -f key ]; then
        head -c 32 /dev/urandom | dd of=key conv=notrunc,fsync 2>/dev/null || true
        rm -f ./key
    fi
    rm -rf ./samples ./.export-*
    rm -f ./cases.db ./cases.db-wal ./cases.db-shm ./cases.db-journal ./cases.db.lock \
        ./cases.db.v*.bak ./case-*.lock ./cases-before-postgres.db ./database.toml \
        ./database.toml.new ./sandbox.toml ./ai.toml
    cd /
    rmdir -- "${home:?}" 2>/dev/null || echo "Other files are in ${home}, so the folder stays."
    echo "The cases are deleted. Reports and exports that you saved elsewhere are not."
}

remove_start() { if starts_deadduck; then rm -f -- "${start:?}"; fi; }

main() {
    home=$(usual_home)
    chosen=""
    cases=""
    earlier=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) chosen="${2:?--prefix needs a folder}"; shift 2 ;;
            --home) home=$(realpath -m -- "${2:?--home needs a folder}"); shift 2 ;;
            --cases) cases=1; shift ;;
            --earlier) earlier=1; shift ;;
            --help) usage; exit 0 ;;
            *) usage >&2; exit 2 ;;
        esac
    done
    [ -z "${cases}" ] || [ -z "${earlier}" ] || { usage >&2; exit 2; }
    if [ -z "${chosen}" ]; then
        chosen="${HOME}/.local"
        case "${here}" in */lib/deadduck/versions/*) chosen="${here%/lib/deadduck/versions/*}" ;; esac
    fi
    places "${chosen}"

    if [ -e "${root}" ] || [ -L "${root}" ]; then
        is_ours || fail "${root} is not an installation that this script knows. Nothing was changed"
        [ -O "${root}" ] || fail "${root} belongs to somebody else. Run this as that user"
        not_running
        hold
        if command -v docker >/dev/null; then docker_answers; fi
    elif [ -z "${cases}" ]; then
        remove_start
        echo "DeadDuck is not installed in ${prefix}."
        exit 0
    fi

    if [ -n "${earlier}" ]; then
        now=$(version_in_use)
        old=$(version_before "${now}")
        is_whole "${old}" || { echo "There is no earlier version."; exit 0; }
        rm -f -- "${root:?}/versions/${now:?}/before"
        drop_version "${old}" || fail "not finished. The next update, or remove.sh, tries again"
        echo "The earlier version is deleted. You cannot go back to it any more."
        exit 0
    fi

    [ -z "${cases}" ] || describe_cases
    if [ -d "${root}" ]; then
        used=$(version_in_use)
        for version in "${root}/versions"/*; do
            if [ ! -d "${version}" ] || [ "${version##*/}" = "${used}" ]; then continue; fi
            drop_version "${version##*/}" || fail "not finished. Run this again"
        done
        step "other versions deleted"
        # The one in use goes last, because this script is in it.
        if [ -n "${used}" ] && [ -d "${root}/versions/${used}" ]; then
            drop_version "${used}" || fail "not finished. Run this again"
        fi
        step "versions deleted"
        remove_start
        made=$(sed -n 's/^made://p' "${root}/installation")
        rm -rf -- "${root:?}"
        for part in lib bin; do  # if they were made for DeadDuck, and nothing else is in them
            case "${made}" in *" ${part} "*) rmdir -- "${prefix:?}/${part:?}" 2>/dev/null || true ;; esac
        done
        echo "DeadDuck is removed from ${prefix}."
    fi
    if [ -n "${cases}" ]; then
        delete_cases
    elif [ -d "${home}" ]; then
        echo "Your cases stay in ${home}"
        echo "To delete them too, run remove.sh --cases from the unpacked installer."
    fi
    exit 0
}

main "$@"
