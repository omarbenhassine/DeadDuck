#!/bin/sh
# Returns to the version of DeadDuck from before the last update. This is possible once.
#
# First it only looks. Then the case database is replaced, if the earlier version needs that, and
# one single step makes the earlier version the one in use. If this is stopped in between, the
# newer version still works, and running this again finishes the work.
set -eu
name="go-back"
here=$(dirname "$(realpath "$0")")
. "${here}/common.sh"

usage() {
    echo "usage: go-back.sh [--home FOLDER] [--yes]"
    echo "--home  the folder with your cases, if you do not use the usual one"
    echo "--yes   do not ask"
}

main() {
    home=$(usual_home)
    sure=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --home) home=$(realpath -m -- "${2:?--home needs a folder}"); shift 2 ;;
            --yes) sure=1; shift ;;
            --help) usage; exit 0 ;;
            *) usage >&2; exit 2 ;;
        esac
    done
    case "${here}" in
        */lib/deadduck/versions/*) places "${here%/lib/deadduck/versions/*}" ;;
        *) fail "start the go-back.sh in the folder lib/deadduck of your installation" ;;
    esac
    is_ours || fail "${root} is not an installation of DeadDuck"
    [ -O "${root}" ] || fail "${root} belongs to somebody else. Run this as that user"
    not_running
    hold

    now=$(version_in_use)
    old=$(version_before "${now}")
    if ! is_whole "${old}" && [ -e "${root}/unfinished" ]; then
        # It was stopped after the earlier version came into use. Only the cleaning up is left.
        docker_answers
        rm -f -- "${root:?}/unfinished"
        tidy
        echo "Going back is finished. The version in use is $(cat "${root}/current/VERSION")."
        exit 0
    fi
    is_whole "${old}" || fail "there is no earlier version to go back to"
    earlier="${root}/versions/${old}"
    layout=$(cat "${earlier}/layout")
    docker_answers
    for image in $(sed -n 's/^".*" = "\(sha256:[0-9a-f]*\)"$/\1/p' "${earlier}/installed.toml"); do
        docker image inspect "${image}" >/dev/null 2>&1 </dev/null ||
            fail "an analysis tool of the earlier version is no longer in Docker. Nothing was changed"
    done
    "${earlier}/python/bin/python3" -I -B -c 'import deadduck.cli.main' ||
        fail "the earlier version does not start. Nothing was changed"

    echo "Going back from $(cat "${root}/versions/${now}/VERSION") to $(cat "${earlier}/VERSION")."
    python_first="${earlier}"
    with_cases explain "${home}" "${layout}" || fail "going back is not possible, see above"
    echo "The newer version is deleted. To get it again, you need its installer."
    if [ -z "${sure}" ]; then
        printf 'Go back? Type yes: '
        read -r answer || answer=""
        [ "${answer}" = yes ] || { echo "Nothing was changed."; exit 1; }
    fi

    allow "${earlier}" || fail "the isolation layer was not allowed. Nothing else was changed"
    step "isolation allowed"
    echo "deadduck: going back to an earlier version was interrupted. Finish it with:
  $(quoted "${root}/go-back.sh")" > "${root}/unfinished.new"
    mv "${root}/unfinished.new" "${root}/unfinished"
    step "note written"
    with_cases restore "${home}" "${layout}" || {
        rm -f -- "${root:?}/unfinished"
        fail "going back is not possible, see above"
    }
    step "cases restored"
    use_version "${old}"
    step "version changed"
    rm -f -- "${root:?}/unfinished"
    tidy
    step "tidied"
    exec 9>&-
    echo
    "${start}" doctor
    exit
}

main "$@"
