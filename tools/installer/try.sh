#!/bin/sh
# Installs a bundle and scans the EICAR test file, all without a network. For the checks on GitHub:
# it first removes this computer's DeadDuck images, to prove that the bundle brings its own.
#
#     tools/installer/try.sh dist/deadduck-*.tar
set -eu
bundle=$(realpath "$1")
work=$(mktemp -d)
docker image ls --format '{{.Repository}}:{{.Tag}}' 'deadduck-*' | xargs --no-run-if-empty docker image rm >/dev/null
tar -xf "${bundle}" -C "${work}"
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "${work}/eicar.txt"

cat > "${work}/steps.sh" <<'END'
set -eu
if [ "$(wc -l < /proc/net/route)" -gt 1 ]; then echo "there is still a network" >&2; exit 1; fi
"${WORK}"/deadduck-*/install.sh --prefix "${WORK}/local"
"${WORK}/local/bin/deadduck" scan "${WORK}/eicar.txt" > "${WORK}/result"
grep -q "1 finding to check" "${WORK}/result"
cd "${WORK}"
"${WORK}/local/bin/deadduck" report 1
grep -q "EICAR test file" deadduck-case-0001.html

"${WORK}/local/bin/deadduck" practice > "${WORK}/practice"
grep -q "2 findings to check" "${WORK}/practice"
"${WORK}/local/bin/deadduck" tree 2 | grep -q "decoded-1.txt"  # the innermost part
if find "${WORK}/local/lib/deadduck" -path "*practice*" -name "*.js" | grep .; then exit 1; fi
"${WORK}/local/bin/deadduck" purge 2 --yes

"${WORK}/local/bin/deadduck" gui --no-browser --json > "${WORK}/address" &
gui=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "${WORK}/address" ] && break; sleep 1; done
address=$(sed 's/.*"\(http[^"]*\)".*/\1/' "${WORK}/address")
curl --silent --show-error --fail "${address%%#*}" | grep -q 'src="/assets/'
curl --silent --show-error --fail --header "Authorization: Bearer ${address##*token=}" \
    "${address%%#*}api/cases" | grep -q '"to_check": *1'
# The button of the empty list asks for this. The case is new, so its checks run as well.
curl --silent --show-error --fail --request POST --header "Authorization: Bearer ${address##*token=}" \
    "${address%%#*}api/practice" | grep -q '"title": *"Practice case"'
for _ in $(seq 60); do
    curl --silent --show-error --fail --header "Authorization: Bearer ${address##*token=}" \
        "${address%%#*}api/cases" > "${WORK}/cases"
    grep -q '"to_check": *2.*"unfinished": *false' "${WORK}/cases" && break
    sleep 1
done
grep -q '"to_check": *2' "${WORK}/cases"
kill "${gui}"
wait "${gui}" || { echo "the web interface did not stop cleanly" >&2; exit 1; }

"${WORK}"/deadduck-*/install.sh --prefix "${WORK}/local" >/dev/null  # an update keeps the cases
"${WORK}/local/bin/deadduck" case | grep -q "1 finding to check"
echo "The bundle works without a network."
END
sudo --preserve-env=DEADDUCK_ALLOW_ROOT unshare --net \
    sh -c 'ip link set lo up && exec "$@"' - \
    sudo --user "$(id -un)" --preserve-env=DEADDUCK_ALLOW_ROOT env WORK="${work}" \
    DEADDUCK_HOME="${work}/home" sh "${work}/steps.sh"
