ARG WORKER=deadduck-worker
FROM ${WORKER}
USER root
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /tmp/requirements.txt
# The package itself comes without its licence.
ADD --chmod=755 --checksum=sha256:fdf05444c9178e662fa28810d94a1fa6ec32d7be798241c98094213317265880 https://raw.githubusercontent.com/VirusTotal/yara-x/v1.25.0/LICENSE /usr/share/licenses/yara-x/LICENSE
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/yara/
COPY rules/ /rules/
# Checks every bundle and compiles the rules, so a broken rule stops the build and not a scan.
RUN python -I -m deadduck.plugins.yara.bundles /rules /rules.compiled
USER 1000:1000
