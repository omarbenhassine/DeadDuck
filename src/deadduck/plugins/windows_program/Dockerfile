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
ADD --chmod=755 --checksum=sha256:998dc6a9d251b4d9d4274d8a7e121fe20c33b1dfd4300bca276e87da23dc582e https://raw.githubusercontent.com/lief-project/LIEF/1.0.0/LICENSE /usr/share/licenses/lief/LICENSE
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/windows_program/
USER 1000:1000
