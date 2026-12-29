ARG WORKER=deadduck-worker
FROM ${WORKER}
USER root
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /tmp/requirements.txt && \
    # Magika's own command line program. DeadDuck does not use it.
    rm /usr/local/bin/magika
# The package itself comes without its licence.
ADD --chmod=755 --checksum=sha256:58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd https://raw.githubusercontent.com/google/magika/python-v1.0.3/LICENSE /usr/share/licenses/magika/LICENSE
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/identify/
USER 1000:1000
