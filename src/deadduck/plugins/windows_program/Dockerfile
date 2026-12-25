# syntax=docker/dockerfile:1
ARG WORKER=deadduck-worker
FROM ${WORKER}
USER root
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /tmp/requirements.txt
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/windows_program/
USER 1000:1000
