ARG WORKER=deadduck-worker
FROM ${WORKER}
USER root
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --root-user-action=ignore \
        --no-deps --require-hashes --only-binary :all: -r /tmp/requirements.txt && \
    # Two libraries of Microsoft Windows that vivisect brings along. Nothing here can use them.
    rm /usr/local/lib/python3.12/site-packages/vtrace/platforms/windll/*/*.dll
# Two small packages that DeadDuck does not need are replaced, see the files.
COPY stubs/ /usr/local/lib/python3.12/site-packages/
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/floss/
USER 1000:1000
