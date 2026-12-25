# syntax=docker/dockerfile:1
ARG WORKER=deadduck-worker
FROM ${WORKER}
USER root
# capa also asks for packages that connect it to IDA Pro. DeadDuck does not use IDA, and one of
# those packages is proprietary, so requirements.txt leaves them and their dependencies out.
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --root-user-action=ignore \
        --no-deps --require-hashes --only-binary :all: -r /tmp/requirements.txt
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/capa/
# Rules and library signatures are pinned to exact versions, which the plugin's version covers.
ADD https://github.com/mandiant/capa-rules.git#4442536bae7ba9887f793083bf99a0abeb172a2e /opt/capa-rules
ADD https://github.com/mandiant/capa.git#85813ebc5b99ccdbe43147e46796d0bd6700f30a:sigs /opt/capa-sigs
RUN chmod -R a+rX /opt && rm -rf /opt/capa-rules/.git*
USER 1000:1000
