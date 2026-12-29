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
        --no-deps --require-hashes --only-binary :all: -r /tmp/requirements.txt && \
    # Two libraries of Microsoft Windows that vivisect brings along. Nothing here can use them.
    rm /usr/local/lib/python3.12/site-packages/vtrace/platforms/windll/*/*.dll
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/capa/
# Rules and library signatures are pinned to exact versions, which the plugin's version covers.
ADD https://github.com/mandiant/capa-rules.git#4442536bae7ba9887f793083bf99a0abeb172a2e /opt/capa-rules
# One file at a time: capa's whole repository would bring its test collection, with live malware.
ADD --checksum=sha256:e0042918fa80d432a1914680816996ac397afc30b05d3161192f29de63e66e79 https://raw.githubusercontent.com/mandiant/capa/85813ebc5b99ccdbe43147e46796d0bd6700f30a/sigs/1_flare_msvc_rtf_32_64.sig /opt/capa-sigs/
ADD --checksum=sha256:c6f6084f1553f3a4a515bcefe7a72fe2b3564c8338c01fa9add1166276bf09f1 https://raw.githubusercontent.com/mandiant/capa/85813ebc5b99ccdbe43147e46796d0bd6700f30a/sigs/2_flare_msvc_atlmfc_32_64.sig /opt/capa-sigs/
ADD --checksum=sha256:6fa7dda3ffb523d2f555348db47c67b9820a40153bfacd543c9ea02a1ecd83a8 https://raw.githubusercontent.com/mandiant/capa/85813ebc5b99ccdbe43147e46796d0bd6700f30a/sigs/3_flare_common_libs.sig /opt/capa-sigs/
RUN chmod -R a+rX /opt && rm -rf /opt/capa-rules/.git*
USER 1000:1000
