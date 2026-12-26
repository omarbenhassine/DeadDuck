ARG WORKER=deadduck-worker
FROM ${WORKER} AS downloads
USER root
ADD --checksum=sha256:2b539cf067b2ad48e1baa5093dbaa8818b73542d1222a0ffde9dc5f2922ea62e https://github.com/ip7z/7zip/releases/download/26.06/7z2606-linux-x64.tar.xz /dl/7z.tar.xz
RUN python -c "import tarfile; tarfile.open('/dl/7z.tar.xz').extractall('/dl', filter='data')"

FROM ${WORKER}
USER root
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /tmp/requirements.txt
COPY --from=downloads /dl/7zzs /usr/local/bin/7zz
COPY --from=downloads /dl/License.txt /usr/share/doc/7zip/License.txt
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/installer/
USER 1000:1000
