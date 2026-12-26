# Trial image: gVisor plus three analysis tools. Every download is pinned.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS downloads
ADD --checksum=sha256:7a423538180d3a41165843920829b9b6bfa22429d93652d5f8cb54b84242b2f9 https://storage.googleapis.com/gvisor/releases/pool/20261225.0/binary-amd64/runsc.deb /dl/runsc.deb
ADD --checksum=sha256:2b539cf067b2ad48e1baa5093dbaa8818b73542d1222a0ffde9dc5f2922ea62e https://github.com/ip7z/7zip/releases/download/26.06/7z2606-linux-x64.tar.xz /dl/7z.tar.xz
# Two harmless Windows programs: the ninja build tool, and a launcher that ships with pip.
ADD --checksum=sha256:1293f4078278b70d0ee4b6cc8f3a9e030656c9b2f59909970343c4fe76070118 https://files.pythonhosted.org/packages/3f/dd/3766b5f4d32e8a9b97d195496b0b01fbbe2e1a41669dab0cd6492a6ce199/ninja-1.13.2-py3-none-win_amd64.whl /dl/ninja.whl
RUN dpkg-deb -x /dl/runsc.deb /dl/gvisor \
    && mkdir /dl/7z /dl/samples \
    && python -c "import tarfile; tarfile.open('/dl/7z.tar.xz').extract('7zzs', '/dl/7z', filter='data')" \
    && python -c "import zipfile; z = zipfile.ZipFile('/dl/ninja.whl'); n = next(i for i in z.namelist() if i.endswith('ninja.exe')); open('/dl/samples/large.exe', 'wb').write(z.read(n))" \
    && cp "$(python -c 'import pip, pathlib; print(pathlib.Path(pip.__file__).parent)')/_vendor/distlib/t64.exe" /dl/samples/small.exe

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
COPY requirements.txt /tmp/requirements.txt
# The optional "ca" secret lets the build work behind a company proxy that inspects HTTPS.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --quiet --disable-pip-version-check --require-hashes --only-binary :all: -r /tmp/requirements.txt \
    || pip install --no-cache-dir --quiet --disable-pip-version-check --require-hashes -r /tmp/requirements.txt
ADD https://github.com/mandiant/capa-rules.git#4442536bae7ba9887f793083bf99a0abeb172a2e /opt/capa-rules
# One file at a time: capa's whole repository would bring its test collection, with live malware.
ADD --checksum=sha256:e0042918fa80d432a1914680816996ac397afc30b05d3161192f29de63e66e79 https://raw.githubusercontent.com/mandiant/capa/85813ebc5b99ccdbe43147e46796d0bd6700f30a/sigs/1_flare_msvc_rtf_32_64.sig /opt/capa-sigs/
ADD --checksum=sha256:c6f6084f1553f3a4a515bcefe7a72fe2b3564c8338c01fa9add1166276bf09f1 https://raw.githubusercontent.com/mandiant/capa/85813ebc5b99ccdbe43147e46796d0bd6700f30a/sigs/2_flare_msvc_atlmfc_32_64.sig /opt/capa-sigs/
ADD --checksum=sha256:6fa7dda3ffb523d2f555348db47c67b9820a40153bfacd543c9ea02a1ecd83a8 https://raw.githubusercontent.com/mandiant/capa/85813ebc5b99ccdbe43147e46796d0bd6700f30a/sigs/3_flare_common_libs.sig /opt/capa-sigs/
COPY --from=downloads /dl/gvisor/usr/bin/ /usr/bin/
COPY --from=downloads /dl/7z/7zzs /usr/local/bin/7zz
COPY --from=downloads /dl/samples /samples
RUN cd /samples && 7zz a -bso0 -pinfected protected.7z small.exe && chmod -R a+rX /samples /opt
COPY worker.py probe.py /trial/
USER 1000:1000
ENTRYPOINT ["python", "/trial/worker.py"]
