# Base image for every analyser. It holds gVisor and the code that starts it, nothing else.
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS downloads
ADD --checksum=sha256:7a423538180d3a41165843920829b9b6bfa22429d93652d5f8cb54b84242b2f9 https://storage.googleapis.com/gvisor/releases/pool/20261225.0/binary-amd64/runsc.deb /dl/runsc.deb
ADD --checksum=sha256:5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb https://files.pythonhosted.org/packages/81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/pip-26.3.1-py3-none-any.whl /dl/
# Only what runs a worker is kept. The parts for Kubernetes, snapshots and statistics bring many
# libraries along, whose flaws would have to be watched for nothing.
RUN dpkg-deb -x /dl/runsc.deb /dl/gvisor \
    && cd /dl/gvisor/usr/bin \
    && rm containerd-shim-runsc-v1 gvisor-bin/checkpointgofer gvisor-bin/runsc-metric-server

FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=downloads /dl/gvisor/usr/bin/ /usr/bin/
ADD --chmod=755 --checksum=sha256:0fbab5c58efbdf6d31e8085214f2dd821659c03d73cff3ed2b08e98826ea1cd9 https://raw.githubusercontent.com/google/gvisor/release-20261225.0/LICENSE /usr/share/licenses/gvisor/LICENSE
# The pip that comes with Python 3.12 has known flaws, and Python keeps a second copy of it. The
# analysers are built with this one.
RUN --mount=type=bind,from=downloads,source=/dl,target=/dl \
    pip install --no-cache-dir --quiet --root-user-action=ignore --no-index /dl/pip-26.3.1-py3-none-any.whl \
    && rm -r /usr/local/lib/python3.12/ensurepip
COPY entry.py /deadduck/entry.py
COPY lib/ /usr/local/lib/python3.12/site-packages/
# gVisor mounts the sample and the results folder here, and cannot create them itself.
RUN mkdir /in /out && touch /in/sample
USER 1000:1000
ENTRYPOINT ["python", "-I", "/deadduck/entry.py"]
