# Base image for every analyser. It holds gVisor and the code that starts it, nothing else.
FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017 AS downloads
ADD --checksum=sha256:7a423538180d3a41165843920829b9b6bfa22429d93652d5f8cb54b84242b2f9 https://storage.googleapis.com/gvisor/releases/pool/20261225.0/binary-amd64/runsc.deb /dl/runsc.deb
# Only what runs a worker is kept. The parts for Kubernetes, snapshots and statistics bring many
# libraries along, whose flaws would have to be watched for nothing.
RUN dpkg-deb -x /dl/runsc.deb /dl/gvisor \
    && cd /dl/gvisor/usr/bin \
    && rm containerd-shim-runsc-v1 gvisor-bin/checkpointgofer gvisor-bin/runsc-metric-server

FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017
COPY --from=downloads /dl/gvisor/usr/bin/ /usr/bin/
ADD --chmod=755 --checksum=sha256:0fbab5c58efbdf6d31e8085214f2dd821659c03d73cff3ed2b08e98826ea1cd9 https://raw.githubusercontent.com/google/gvisor/release-20261225.0/LICENSE /usr/share/licenses/gvisor/LICENSE
COPY entry.py /deadduck/entry.py
COPY lib/ /usr/local/lib/python3.12/site-packages/
# gVisor mounts the sample and the results folder here, and cannot create them itself.
RUN mkdir /in /out && touch /in/sample
USER 1000:1000
ENTRYPOINT ["python", "-I", "/deadduck/entry.py"]
