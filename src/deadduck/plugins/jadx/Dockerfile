ARG WORKER=deadduck-worker
FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b AS runtime

FROM ${WORKER} AS downloads
USER root
ADD --checksum=sha256:545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974 https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip /dl/jadx.zip
RUN python -c "import zipfile; zipfile.ZipFile('/dl/jadx.zip').extractall('/dl')" \
    && mv /dl/lib/jadx-1.5.6-all.jar /dl/jadx.jar && chmod a+r /dl/jadx.jar /dl/LICENSE

FROM ${WORKER}
COPY --from=runtime /opt/java/openjdk /opt/java
COPY --from=downloads /dl/jadx.jar /dl/LICENSE /opt/jadx/
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/jadx/
