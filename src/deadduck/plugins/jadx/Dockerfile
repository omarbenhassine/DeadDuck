ARG WORKER=deadduck-worker
FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b AS runtime

FROM ${WORKER} AS downloads
USER root
ADD --checksum=sha256:545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974 https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip /dl/jadx.zip
# Leaves out what DeadDuck does not use: three libraries of jadx's windows, and the one that turns
# Java programs into Android programs (r8). They name parts under the LGPL, the EPL and the GPL,
# which would ask for their source code as well.
RUN python <<'END'
import re, zipfile

unused = re.compile(r"org/drjekyll/|com/eclipsesource/|libj2v8|Font(?:Chooser|Dialog)[_.]"
                    r"|META-INF/maven/(?:org\.drjekyll|com\.eclipsesource|org\.webjars)"
                    r"|META-INF/resources/webjars/|com/android/tools/r8/"
                    r"|META-INF/(?:services/)?com\.android\.tools[./]")
with zipfile.ZipFile("/dl/jadx.zip") as package:
    package.extract("LICENSE", "/dl")
    with (
        zipfile.ZipFile(package.open("lib/jadx-1.5.6-all.jar")) as whole,
        zipfile.ZipFile("/dl/jadx.jar", "w", zipfile.ZIP_DEFLATED) as kept,
    ):
        for item in whole.infolist():
            if not unused.match(item.filename):
                kept.writestr(item, whole.read(item))
END
RUN chmod a+r /dl/jadx.jar /dl/LICENSE

FROM ${WORKER}
COPY --from=runtime /opt/java/openjdk /opt/java
COPY --from=downloads /dl/jadx.jar /dl/LICENSE /opt/jadx/
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/jadx/
