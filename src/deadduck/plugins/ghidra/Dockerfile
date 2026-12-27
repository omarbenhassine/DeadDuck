ARG WORKER=deadduck-worker
FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b AS runtime

FROM eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS build
ADD --checksum=sha256:ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip /ghidra.zip
COPY TakeApart.java prepare.sh /build/
# Leaves out what is not needed here, most parts under the GPL and the LGPL among it.
RUN jar --extract --file /ghidra.zip && mv ghidra_12.1.4_PUBLIC /opt/ghidra && sh /build/prepare.sh /opt/ghidra

FROM ${WORKER}
COPY --from=runtime /opt/java/openjdk /opt/java
COPY --from=build /opt/ghidra /opt/ghidra
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/ghidra/
