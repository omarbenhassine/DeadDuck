ARG WORKER=deadduck-worker
FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a AS runtime

FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677 AS build
ADD --checksum=sha256:ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip /ghidra.zip
COPY TakeApart.java prepare.sh /build/
# Leaves out what is not needed here, most parts under the GPL and the LGPL among it.
RUN jar --extract --file /ghidra.zip && mv ghidra_12.1.4_PUBLIC /opt/ghidra && sh /build/prepare.sh /opt/ghidra

FROM ${WORKER}
COPY --from=runtime /opt/java/openjdk /opt/java
COPY --from=build /opt/ghidra /opt/ghidra
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/ghidra/
