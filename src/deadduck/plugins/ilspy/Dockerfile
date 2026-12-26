ARG WORKER=deadduck-worker
FROM mcr.microsoft.com/dotnet/runtime:10.0@sha256:5248d1fe87c7a74753b99db96a1509850cd22329285e614a2b58a21956ab785d AS runtime

FROM ${WORKER} AS downloads
USER root
ADD --checksum=sha256:17a8baf571c889516bf8c268e3089156ba4cdfc2192a814206a3233581c9ae77 https://api.nuget.org/v3-flatcontainer/ilspycmd/10.1.1.8388/ilspycmd.10.1.1.8388.nupkg /dl/ilspy.zip
RUN python -c "import zipfile; zipfile.ZipFile('/dl/ilspy.zip').extractall('/dl')" \
    && chmod -R a+rX /dl/tools

FROM ${WORKER}
COPY --from=runtime /usr/share/dotnet /usr/share/dotnet
COPY --from=downloads /dl/tools/net10.0/any /opt/ilspy
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/ilspy/
