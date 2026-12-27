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
# The package comes without the licences of ILSpy and of the libraries in it.
ADD --chmod=755 --checksum=sha256:5527fe802347740da8ec2b510cffa4d22939c7f0773ae342a85a2e2b64e4a34b https://raw.githubusercontent.com/icsharpcode/ILSpy/v10.1.1/LICENSE /usr/share/licenses/ilspy/LICENSE
ADD --chmod=755 --checksum=sha256:95e62fa7b701a5dcdab849d7b3e8de13b104df8c2b94afe9aba45b8d6a9b9517 https://raw.githubusercontent.com/icsharpcode/ILSpy/v10.1.1/doc/third-party-notices.txt /usr/share/licenses/ilspy/third-party-notices.txt
ADD --chmod=755 --checksum=sha256:13d58ecbed676511c0c4c4009bff107025e50007ff5e7901dc562700ec62509e https://raw.githubusercontent.com/jbevain/cecil/0.11.6/LICENSE.txt /usr/share/licenses/mono-cecil/LICENSE.txt
ADD --chmod=755 --checksum=sha256:d7f83bbea3264a8e23d7739e44d9db1a4994b357274df6f00876eb2e623827ad https://raw.githubusercontent.com/JamesNK/Newtonsoft.Json/13.0.3/LICENSE.md /usr/share/licenses/newtonsoft-json/LICENSE.md
ADD --chmod=755 --checksum=sha256:f1e3c903178e459ebd0c25d2dc65ebf11163c0a0d3ae46690943dffd5813040e https://raw.githubusercontent.com/NuGet/NuGet.Client/7.6.0.59/LICENSE.txt /usr/share/licenses/nuget/LICENSE.txt
ADD --chmod=755 --checksum=sha256:ff4f6e334be9279c335213af16f0691d40371f119a61c7f0b53d3e2609447d2f https://raw.githubusercontent.com/natemcmaster/CommandLineUtils/v5.1.0/LICENSE.txt /usr/share/licenses/commandlineutils/LICENSE.txt
ADD --chmod=755 --checksum=sha256:ef5a021fc2ae3658f4ad8d2526c87fb2cf394285f47abfb784cf73a27ffd9522 https://raw.githubusercontent.com/MiloszKrajewski/K4os.Compression.LZ4/1.3.8/LICENSE /usr/share/licenses/k4os-lz4/LICENSE
COPY *.py /usr/local/lib/python3.12/site-packages/deadduck/plugins/ilspy/
