# Licences of the components

DeadDuck itself is under the MIT licence. `components.toml` lists everything it builds on, and this page is made from it by `tools/check_components.py --write`.

The offline installer also holds a Debian base system, Python, Java and 7-Zip. You may use it inside your own organisation. Some parts, such as those under the GPL and the LGPL, have conditions for passing copies on. If you give the installer to anyone else, offer their source code with it. `tools/make_sources.py` collects that in one file.

Each analysis tool keeps the licences of its parts: those of Debian packages in `/usr/share/doc`, those of Python packages next to the package, and most others in `/usr/share/licenses`. The packed Python has them in its folder `licences`.

This list names what DeadDuck uses directly. `tools/make_components.py` lists everything in an installer, down to the libraries built into other parts, and follows every file to its part. It stops at a file or a licence that it does not know. For a few programs it relies on `tools/licences.toml`, which says who names those libraries. Nobody with legal training has read either list.

| Component | Licence | Part of DeadDuck | Source |
|---|---|---|---|
| 7-zip | LGPL-2.1-or-later AND BSD-3-Clause AND BSD-2-Clause AND LicenseRef-unRAR | no, downloaded from its own site | <https://github.com/ip7z/7zip/blob/26.06/DOC/License.txt> |
| annotated-types | MIT | yes | <https://github.com/annotated-types/annotated-types> |
| anthropic | Apache-2.0 | no, downloaded from its own site | <https://github.com/anthropics/anthropic-sdk-python> |
| capa-rules | Apache-2.0 | yes | <https://github.com/mandiant/capa-rules> |
| cffi | MIT-0 | yes | <https://github.com/python-cffi/cffi> |
| chakra-petch | OFL-1.1 | yes | <https://github.com/m4rc1e/Chakra-Petch> |
| click | BSD-3-Clause | yes | <https://github.com/pallets/click> |
| colorama | BSD-3-Clause | yes | <https://github.com/tartley/colorama> |
| cryptography | Apache-2.0 | yes | <https://github.com/pyca/cryptography> |
| cxxfilt | BSD-2-Clause | yes | <https://github.com/afq984/python-cxxfilt> |
| dncil | Apache-2.0 | yes | <https://github.com/mandiant/dncil> |
| dnfile | MIT | yes | <https://github.com/malwarefrank/dnfile> |
| dotnet-runtime | MIT | yes | <https://github.com/dotnet/runtime> |
| flare-capa | Apache-2.0 | yes | <https://github.com/mandiant/capa> |
| flare-floss | Apache-2.0 | yes | <https://github.com/mandiant/flare-floss> |
| flatbuffers | Apache-2.0 | yes | <https://github.com/google/flatbuffers> |
| funcy | BSD-3-Clause | yes | <https://github.com/Suor/funcy> |
| ghidra | Apache-2.0 | yes | <https://github.com/NationalSecurityAgency/ghidra> |
| gvisor | Apache-2.0 | yes | <https://github.com/google/gvisor> |
| humanize | MIT | yes | <https://github.com/python-humanize/humanize> |
| ibm-plex | OFL-1.1 | yes | <https://github.com/IBM/plex> |
| ilspycmd | MIT | yes | <https://github.com/icsharpcode/ILSpy> |
| intervaltree | Apache-2.0 | yes | <https://github.com/chaimleib/intervaltree> |
| jadx | Apache-2.0 | yes | <https://github.com/skylot/jadx> |
| javahelp | GPL-2.0-only WITH Classpath-exception-2.0 | no, downloaded from its own site | <https://central.sonatype.com/artifact/javax.help/javahelp/2.0.05> |
| jgrapht | LGPL-2.1-or-later OR EPL-2.0 | no, downloaded from its own site | <https://github.com/jgrapht/jgrapht/tree/jgrapht-1.5.1> |
| lief | Apache-2.0 | yes | <https://github.com/lief-project/LIEF> |
| logback | EPL-2.0 OR LGPL-2.1-only | no, downloaded from its own site | <https://github.com/qos-ch/logback/blob/v_1.5.38/LICENSE.txt> |
| lzallright | MIT | yes | <https://github.com/vlaci/lzallright> |
| magika | Apache-2.0 | yes | <https://github.com/google/magika> |
| markdown-it-py | MIT | yes | <https://github.com/executablebooks/markdown-it-py> |
| mdurl | MIT | yes | <https://github.com/executablebooks/mdurl> |
| msgpack | Apache-2.0 | yes | <https://github.com/msgpack/msgpack-python> |
| msgspec | BSD-3-Clause | yes | <https://github.com/msgspec/msgspec> |
| msoffcrypto-tool | MIT | yes | <https://github.com/nolze/msoffcrypto-tool> |
| networkx | BSD-3-Clause | yes | <https://github.com/networkx/networkx> |
| numpy | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | yes | <https://github.com/numpy/numpy> |
| olefile | BSD-2-Clause | yes | <https://github.com/decalage2/olefile> |
| onnxruntime | MIT | yes | <https://github.com/microsoft/onnxruntime> |
| packaging | Apache-2.0 | yes | <https://github.com/pypa/packaging> |
| pefile | MIT | yes | <https://github.com/erocarrera/pefile> |
| protobuf | BSD-3-Clause | yes | <https://github.com/protocolbuffers/protobuf> |
| psycopg | LGPL-3.0-only | no, downloaded from its own site | <https://github.com/psycopg/psycopg> |
| pyasn1 | BSD-2-Clause | yes | <https://github.com/pyasn1/pyasn1> |
| pyasn1-modules | BSD-2-Clause | yes | <https://github.com/pyasn1/pyasn1-modules> |
| pycparser | BSD-3-Clause | yes | <https://github.com/eliben/pycparser> |
| pycryptodomex | BSD-2-Clause AND Unlicense | yes | <https://github.com/Legrandin/pycryptodome> |
| pydantic | MIT | yes | <https://github.com/pydantic/pydantic> |
| pydantic-core | MIT | yes | <https://github.com/pydantic/pydantic-core> |
| pyelftools | Unlicense | yes | <https://github.com/eliben/pyelftools> |
| pygments | BSD-2-Clause | yes | <https://github.com/pygments/pygments> |
| python-flirt | Apache-2.0 | yes | <https://github.com/williballenthin/lancelot> |
| pyyaml | MIT | yes | <https://github.com/yaml/pyyaml> |
| pyzipper | MIT | yes | <https://github.com/danifus/pyzipper> |
| react | MIT | yes | <https://github.com/facebook/react> |
| react-dom | MIT | yes | <https://github.com/facebook/react> |
| rich | MIT | yes | <https://github.com/Textualize/rich> |
| ruamel-yaml | MIT | yes | <https://sourceforge.net/projects/ruamel-yaml/> |
| six | MIT | yes | <https://github.com/benjaminp/six> |
| sortedcontainers | Apache-2.0 | yes | <https://github.com/grantjenks/python-sortedcontainers> |
| tabulate | MIT | yes | <https://github.com/astanin/python-tabulate> |
| temurin | GPL-2.0-only WITH Classpath-exception-2.0 | no, downloaded from its own site | <https://github.com/adoptium/temurin-build> |
| tlsh | Apache-2.0 | yes | <https://github.com/trendmicro/tlsh> |
| tqdm | MPL-2.0 AND MIT | yes | <https://github.com/tqdm/tqdm> |
| typing-extensions | PSF-2.0 | yes | <https://github.com/python/typing_extensions> |
| typing-inspection | MIT | yes | <https://github.com/pydantic/typing-inspection> |
| viv-utils | Apache-2.0 | yes | <https://github.com/williballenthin/viv-utils> |
| vivisect | Apache-2.0 | yes | <https://github.com/vivisect/vivisect> |
| xmltodict | MIT | yes | <https://github.com/martinblech/xmltodict> |
| yara-x | BSD-3-Clause | yes | <https://github.com/VirusTotal/yara-x> |
| zstandard | BSD-3-Clause | yes | <https://github.com/indygreg/python-zstandard> |
