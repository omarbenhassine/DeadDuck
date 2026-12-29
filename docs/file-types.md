# What DeadDuck can read

DeadDuck decides what a file is by its contents, not by its name. Every file then gets the general checks, and those for its kind. What comes out of a file is checked in the same way.

**Every file:** hashes, type, readable text, addresses, entropy, and YARA rules.

| Kind | What is looked at | What comes out as files |
|---|---|---|
| Windows programs, libraries and drivers | Structure, imports, resources, packing, signature. Slower: capa for abilities, FLOSS for hidden text | Embedded programs and data after the end |
| .NET programs | Names, imported Windows functions, texts, protectors, resources. Slower: source code from ILSpy | Resources, source code |
| Linux programs | Structure, packing, functions and telling texts. Slower: capa, for ordinary PC processors only | |
| Android apps (APK) and their code (DEX) | What the app asks for, who signed it, tricks that make tools fail, hidden or missing code. In the code: control of the screen, text messages, names of many banks, addresses | Code, programs, scripts and apps inside, the manifest as text |
| macOS programs, for every processor in the file | Structure, who signed it, switched-off protections, packing, functions, and texts such as a false password window. Slower: Ghidra on request | |
| macOS settings (`.plist`), profiles and installer steps | What starts by itself, disguised names, added certificates, forced browser extensions | Commands and scripts |
| Installers | Actions of MSI packages, NSIS, MSIX, and PyInstaller programs | The installed files, scripts, Python code |
| Office documents, old and new, OpenDocument | Macros, Excel 4 macros, outside templates, embedded objects, DDE | Macros, embedded files |
| RTF and OneNote | Objects that exploit old Word versions, hidden attachments | Objects and attachments |
| PDF | Scripts, actions that run by themselves, forms, attachments | Scripts, attachments |
| Email (EML and Outlook MSG) and web pages saved as MHT | Sender checks, misleading links and names, passwords in the text | Text, attachments |
| Shortcuts (LNK and URL) | The real command, blank padding, misleading icons, network paths | The command as a script, attached data |
| Scripts: PowerShell, JavaScript, VBScript, batch, HTA, WSF, shell, Python and compiled Python, AppleScript | Hiding tricks, downloads, starting programs, turned-off protection | Decoded content |
| Web pages and SVG | Hidden downloads, login forms that send data elsewhere, redirects. Also in the body of an email, which often is only a part of a page | Scripts, files built into the page |
| Archives and disk images: ZIP, 7z, RAR, tar, ISO, DEB, RPM, DMG, PKG and others | Misleading names, oversized contents | All contents, with the scripts that a package runs |
| Copies of whole disks: VHD, VHDX, VMDK, QCOW2 and raw | Misleading names, oversized contents | The partitions, and their contents |
| Firmware of routers, cameras and other devices, and of PCs (UEFI) | Its parts, the version of its Linux, fixed passwords and keys, start-up scripts, open Telnet. Parts that are encrypted or that nobody understands are named | The files of SquashFS, CramFS, ext, JFFS2, UBI, UBIFS, UEFI and start-up archives, and the unpacked kernel |
| Network captures (PCAP and PCAPNG) | Names looked up, connections, web requests, JA4 fingerprints, regular calls home, data hidden in names, open command lines, disguised programs | Files sent over HTTP, mail sent without encryption |
| Reports of a CAPE sandbox (`report.json`) | What the sample did, in order. CAPE's signatures, malware names and configurations. Addresses contacted | |
| Recordings of a Linux program by Tracee | What the program did, in order, and what stands out: programs run from memory, changed start-up files, command lines tied to the network | |
| Results of Volatility 3 for a Windows [memory capture](memory.md) | Processes and what started them, hidden code, replaced and hidden programs, connections | Command lines that start scripts |

A password found in an email is tried on locked archives, Office documents and PDFs in the same case. You can also give one.

## Reading a program's code

`deadduck decompile 3fa85f` turns a Windows, Linux or macOS program back into code that you can read, using Ghidra. For an Android app or its code it uses jadx, and you get Java. A scan never does this by itself, because it can take up to 15 minutes. The code becomes a file of the case, `decompiled.c`, with a note above each function of what calls it and what it calls. To have it outside DeadDuck as well, name a new file: `deadduck decompile 3fa85f code.c`.

In the web interface, open the program and choose "Take it apart". You then get a list of its functions, those with findings first, and a finding about a function leads to its code.

The code is Ghidra's best guess, not the original source. It is there for you to read, and it changes no finding. Programs above 30 MB are not taken apart. For .NET programs a scan already gives you the source code.

For Android, give it the whole app and not only one `classes.dex`. You then get a list of classes, with those of common libraries last. Apps above 200 MB are not taken apart.

## Firmware is off

The check for firmware is experimental, so it is off and not in the installer. Without it, DeadDuck says that no detailed check exists for such a file. To use it, build the installer with it, and set `DEADDUCK_OPTIONAL` whenever you start DeadDuck:

```sh
uv run python tools/make_bundle.py --with firmware
DEADDUCK_OPTIONAL=firmware deadduck scan router.bin
```

## What is not read yet

- Firmware that its maker encrypted, firmware packed with LZ4 or Zstandard outside SquashFS, and firmware as text (Intel HEX). Images above 256 MB are not taken apart
- Whether the signature of a macOS program is genuine. DeadDuck shows the names in it, which a false signature can hold too, and does not ask Apple. Check on a Mac with `codesign --verify` and `spctl --assess`
- macOS programs that the App Store encrypted, and the commands in a compiled AppleScript. Of that script, DeadDuck reads the texts
- Android code that the app loads or unlocks only when it runs. DeadDuck says so if the main code is missing
- Programs for ARM processors inside an Android app, which capa cannot read. Of several copies for different processors, only one is looked at. DeadDuck says so for such an app
- Installers made with Inno Setup, which are recognised but not unpacked. The same goes for NSIS installers packed with bzip2
- Microsoft's encoded scripts (`.vbe`, `.jse`), which are reported but not decoded
- Password-protected files without their password
- Encrypted connections in a network capture. DeadDuck says how many there were, and gives the server's name and the JA4 fingerprint
- Memory captures themselves. [Volatility 3 reads them](memory.md), and DeadDuck reads its results
- Network captures over 512 MB, and files sent over SMB or FTP

DeadDuck lists what it could not check in every case.

## Reports from a sandbox

DeadDuck does not run samples itself. Behaviour that shows only when a program runs can stay hidden. DeadDuck can [send a file to your own CAPE sandbox](sandbox.md) after you approve it. If you already have a report, give DeadDuck the sample and the report together:

```
deadduck scan invoice.exe report.json
```

- **The report must be about a file in the case.** DeadDuck compares the SHA-256. If it is about another file, its findings are shown, but do not count.
- **CAPE's signatures count for less than DeadDuck's own findings,** because they also fire on ordinary installers. A malware configuration that CAPE read out of the sample counts fully.
- **A quiet run does not count as harmless.** If the sample did next to nothing, or slept longer than the sandbox watched, the report says so.
- **Times count from the start of the first process.** CAPE's network list has no process, so that traffic has no time.
- Files that CAPE collected are listed with their hashes. The report does not contain the files. Scan them on their own if you need them.
- Reports up to 256 MB are read.

For Linux programs, [a recorder for a Linux guest](lab.md#6-linux-programs) makes a recording that you give to DeadDuck in the same way: `deadduck scan dropper recording.jsonl`.
