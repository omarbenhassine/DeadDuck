# What DeadDuck can read

DeadDuck decides what a file is by its contents, not by its name. Every file then gets the general checks, and those for its kind. What comes out of a file is checked in the same way.

**Every file:** hashes, type, readable text, addresses, entropy, and YARA rules.

| Kind | What is looked at | What comes out as files |
|---|---|---|
| Windows programs, libraries and drivers | Structure, imports, resources, packing, signature. Slower: capa for abilities, FLOSS for hidden text | Embedded programs and data after the end |
| .NET programs | Names, imported Windows functions, texts, protectors, resources. Slower: source code from ILSpy | Resources, source code |
| Linux programs | Structure, packing, functions and telling texts. Slower: capa, for ordinary PC processors only | |
| Installers | Actions of MSI packages, NSIS, MSIX, and PyInstaller programs | The installed files, scripts, Python code |
| Office documents, old and new, OpenDocument | Macros, Excel 4 macros, outside templates, embedded objects, DDE | Macros, embedded files |
| RTF and OneNote | Objects that exploit old Word versions, hidden attachments | Objects and attachments |
| PDF | Scripts, actions that run by themselves, forms, attachments | Scripts, attachments |
| Email (EML and Outlook MSG) and web pages saved as MHT | Sender checks, misleading links and names, passwords in the text | Text, attachments |
| Shortcuts (LNK and URL) | The real command, blank padding, misleading icons, network paths | The command as a script, attached data |
| Scripts: PowerShell, JavaScript, VBScript, batch, HTA, WSF, shell, Python and compiled Python | Hiding tricks, downloads, starting programs, turned-off protection | Decoded content |
| Web pages and SVG | Hidden downloads, login forms that send data elsewhere, redirects | Scripts, files built into the page |
| Archives and disk images: ZIP, 7z, RAR, tar, ISO, DEB, RPM, DMG and others | Misleading names, oversized contents | All contents |

A password found in an email is tried on locked archives, Office documents and PDFs in the same case. You can also give one.

## What is not read yet

- Android and macOS programs, and firmware. They get the general checks alone
- Installers made with Inno Setup, which are recognised but not unpacked. The same goes for NSIS installers packed with bzip2
- Microsoft's encoded scripts (`.vbe`, `.jse`), which are reported but not decoded
- Password-protected files without their password

DeadDuck lists what it could not check under every verdict. If that matters for the answer, the verdict is "Unknown", and never "No threat found".

DeadDuck does not run samples. Behaviour that shows only when a program runs can stay hidden.
