"""What the functions, texts and names in a .NET program suggest."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    claim: str
    level: str
    attack: tuple[str, ...]
    needs: tuple[re.Pattern[str], ...]  # each must match something


def rule(claim: str, level: str, attack: str, *needs: str) -> Rule:
    return Rule(claim, level, tuple(attack.split()), tuple(re.compile(need) for need in needs))


# .NET's own functions are written as Type.Function, and those of Windows as !Function.
# A program that is loaded from bytes and not from a file is written as "(bytes)".
FROM_MEMORY = (
    r"^(?:Assembly|AppDomain|_AppDomain)\.Load\(bytes\)$|^AssemblyLoadContext\.LoadFromStream$"
)
DOWNLOAD = (
    r"^WebClient\.(?:Download|OpenRead)|^HttpClient\.Get(?:Byte|String|Stream)|^WebRequest\.Create$"
    r"|^!URLDownloadToFile"
)
DECRYPT = r"\.CreateDecryptor$|^(?:GZip|Deflate)Stream\.\.ctor$|^Convert\.FromBase64String$"
WRITE_OTHER = r"^!(?:Nt|Zw)?Write(?:Process|Virtual)Memory(?:Ex)?$"
CALLS = [
    rule("Loads a program straight from memory", "low/medium", "T1620", FROM_MEMORY),
    rule("Downloads something from the internet", "low/medium", "T1105", DOWNLOAD),
    rule("Starts another program", "low/medium", "T1059", r"^Process\.Start$"),
    rule("Takes pictures of the screen", "low/medium", "T1113", r"^Graphics\.CopyFromScreen$"),
    rule(
        "Can put code into another program and run it there",
        "high/medium",
        "T1055",
        WRITE_OTHER,
        r"^!(?:CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|NtQueueApcThread)",
    ),
    rule(
        "Can replace a started program's code with its own",
        "high/medium",
        "T1055.012",
        WRITE_OTHER,
        r"^!(?:Wow64)?SetThreadContext$|^!NtSetContextThread$",
        r"^!(?:Nt)?ResumeThread$",
    ),
    rule(
        "Can run machine code that it keeps as data",
        "medium/medium",
        "T1055",
        r"^!VirtualAlloc(?:Ex)?$|^!VirtualProtect$",
        r"^!CreateThread$|^Marshal\.GetDelegateForFunctionPointer|^!Enum\w+$|^!CallWindowProc",
        r"^Marshal\.Copy$|^!RtlMoveMemory$",
    ),
    rule(
        "Can record what is typed in other programs",
        "medium/medium",
        "T1056.001",
        r"^!SetWindowsHookEx|^!GetAsyncKeyState$",
        r"^!GetForegroundWindow$",
        r"^!GetWindowText|^!ToUnicode|^!GetKeyboardState$|^!MapVirtualKey",
    ),
]
# In one method these are a loader. In different corners of a large program they mean little.
LOADER = rule(
    "Downloads or unpacks a program and runs it from memory",
    "high/medium",
    "T1620 T1140",
    FROM_MEMORY,
    f"{DOWNLOAD}|{DECRYPT}",
)
TEXTS = [
    rule(
        "Names the place where Windows keeps programs that start by themselves",
        "medium/medium",
        "T1547.001",
        r"(?i)\\CurrentVersion\\Run(?:Once)?\b|\bschtasks(?:\.exe)?\b.*/create",
    ),
    rule(
        "Names files where browsers keep passwords",
        "high/medium",
        "T1555.003",
        r"(?i)\bLogin Data\b|\blogins\.json\b|\bkey[34]\.db\b",
        r"(?i)\\User Data\b|\bmoz_|\bFirefox\b|\bencrypted_key\b|\bChrome\b",
    ),
    rule(
        "Names files where cryptocurrency wallets keep their keys",
        "high/medium",
        "T1005",
        r"(?i)\bwallet\.dat\b|\\(?:Exodus|Electrum|Atomic|Ethereum\\keystore|Armory)\b",
        r"(?i)\\(?:Exodus|Electrum|Coinomi|Atomic|Armory|Bitcoin|Ethereum|Zcash)\b",
    ),
    rule(
        "Knows how to blind the checks that let antivirus software see scripts",
        "high/medium",
        "T1562.001",
        r"\bAmsiScanBuffer\b|\bamsi\.dll\b|\bEtwEventWrite\b",
    ),
    rule(
        "Turns off or weakens Microsoft Defender",
        "high/medium",
        "T1562.001",
        r"(?i)\bAdd-MpPreference\b.*Exclusion|\bSet-MpPreference\b.*-Disable|DisableRealtimeMonitoring"
        r"|DisableAntiSpyware",
    ),
    rule(
        "Deletes the copies Windows keeps for recovery",
        "high/medium",
        "T1490",
        r"(?i)\bvssadmin\b.*\bdelete\b|\bshadowcopy\b.*\bdelete\b|\brecoveryenabled\s+no\b",
    ),
    rule(
        "Sends data to a chat channel, as password thieves do",
        "high/medium",
        "T1567",
        r"(?i)api\.telegram\.org/bot\d|discord(?:app)?\.com/api/webhooks/\d",
    ),
    rule(
        "Looks for signs of a virtual machine or analyst",
        "medium/low",
        "T1497.001",
        r"(?i)\bSbieDll\b|\bVBOX\b|\bVirtualBox\b|\bvmtoolsd\b|\bwireshark\b|\bprocmon\b|\bdnspy\b",
        r"(?i)\bvmware\b|\bqemu\b|\bvmtoolsd\b|\bvboxservice\b|\bdnspy\b|\bsandbox",
    ),
]
PROTECTORS = [
    ("ConfuserEx", re.compile(r"^Confused(?:By)?Attribute$|ConfuserEx|^ConfusedBy")),
    ("Eazfuscator", re.compile(r"Eazfuscator")),
    ("SmartAssembly", re.compile(r"SmartAssembly|^PoweredByAttribute$")),
    ("Dotfuscator", re.compile(r"^DotfuscatorAttribute$")),
    (".NET Reactor", re.compile(r"NETReactor|\.NET Reactor|^\$\$method0x6")),
    ("Babel", re.compile(r"^Babel(?:Obfuscator)?Attribute$")),
    ("Crypto Obfuscator", re.compile(r"CryptoObfuscator")),
    ("Agile.NET", re.compile(r"^SecureTeam|AgileDotNet|CliSecure")),
    ("Goliath", re.compile(r"ObfuscatedByGoliath")),
    ("Themida", re.compile(r"\bThemida\b|WinLicense")),
]
# Used by thieves far more often than sold with a product.
FREE_PROTECTORS = {"ConfuserEx", "Goliath"}
