"""What a script does, judged by the commands it uses."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Behaviour:
    claim: str
    severity: str
    confidence: str
    attack: tuple[str, ...]
    pattern: re.Pattern[str]
    also: tuple[re.Pattern[str], ...] = ()  # each must be somewhere in the script too

    def places(self, text: str) -> list[tuple[int, int]]:
        if not all(pattern.search(text) for pattern in self.also):
            return []
        return [match.span() for match in self.pattern.finditer(text)]


def rule(
    claim: str, severity: str, confidence: str, attack: tuple[str, ...], pattern: str, *also: str
) -> Behaviour:
    patterns = [re.compile(text, re.I) for text in (pattern, *also)]
    return Behaviour(claim, severity, confidence, attack, patterns[0], tuple(patterns[1:]))


# Administrators do most of these things too, so none is proof by itself.
BEHAVIOURS = [
    rule(
        "Downloads something from the internet",
        "low",
        "high",
        ("T1105",),
        r"\.Download(?:String|Data|File)\b|\bStart-BitsTransfer\b"
        r"|\bInvoke-(?:WebRequest|RestMethod)\b"
        r"|\b(?:iwr|irm)\s+['\"(]?(?:-\w+\s+)*['\"]?https?:|XMLHTTP\b|WinHttpRequest\b"
        r"|\bcertutil\b[^\r\n]{0,80}urlcache|\bbitsadmin\b[^\r\n]{0,80}/transfer"
        r"|\bcurl(?:\.exe)?\s[^\r\n]{0,120}https?:",
    ),
    rule(
        "Runs text as code",
        "low",
        "medium",
        ("T1059",),
        r"\b(?:Invoke-Expression|iex)\b|\beval\s*\(|\bExecute(?:Global)?\s*[(\"]"
        r"|(?m:^)[ \t]*Execute(?:Global)?[ \t]+\w"
        r"|\bnew\s+Function\s*\(|\[scriptblock\]::Create",
    ),
    rule(
        "Starts another program",
        "low",
        "medium",
        ("T1059",),
        r"\bStart-Process\b|\.\s*Run\s*[( ]\s*['\"]|\.ShellExecute\b"
        r"|\[Diagnostics\.Process\]::Start"
        r"|Win32_Process\b|\.Exec\s*\(\s*['\"]\w+(?:\.exe)?\s",
    ),
    rule(
        "Hides its window",
        "medium",
        "medium",
        ("T1564.003",),
        r"-w(?:in(?:dowstyle)?)?\s+['\"]?(?:hidden|1)\b|\bWindowStyle\s*=\s*['\"]?hidden"
        r"|\.Run\s*\(?[^\r\n]{1,300},\s*0\s*(?:,|\)|$)|\bvbHide\b",
    ),
    rule(
        "Turns off or weakens Microsoft Defender",
        "high",
        "medium",
        ("T1562.001",),
        r"\bSet-MpPreference\b[^\r\n]{0,200}-Disable\w+\s+(?:\$true|1)"
        r"|\bAdd-MpPreference\b[^\r\n]{0,200}-Exclusion(?:Path|Process|Extension)"
        r"|\b(?:sc|net)(?:\.exe)?\s+(?:stop|delete)\s+['\"]?WinDefend",
    ),
    rule(
        "Turns off the check that lets antivirus software see scripts",
        "high",
        "medium",
        ("T1562.001",),
        r"amsiInitFailed|AmsiScanBuffer|AmsiUtils",
    ),
    rule(
        "Sets itself to start again with Windows",
        "medium",
        "medium",
        ("T1547.001",),
        r"\\CurrentVersion\\Run(?:Once)?\b|\\Start Menu\\Programs\\Startup"
        r"|\bRegisterTaskDefinition\b|\bRegister-ScheduledTask\b|\bschtasks\b[^\r\n]{0,60}/create"
        r"|\bNew-Service\b|__EventFilter\b",
    ),
    rule(
        "Deletes the copies Windows keeps for recovery",
        "high",
        "medium",
        ("T1490",),
        r"\bvssadmin(?:\.exe)?\s+delete\s+shadows|\bshadowcopy\s+delete"
        r"|\bbcdedit\b[^\r\n]{0,60}recoveryenabled\s+no|\bwbadmin\s+delete",
    ),
    rule(
        "Clears Windows event logs",
        "high",
        "medium",
        ("T1070.001",),
        r"\bwevtutil(?:\.exe)?\s+cl\b|\bClear-EventLog\b",
    ),
    rule(
        "Gains administrator rights without asking",
        "high",
        "medium",
        ("T1548.002",),
        r"\\ms-settings\\shell\\open\\command|\bfodhelper\b|\bcmstp(?:\.exe)?\s[^\r\n]{0,60}/s\b",
    ),
    rule(
        "Places code directly in memory and runs it",
        "high",
        "medium",
        ("T1055", "T1620"),
        r"\bVirtualAlloc(?:Ex)?\b[\s\S]{0,5000}\b(?:CreateThread|CreateRemoteThread|QueueUserAPC)\b"
        r"|\[(?:System\.)?Reflection\.Assembly\]::Load\s*\(",
    ),
    rule(
        "Looks for signs of a virtual machine or analyst",
        "medium",
        "low",
        ("T1497.001",),
        r"\b(?:VirtualBox|VMware|VBoxService|vmtoolsd|wireshark|procmon)\b",
    ),
]
# Together these mean a script that fetches its next stage. Each one alone is common.
FETCH_AND_RUN = (
    "Downloads something from the internet",
    ("Runs text as code", "Starts another program"),
)
