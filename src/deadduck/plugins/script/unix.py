"""What shell and Python scripts do, judged by the commands and functions they use."""

from deadduck.plugins.script.apple import APPLESCRIPT, MACOS
from deadduck.plugins.script.behaviour import BEHAVIOURS, Behaviour, rule

FETCH = r"\b(?:curl|wget|wget2|fetch|tftp|ftpget|lwp-download)\b"
OPEN_FOLDER = r"/(?:tmp|var/tmp|dev/shm|var/run|run/lock)\b"

SHELL = [
    rule(
        "Downloads something from the internet",
        "low",
        "high",
        ("T1105",),
        rf"{FETCH}[^\r\n;|]{{0,200}}(?:https?|ftp)://|{FETCH}[^\r\n;|]{{0,200}}\b\d+\.\d+\.\d+\.\d+",
    ),
    rule(
        "Downloads commands and runs them at once",
        "medium",
        "medium",
        ("T1105", "T1059.004"),
        rf"{FETCH}[^\r\n;]{{0,300}}\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|k|da|a)?sh\b"
        rf"|{FETCH}[^\r\n;]{{0,300}}\|\s*(?:sudo\s+)?(?:\S*/)?(?:python[\d.]*|perl|php)\b"
        rf"|\b(?:ba|z|k|da)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\(|`)\s*{FETCH}"
        rf"|\beval\s+[\"']?(?:\$\(|`)\s*{FETCH}",
    ),
    rule(
        "Downloads a program to a folder open to everyone and starts it",
        "high",
        "medium",
        ("T1105", "T1059.004"),
        rf"(?m:^|[;&|])\s*(?:(?:nohup|sudo|setsid)\s+)?"
        rf"(?:\./[\w.${{}}-]+|{OPEN_FOLDER}/[\w.${{}}-]+)",
        FETCH,
        r"\bchmod\s+(?:-R\s+)?(?:\+x|[0-7]?7[0-7]{2}|u\+x|a\+x)",
        rf"\bcd\s+[\"']?{OPEN_FOLDER}|{OPEN_FOLDER}/[\w.$-]+",
    ),
    rule(
        "Gives another computer control through a command line",
        "high",
        "high",
        ("T1059.004", "T1095"),
        r"\b(?:ba|z|k)?sh\s+-i\b[^\r\n]{0,60}/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/[^\r\n]{0,80}\b0?<&"
        r"|\b(?:nc|ncat|netcat)\b[^\r\n;|]{0,80}\s-\w*[ec]\s*\S*sh\b"
        r"|\bmkfifo\b[^\r\n]{0,200}\|\s*(?:nc|ncat|netcat|openssl|telnet)\b"
        r"|\bsocat\b[^\r\n]{0,100}\bexec:[^\r\n]{0,40}sh\b",
    ),
    rule(
        "Runs commands that it keeps encoded",
        "medium",
        "high",
        ("T1027.010", "T1140"),
        r"\b(?:base64|base32|openssl\s+(?:enc|base64))\b[^\r\n;|]{0,80}-(?:d|D|-decode)\b[^\r\n;]{0,120}"
        r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|k|da)?sh|python[\d.]*|perl)\b"
        r"|\beval\s+[\"']?(?:\$\(|`)[^\r\n]{0,400}\b(?:base64|xxd|openssl)\b",
    ),
    rule(
        "Lets someone sign in by adding a key",
        "medium",
        "medium",
        ("T1098.004",),
        r">>?\s*[\"']?[^\s;|]*\.ssh/authorized_keys|\btee\b[^\r\n;|]*authorized_keys",
    ),
    rule(
        "Makes every program load a file of its choice",
        "high",
        "medium",
        ("T1574.006",),
        r">>?\s*[\"']?/etc/ld\.so\.preload\b",
    ),
    rule(
        "Sets itself to run again by itself",
        "medium",
        "low",
        ("T1053.003", "T1543.002"),
        r"\|\s*crontab\b|\bcrontab\s+(?:-\s|/|[\w./]+\s*$)|>>?\s*[\"']?/(?:etc/cron|var/spool/cron)"
        r"|>>?\s*[\"']?(?:/etc/rc\.local|/etc/init\.d/|\S*/\.(?:bashrc|profile|bash_profile))"
        r"|>>?\s*[\"']?/(?:etc|lib|usr/lib)/systemd/system/\S+\.service",
    ),
    rule(
        "Turns off protection or removes traces",
        "medium",
        "medium",
        ("T1562.001", "T1070.003"),
        r"\bsetenforce\s+0\b|\biptables\s+(?:-F|--flush)\b|\bufw\s+disable\b"
        r"|\b(?:unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|history\s+-c)\b"
        r"|\b(?:systemctl|service)\s+(?:stop|disable)\s+(?:auditd|apparmor|falcon\S*|aliyun\S*)"
        r"|(?:>|\brm\s+-\w*f\w*)\s*/var/log/(?:wtmp|btmp|lastlog|auth\.log|secure|syslog)\b",
    ),
    rule(
        "Uses this computer to make cryptocurrency",
        "high",
        "medium",
        ("T1496",),
        r"\bstratum\+(?:tcp|ssl|tls)://|\bxmrig\b|\bminerd\b|--donate-level\b",
    ),
    rule(
        "Stops other attackers' programs, as rivals do",
        "high",
        "medium",
        ("T1489",),
        r"\b(?:pkill|killall|kill|grep)\b[^\r\n]{0,120}\b(?:kinsing|kdevtmpfsi|xmrig|minerd|cryptonight"
        r"|sysupdate|networkservice)\b",
    ),
    rule(
        "Reads sign-in keys for cloud services",
        "medium",
        "medium",
        ("T1552.001", "T1552.005"),
        r"\b(?:cat|cp|curl|wget|tar|grep|find)\b[^\r\n;|]{0,200}(?:\.aws/credentials|\.docker/config\.json"
        r"|\.kube/config|gcloud/credentials|169\.254\.169\.254/\S*(?:iam|token|credentials))",
    ),
    rule(
        "Deletes everything it can reach",
        "high",
        "medium",
        ("T1485",),
        r"\brm\s+-\w*[rR]\w*\s+(?:--no-preserve-root\s+)?/\s*(?:\*|$|[;&|])|--no-preserve-root\b"
        r"|\bdd\s+[^\r\n]*\bif=/dev/(?:zero|u?random)\b[^\r\n]*\bof=/dev/(?:sd|hd|vd|nvme|mmcblk)",
    ),
]

DECODE = r"(?:b64decode|b32decode|a85decode|b85decode|decompress|fromhex|unhexlify|decrypt)\b"
NEAR = r"[\s\S]{0,300}?"
PYTHON = [
    rule(
        "Runs code that it keeps encoded or encrypted",
        "high",
        "medium",
        ("T1027.013", "T1140"),
        rf"\b(?:exec|eval)\s*\({NEAR}(?:{DECODE}|\bmarshal\W+loads\b)"
        r"|\bexec\s*\(\s*\(?_+\)?\s*\(\s*b?['\"]",
    ),
    rule(
        "Downloads code and runs it",
        "high",
        "medium",
        ("T1105", "T1059.006"),
        rf"\b(?:exec|eval)\s*\({NEAR}(?:\brequests\W+get\b|\burlopen\b|\bhttpx\W+get\b)",
    ),
    rule(
        "Downloads something from the internet",
        "low",
        "medium",
        ("T1105",),
        r"\brequests\W+(?:get|post)\b|\burlopen\b|\burlretrieve\b|\bhttpx\W+(?:get|post)\b",
    ),
    rule(
        "Starts another program",
        "low",
        "medium",
        ("T1059",),
        r"\bsubprocess\W+(?:Popen|run|call|check_output|check_call)\b|\bos\W+(?:system|popen|startfile)\b",
    ),
    rule(
        "Gives another computer control through a command line",
        "high",
        "medium",
        ("T1059.006", "T1095"),
        r"\bdup2\s*\([\s\S]{0,400}?(?:\bsh\b|\bspawn\b)",
        r"\bsocket\b",
        r"\bconnect\s*\(",
    ),
    rule(
        "Places code directly in memory and runs it",
        "high",
        "medium",
        ("T1055",),
        r"\bVirtualAlloc(?:Ex)?\b[\s\S]{0,5000}\b(?:CreateThread|CreateRemoteThread|QueueUserAPC"
        r"|EnumSystemLocales\w*|CFUNCTYPE)\b",
    ),
    rule(
        "Names files where browsers keep passwords",
        "high",
        "medium",
        ("T1555.003",),
        r"\bCryptUnprotectData\b|\bencrypted_key\b|\bUser Data\b|\bmoz_logins\b",
        r"\bLogin Data\b|\blogins\.json\b",
    ),
    rule(
        "Sends data to a chat channel, as password thieves do",
        "high",
        "medium",
        ("T1567",),
        r"api\.telegram\.org/bot\d|discord(?:app)?\.com/api/webhooks/\d",
    ),
    rule(
        "Records what is typed",
        "medium",
        "medium",
        ("T1056.001",),
        r"\bpynput\W+(?:import\W+)?keyboard\b|\bkeyboard\W+on_(?:press|release)\s*\("
        r"|\bpyHook\b|\bGetAsyncKeyState\b",
    ),
    *(
        behaviour
        for behaviour in BEHAVIOURS
        if behaviour.severity == "high" and "memory" not in behaviour.claim
    ),
]


def rules_for(kind: str) -> list[Behaviour]:
    return {
        "script/shell": [*SHELL, *MACOS],
        "script/python": [*PYTHON, *MACOS],
        "script/applescript": [*APPLESCRIPT, *SHELL],
    }.get(kind, BEHAVIOURS)
