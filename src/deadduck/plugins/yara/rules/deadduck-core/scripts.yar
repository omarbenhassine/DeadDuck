// Scripts and commands that attackers use. They also match inside programs and documents.

rule powershell_encoded_command {
    meta:
        description = "Starts PowerShell with an encoded command, which hides what it does"
        severity = "high"
        confidence = "medium"
        attack = "T1059.001, T1027.010"
    strings:
        $a = /powershell(\.exe)?["']?\s[^\r\n]{0,200}[-\/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+["']?[A-Za-z0-9+\/=]{40}/ nocase ascii wide
    condition:
        any of them
}

rule powershell_download_and_run {
    meta:
        description = "Downloads code and runs it at once, without saving it"
        severity = "high"
        confidence = "medium"
        attack = "T1059.001, T1105"
    strings:
        $run = /\b(iex|invoke-expression)\b/ nocase ascii wide
        $get1 = ".DownloadString(" nocase ascii wide
        $get2 = ".DownloadData(" nocase ascii wide
        $get3 = /\b(iwr|irm|invoke-webrequest|invoke-restmethod)\s+["'(]?(-uri\s+)?["']?https?:/ nocase ascii wide
    condition:
        $run and any of ($get*) and filesize < 20MB
}

rule powershell_hidden_window {
    meta:
        description = "Starts PowerShell with a hidden window and its safety settings bypassed"
        severity = "medium"
        confidence = "medium"
        attack = "T1059.001, T1564.003"
    strings:
        $a = /powershell[^\r\n]{0,150}-w(in(dowstyle)?)?\s+(hidden|1)\b/ nocase ascii wide
        $b = /powershell[^\r\n]{0,150}-e(p|x(ecutionpolicy)?)\s+bypass/ nocase ascii wide
    condition:
        $a and $b
}

rule amsi_bypass {
    meta:
        description = "Switches off the Windows check that lets antivirus software see scripts"
        severity = "high"
        confidence = "high"
        attack = "T1562.001"
    strings:
        $a = "amsiInitFailed" nocase ascii wide
        $b = "System.Management.Automation.AmsiUtils" nocase ascii wide
        $c = "amsiContext" ascii wide
        $set = "SetValue" nocase ascii wide
    condition:
        $set and ($a or ($b and $c))
}

rule memory_loaded_dotnet {
    meta:
        description = "Loads a .NET program from decoded text, without saving it"
        severity = "high"
        confidence = "medium"
        attack = "T1620"
    strings:
        $load = /\[(System\.)?Reflection\.Assembly\]::Load\s*\(/ nocase ascii wide
        $decode = "FromBase64String" nocase ascii wide
    condition:
        all of them
}

rule script_drops_and_runs {
    meta:
        description = "Script downloads a file, saves it and starts it"
        severity = "high"
        confidence = "medium"
        attack = "T1105, T1059"
    strings:
        $http = /(MSXML2|Microsoft)\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest/ nocase ascii wide
        $save = "ADODB.Stream" nocase ascii wide
        $run = /WScript\.Shell|Shell\.Application/ nocase ascii wide
    condition:
        all of them and filesize < 5MB
}

rule built_in_tool_downloads {
    meta:
        description = "Uses a tool that comes with Windows to download or run something remote"
        severity = "high"
        confidence = "medium"
        attack = "T1218, T1105"
    strings:
        $certutil = /certutil(\.exe)?\s[^\r\n]{0,80}[-\/]urlcache[^\r\n]{0,80}https?:/ nocase ascii wide
        $bits = /bitsadmin(\.exe)?\s[^\r\n]{0,80}\/transfer[^\r\n]{0,120}https?:/ nocase ascii wide
        $mshta = /mshta(\.exe)?["']?\s+["']?(https?:|javascript:|vbscript:)/ nocase ascii wide
        $regsvr = /regsvr32(\.exe)?\s[^\r\n]{0,60}\/i:["']?https?:/ nocase ascii wide
        $rundll = /rundll32(\.exe)?\s+["']?javascript:/ nocase ascii wide
        $msiexec = /msiexec(\.exe)?\s[^\r\n]{0,60}\/i\s+["']?https?:/ nocase ascii wide
    condition:
        any of them
}

rule starts_with_windows {
    meta:
        description = "Sets itself to start again whenever Windows starts"
        severity = "medium"
        confidence = "medium"
        attack = "T1547.001, T1053.005"
    strings:
        $reg = /reg(\.exe)?\s+add\s+["']?HK(CU|LM|EY_CURRENT_USER|EY_LOCAL_MACHINE)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/ nocase ascii wide
        $write = /RegWrite\s*\(?\s*["']HK(CU|LM|EY_CURRENT_USER|EY_LOCAL_MACHINE)\\+Software\\+Microsoft\\+Windows\\+CurrentVersion\\+Run/ nocase ascii wide
        $task = /schtasks(\.exe)?\s[^\r\n]{0,40}\/create[^\r\n]{0,200}\/sc\s+(onlogon|onstart|minute)/ nocase ascii wide
    condition:
        any of them
}

rule php_web_shell {
    meta:
        description = "Web page runs whatever commands a visitor sends"
        severity = "high"
        confidence = "high"
        attack = "T1505.003"
    strings:
        $php = "<?php" nocase
        $a = /\b(eval|assert|system|shell_exec|passthru|exec|popen)\s*\(\s*(base64_decode\s*\(\s*)?@?\$_(POST|GET|REQUEST|COOKIE)\s*\[/ nocase
    condition:
        $php and $a and filesize < 5MB
}
