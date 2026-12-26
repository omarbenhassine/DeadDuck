using System; using System.Diagnostics;
static class Program {
  static double Half(double x) { return x / 2.5; }
  static void Main(string[] a) { foreach (var x in a) switch (x.Length) { case 1: Console.WriteLine("one"); break; case 2: Console.WriteLine("two"); break; case 3: Console.WriteLine(Half(3)); break; default: Process.Start("notepad.exe"); break; } }
}
