Source code of the programs in `tests/assemblies.py`. They were built with Roslyn 5.0
(`csc -deterministic -optimize`) for .NET Framework 4.8.

In `tricks.cs`, `@@PROGRAM@@` stood for the empty program that `tests/programs.py` makes, as base64
and written backwards. The program also carries 4,400 random bytes named `settings`. Its `Main` does
nothing, so none of the tricks can run.
