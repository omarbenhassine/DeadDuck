# Memory captures

A copy of a computer's memory shows what was running, including code that never was in a file. [Volatility 3](https://github.com/volatilityfoundation/volatility3) reads such captures, and DeadDuck reads what Volatility found.

**You run Volatility yourself.** Its [licence](https://www.volatilityfoundation.org/license/vsl-v1.0) asks that software written to run it and read its results is published under that same licence. DeadDuck is under the MIT licence, so it neither contains nor starts Volatility. This is a careful reading of the licence, not legal advice.

This works for captures of 64-bit Windows. It was tried with Volatility 2.28.2 on one harmless Windows 10 capture, and never on an infected one.

## 1. Read the capture

Do this on a separate Linux computer, such as the sandbox machine, and not on your own. A capture can hold live malware, and Volatility reads it without DeadDuck's isolation.

1. Install Volatility there: `python3 -m venv vol && vol/bin/pip install volatility3==2.28.2`
2. Put the capture next to it as `memory.raw`, and run this:

   ```sh
   for part in pstree cmdline netscan malware.malfind malware.hollowprocesses \
       malware.psxview malware.processghosting
   do
       echo "{\"volatility\": \"$part\"}"
       vol/bin/vol -q -r jsonl -f memory.raw "windows.$part" && echo "{\"finished\": \"$part\"}"
   done > memory.jsonl
   ```

Volatility needs a description of the exact Windows version, and downloads it from Microsoft the first time. Without internet, put [the symbol pack](https://github.com/volatilityfoundation/volatility3#symbol-tables) next to it first.

## 2. Give the results to DeadDuck

```
deadduck scan memory.jsonl
```

The case shows processes with their command lines and connections, and findings such as:

- A program hidden in the memory of another one
- A program that took the place of another one after it started
- Something named like a part of Windows that runs from another folder, or that Windows did not start
- A document program that started a command line

Command lines that start scripts go through DeadDuck's script checks too.

A part that Volatility could not finish is listed under "not checked", and the verdict then cannot be "no threat found". An ordinary Windows has some memory that can be both changed and run, so that alone counts for little.

If you give DeadDuck the capture itself, it only gets the general checks, and the verdict says so.
