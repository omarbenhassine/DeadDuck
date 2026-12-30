# The practice case

A harmless example, to learn how DeadDuck works. It takes about five minutes, and needs no network and no file of your own.

> [!NOTE]
> The example shows how DeadDuck works. It says nothing about how much malware DeadDuck finds, which [nobody has measured](verdicts.md).

Everything in it is invented: the companies, the people and the addresses. If somebody runs its script by mistake, it opens a window and prints one sentence. It loads nothing and changes nothing. **Do not put its addresses or hashes on a block list.**

## 1. Open it

In the web interface, choose **Open the practice case** on the empty case list. In the terminal:

```sh
deadduck practice
```

```text
Case 0001   Practice case   5 files   5 s

NOTE    This is DeadDuck's practice case. Everything in it is invented, so do not put
        its addresses or hashes on a block list. It says nothing about how much
        malware DeadDuck finds.

RESULT  ▲ 2 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
  + Starts PowerShell with an encoded command, which hides what it does       F-5     high
  + The receiving server could not confirm the sender (DMARC, SPF failed)     F-2     medium

NEXT  deadduck show F-5
```

DeadDuck treats the example like any other file. Nothing about the result is prepared. The time and the numbers after `F-` can be different on your computer, so use the ones that you see. If you already have cases, the case has a higher number than 1.

Running the command again leads to the same case and makes no copy.

## 2. See what arrived

An office got an email with an invoice. The invoice is in a locked archive, and the email gives the password. DeadDuck found the password in the text and opened the archive with it.

```sh
deadduck tree 1
```

```text
practice-case.eml  email/eml  2.0 KB  aeeec57a679e
├─ invoice.zip  archive/zip  900 bytes  9bfe5e43ebf3
│  └─ practice-script.js  script/javascript  754 bytes  e8789f09ee55
│     └─ decoded-1.txt  text/plain  366 bytes  06ee7ab2ce97 decoded
└─ body.txt  text/plain  141 bytes  c339c8b3321b
```

Read it from the outside in: the email holds an archive, the archive holds a script, and the script holds a command that somebody had encoded. In the web interface, the list of files shows the same.

## 3. Open the first finding

Begin with the finding that DeadDuck names after `NEXT`. In the web interface, click it.

```sh
deadduck show F-5
```

```text
F-5   Starts PowerShell with an encoded command, which hides what it does [deadduck-core/powershell_encoded_command]

severity    high
confidence  medium
ATT&CK      T1059.001, T1027.010
found by    yara
in          practice-script.js  e8789f09ee55

EVIDENCE  offset 0xd4, 90 bytes
  000000d4  70 6f 77 65 72 73 68 65 6c 6c 2e 65 78 65 20 2d  powershell.exe -
  000000e4  4e 6f 50 72 6f 66 69 6c 65 20 2d 4e 6f 45 78 69  NoProfile -NoExi
  000000f4  74 20 2d 45 6e 63 6f 64 65 64 43 6f 6d 6d 61 6e  t -EncodedComman
  00000104  64 20 56 77 42 79 41 47 6b 41 64 41 42 6c 41 43  d VwByAGkAdABlAC
  00000114  30 41 54 77 42 31 41 48 51 41 63 41 42 31 41 48  0ATwB1AHQAcAB1AH
  00000124  51 41 49 41 41 69 41 46 51 41                    QAIAAiAFQA
```

The upper part says what was found, in which file, and how severe it is. The confidence is only medium, because honest scripts of administrators sometimes look like this too. The lower part is the evidence: the bytes of the file, and where they are. You can see for yourself that the script starts PowerShell with an encoded command.

## 4. Read the hidden command

DeadDuck decoded the command and kept it as a file of its own. Its name in the list above is `decoded-1.txt`. In the web interface, click that file. In the terminal, show it with the start of its hash:

```sh
deadduck show 06ee7ab2ce97
```

```text
sha256  06ee7ab2ce9757971824c3355b48c0aa3cb893bf3d20c81f450c1f2cf4b9dacc
size    366 bytes
type    text/plain
name    decoded-1.txt  decoded from e8789f09ee55

...
          "Write-Output \"This is DeadDuck's practice case. Nothing was loaded and nothing was changed. A real attack could load a program from http://files.example.com/update.bin at this point.\""
...
```

Here is the harmless part. The command prints a sentence. In a real attack, a download would often stand here.

## 5. Look at the sender

The other finding to check is about the email itself.

```sh
deadduck show F-2
```

```text
F-2   The receiving server could not confirm the sender (DMARC, SPF failed)

severity    medium
confidence  medium
ATT&CK      T1566, T1656
found by    email
in          practice-case.eml  aeeec57a679e

EVIDENCE  offset 0x74, 22 bytes
  00000074  41 75 74 68 65 6e 74 69 63 61 74 69 6f 6e 2d 52  Authentication-R
  00000084  65 73 75 6c 74 73                                esults
```

The office's own mail server wrote that line. It says that the email did not come from where it claims to come from. That happens with wrongly set up honest senders too. Together with a locked script it is a reason to be careful.

## 6. List the addresses

```sh
deadduck iocs 1
```

```text
domain        example[.]com
domain        mail[.]example[.]net
domain        mx[.]example[.]org
email         accounts[@]example[.]com
email         accounts[@]example[.]net
email         office[@]example[.]org
email         practice-case[@]example[.]com
ip            192[.]0[.]2[.]25
url           hxxp://files[.]example[.]com/update.bin
sha256        aeeec57a679e60962213ed9336272b3cfac9e8910f41c13de62aabd203f30872
sha256        9bfe5e43ebf3d10f6ad1f23f3eed98788573e2c4ba9e1b45ae2ac79a1cf7f0ad
sha256        c339c8b3321b50d5bec76e919841f61feb84a8bfa38089e8936452bb1c81fc83
sha256        e8789f09ee55617de45ece8d6b74ec7f971d6f841c830bf9c5be555abd37c76c
sha256        06ee7ab2ce9757971824c3355b48c0aa3cb893bf3d20c81f450c1f2cf4b9dacc
```

The terminal repeats the note about the block list above them. They are written so that they cannot be opened by accident. In a real case, an analyst would search for them on other computers. Not every address in such a list is bad: here, one is the office that got the email.

## What was not checked

- DeadDuck did not run the script. It only read it, so it cannot say what the script really does on a computer.
- It did not contact any address, and does not know who is behind one.
- It does not know whether the office expected an invoice.

DeadDuck lists checks that could not run or did not finish under `NOT CHECKED`. This case has none. That does not mean that a file is safe.

## What an analyst would do next

1. Ask the person who got the email whether they opened the attachment.
2. Search the mail server for the same sender, subject and attachment.
3. Search the other computers for the script's hash and for the address in the hidden command.
4. If somebody ran it, separate that computer from the network and look at it.
5. Write down what was found and what is still open. Then save the report, which says at the top that this is a practice case:

```sh
deadduck report 1
```

```text
Wrote deadduck-case-0001.html
```

## Delete the case

In the web interface, choose **Delete case**. In the terminal:

```sh
deadduck purge 1
```

```text
Case 0001  Practice case
Delete this case and its samples for good? Type yes: yes
Case 0001 is gone, with 5 files that no other case has.
```

The report is a file of your own, so delete it yourself.

Next, read [Handling samples safely](safe-handling.md) before you open a file that somebody sent you. The [command line guide](cli.md) explains every command, and the [web interface guide](web-interface.md) every page.
