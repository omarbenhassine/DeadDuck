# DeadDuck's interface design

This page describes the interface as it is built: the web interface, the report and the command line.
With it you can build a new screen that fits, without installing DeadDuck.

- **Checked on 28 December 2026.** The code is the source of truth. [A test](../tests/unit/test_design_guide.py) fails when a value on this page differs from the code.
- **All pictures show harmless, made-up files.** The window is 1440 × 1000 for every picture.
- **"Demo state"** under a picture means that the state was staged, because it could not be reached safely or in time.

| Section | What it answers |
|---|---|
| [1. Design in one minute](#1-design-in-one-minute) | Who is it for, and what matters most? |
| [2. Brand](#2-brand) | Which logo, name and tagline do I use? |
| [3. Design values](#3-design-values) | Which colour, size or space do I use? |
| [4. Results and signs](#4-results-and-signs) | How do I show a result? |
| [5. Parts](#5-parts) | Which button, field or list exists already? |
| [6. Screens](#6-screens) | What does each screen look like? |
| [7. Main journeys](#7-main-journeys) | How do people move through it? |
| [8. The report and the command line](#8-the-report-and-the-command-line) | How do they carry the same design? |
| [9. Wording](#9-wording) | How do I write a label or an error? |
| [10. Accessibility](#10-accessibility) | What was measured, and what was not? |
| [11. Adding a screen](#11-adding-a-screen) | What do I check before a pull request? |
| [12. Source map](#12-source-map) | Which file do I open? |

## 1. Design in one minute

**Who it serves.** People who defend a network and must judge a suspicious file. They work alone on one computer, or share cases on a [team server](team.md).

**What it does.** It shows what stands out in a file, the bytes behind each finding, what was not checked, and the next step. The person decides.

**Principles**

1. **Evidence before opinion.** Every finding leads to what it rests on: bytes, code, an event or the file as a whole.
2. **No verdict.** DeadDuck counts findings to check. It never says that a file is malicious or safe. [Decision 0004](decisions/0004-launch-goals.md) says why.
3. **Say what was not checked.** Gaps stand next to the result, never only in a log.
4. **One main action.** At most one orange button is the next step of a screen.
5. **Never colour alone.** A state has a word, and nearly always a sign. [Known faults](#known-faults) lists the exceptions.
6. **Samples are text.** Nothing from a sample is run, loaded or made into a link.
7. **It works offline.** Fonts, pictures and styles come with DeadDuck.

![A case in the dark theme. A large yellow block with a warning triangle says "3 findings to check". Beside it are the limits of the result and the next step. Below are the files, the findings, and the bytes behind the chosen finding.](images/design/case-to-check.webp)

*The case page: result, limits and next step on top, evidence below.*

## 2. Brand

| Part | What it is | File | Used in |
|---|---|---|---|
| Full logo | The duck, a report about a bug, a magnifier, the wordmark and the tagline | [on dark](images/logo-on-dark.png), [on light](images/logo-on-light.png) | README |
| Drawing | The full logo without words | [duck-full.webp](../gui/public/duck-full.webp) | Sign-in page, empty case list |
| Head mark | The duck's head with two crossed eyes | [duck.svg](../gui/public/duck.svg) | Top of every page, 42 × 37 |
| Tab icon | The same head. Below 40 pixels wide it is a plainer drawing with bolder eyes. No tile behind it | [icon.svg](../gui/public/icon.svg) | Browser tab |
| Wordmark | DEAD in the colour of the text, DUCK in orange | [Wordmark.tsx](../gui/src/Wordmark.tsx), [wordmark.svg](../src/deadduck/core/wordmark.svg) | Web interface, report |
| Tagline | "Malware analysis tool" | [Front.tsx](../gui/src/Front.tsx) | Sign-in page, full logo |

<p>
  <img src="images/logo-on-light.png" width="300" alt="Full logo for a light page: the duck, the wordmark in black and orange, and the tagline.">
  <img src="../gui/public/duck.svg" width="100" alt="Head mark: a white duck's head with two crosses for eyes, an orange bill and a tongue.">
  <img src="../gui/public/icon.svg" width="64" alt="Tab icon: the same head, with a thin light line around its dark outline.">
</p>

The first logo above is made for a light page. Its black letters are hard to see on a dark one, so the README switches between two files.

**The name.** Write **DeadDuck** in text, one word with two capitals. The command is `deadduck`. Only the wordmark has a gap between DEAD and DUCK.

| Do | Do not |
|---|---|
| Use the wordmark file as it is | Type the name in Chakra Petch in its place |
| Let DEAD take the colour of the text, so that it fits both themes | Give DEAD a fixed colour in the web interface |
| Use the full logo that fits the background | Put the logo for a light page on a dark one |
| Use the simplified head for the tab icon | Put a tile, circle or shadow behind the head |
| Leave the crosses in the duck's eyes | Use the crosses as a sign for a result |

The "Do not" column follows from how the logo is used today. A written rule for clear space or a smallest size: **Not found in the code.**

**The two crosses are only the duck's eyes.** An earlier design also used them for the verdict "Malicious". DeadDuck shows no verdict now, so that use is gone. See [section 4](#4-results-and-signs).

## 3. Design values

All values are in [style.css](../gui/src/style.css). Colours, fonts and nothing else have names there. Use the name, never the value.

### Themes

The web interface follows the light or dark setting of the system. It has no switch of its own. Each colour is written once as `light-dark(light, dark)`. When the system names no preference, browsers use light.

"Dark theme first" was the order of the design work. In the code, neither theme comes first.

### Colour

![Every colour as a swatch with its name and its value, for the light and the dark theme. The table below has the same values.](images/design/colours.svg)

| Name | Light | Dark | Use it for |
|---|---|---|---|
| `--ink` | `#17181b` | `#f3ebe4` | Text. Also the block that says whether the computer is ready |
| `--soft` | `#5a5964` | `#aeabb8` | Text of less weight: labels, dates, help, tabs that are not open |
| `--line` | `#d3d2da` | `#343740` | Lines that only divide. Too faint to mark a control |
| `--edge` | `#85838f` | `#7d7b88` | Borders of buttons and fields |
| `--page` | `#f5f5f7` | `#111215` | Background of the page |
| `--panel` | `#ffffff` | `#1a1b1f` | Cards, lists, dialogs, the top bar |
| `--raised` | `#ececf0` | `#24262c` | A row under the pointer, the open page in the top bar, messages |
| `--field` | `#ffffff` | `#111215` | Inside fields, and behind the bytes of a sample |
| `--orange` | `#fe9814` | `#fe9814` | The main button, and DUCK in the wordmark |
| `--on-orange` | `#17181b` | `#17181b` | Text on orange and on marked evidence |
| `--ring` | `#b35c00` | `#fe9814` | Focus, selection, underlines of links, progress, ticked boxes |
| `--chosen` | `#fff1de` | `#2c2a28` | Background of what is selected |
| `--evidence` | `#ffc069` | `#fe9814` | Marked bytes |
| `--high` | `#b3261e` | `#ff6f61` | High severity, errors, deleting |
| `--medium` | `#735400` | `#ffdc52` | Medium severity, findings to check, gaps |
| `--clear` | `#1d5c94` | `#93c4f5` | A check that ran to the end. Blue, not green |
| `--question` | `#5c4896` | `#c9b8f2` | "Nothing stands out", AI suggestions |
| `--on-tone` | `#ffffff` | `#17181b` | Text on red, yellow, blue or violet |

**Where orange goes.** Orange is for the main action, for selection and focus, and for evidence. It is also in the wordmark, the underlines of links, progress bars, ticked boxes and the sign of a running check. Do not use it for a warning.

### Type

| Font | First choice | Falls back to | Used for |
|---|---|---|---|
| `--display` | Chakra Petch, 700 | `--text` | Page titles, section titles, results |
| `--text` | IBM Plex Sans, 400, 500, 600 | Segoe UI, then the system's font | Everything else |
| `--mono` | IBM Plex Mono, 400 | The system's monospaced font | Bytes, code, hashes, addresses, numbers of cases and findings |

The fonts are bundled, so the interface works without a network. Only Latin letters are bundled. Other scripts use the system's font. There is no bundled italic: the browser slants Chakra Petch for the large results.

| Text | Rule in `style.css` | Value |
|---|---|---|
| Body | `body` | `font: 0.9375rem / 1.5 var(--text)` |
| Page title | `h1` | `font: 700 1.875rem / 1.2 var(--display)` |
| Section title | `h2` | `font: 700 1.2rem / 1.3 var(--display)` |
| Small title | `h3` | `font-size: 1rem` |
| Large result | `.headline strong` | `font: italic 700 2.4rem / 1 var(--display)` |
| "No result yet" | `.early strong` | `font: italic 700 1.875rem / 1.2 var(--display)` |
| Computer is ready | `.health strong` | `font-size: 1.8rem` |
| Title in a panel | `.panel h2` | `font: 500 0.86rem / 1.5 var(--text)` |
| Details of a finding | `.meta` | `font-size: 0.86rem` |
| Bytes and code | `code` | `font: 0.86rem / 1.55 var(--mono)` |
| Bytes beside a finding | `.evidence .content pre` | `font-size: 0.78rem` |

`rem` is the browser's text size, normally 16 px. Large results are in capitals through CSS, so the text itself stays in normal case.

### Spacing and size

There are no named steps. These are the values to reuse.

| What | Rule in `style.css` | Value |
|---|---|---|
| Widest content | `main` | `max-width: 86rem` |
| Space around the content | `main` | `padding: 1.75rem 2rem 4rem` |
| Longest line of text | `p` | `max-width: 46rem` |
| Space below a section | `section` | `margin-bottom: 2rem` |
| Height of a control | `button` | `min-height: 2.75rem` |
| Inside a button | `button` | `padding: 0.4rem 1.1rem` |
| Inside a card | `.card` | `padding: 1.25rem 1.4rem` |
| Between buttons | `.buttons` | `gap: 0.5rem` |
| Between the panels of the result | `.strip` | `gap: 1rem` |
| Cell of a table | `td` | `padding: 0.45rem 1rem 0.45rem 0` |
| Files beside the content | `.case` | `grid-template-columns: 15rem minmax(0, 1fr)` |

**Widths of the window**

| Rule in `style.css` | What changes |
|---|---|
| `@media (min-width: 68rem)` | Evidence stands beside the findings, facts beside the contents, the preview beside the report |
| `@media (max-width: 68rem)` | The three panels of the result go below each other |
| `@media (max-width: 56rem)` | One column. The filters of the case list hide behind "Filter and sort" |

### Corners, borders, shadows and motion

| What | Rule in `style.css` | Value |
|---|---|---|
| Corner of a control | `button` | `border-radius: 6px` |
| Corner of a box | `.card` | `border-radius: 8px` |
| Cut corner of a large result | `.headline` | `clip-path: polygon(0 0, calc(100% - 30px) 0, 100% 30px, 100% 100%, 0 100%)` |
| Border of a control | `button` | `border: 1px solid var(--edge)` |
| Border of a box | `.card` | `border: 1px solid var(--line)` |
| Place to drop files | `.drop` | `border: 2px dashed var(--edge)` |
| AI suggestion | `.suggestions li` | `border: 1px dashed var(--edge)` |
| Open tab | `.tabs a` | `border-bottom: 3px solid transparent` |
| Selected finding | `.choices li > button` | `border: 2px solid transparent` |
| Focus | `:focus-visible` | `outline: 3px solid var(--ring)` |
| Selected file | `.tree a[aria-current]` | `box-shadow: inset 0 0 0 1px var(--ring)` |
| Motion of buttons and tabs | `button` | `transition: border-color 0.12s` |

- **Shadows:** no box casts one. The one `box-shadow` draws a line around the selected file.
- **Motion:** only the colour of a border changes, and only when the system does not ask for less motion.
- **Dashed** means "not settled": a place that waits for files, or a claim by an AI.

## 4. Results and signs

> [!IMPORTANT]
> **DeadDuck shows no verdict.** The words "Malicious", "Suspicious" and "No threat found", and the two crosses as a sign, are **Not found in the code** of any screen, report or command line output. So this page has no picture of them. The word "Malicious" remains only in [verdict.py](../src/deadduck/core/verdict.py), which works out a value for measurements and shows it to nobody.

DeadDuck shows a **result** instead: how many findings deserve a look.

| Sign | Words | Colour | Meaning |
|---|---|---|---|
| <img src="images/design/sign-warning.svg" alt="Triangle with an exclamation mark"> | "1 finding to check", "3 findings to check" | `--medium` | Something stands out. Look at the evidence |
| <img src="images/design/sign-question.svg" alt="Question mark in a dashed circle"> | "Nothing stands out" | `--question` | No finding needs a look. This does not mean safe |
| <img src="images/design/sign-none.svg" alt="Dotted circle"> | "Not finished", "No result yet" | `--soft` | The checks have not reached a result |

Every sign on this page is shown twice: dark theme on the left, light theme on the right.

The words come from `headline()` in [text.ts](../gui/src/text.ts), and the sentence below them from `meaning()`:

| When | Sentence |
|---|---|
| There are findings to check | "Look at the evidence below and decide." |
| None, but there are gaps | "But not everything was checked, see below." |
| None, and no gaps | "Every check that applies ran to the end. Malware can still pass them all." |

Always show the limit beside a result. The full form is "DeadDuck gives no verdict, because nobody has measured how much malware it finds." The short form is "No verdict: detection is not measured".

### Severity and confidence

Severity says how bad a finding is. It has bars and a word. Confidence has only a word.

| Sign | Word | Colour |
|---|---|---|
| <img src="images/design/severity-high.svg" alt="Three filled bars"> | "high severity" | `--high` |
| <img src="images/design/severity-medium.svg" alt="Two filled bars and an empty one"> | "medium severity" | `--medium` |
| <img src="images/design/severity-low.svg" alt="One filled bar and two empty ones"> | "low severity" | `--ink` |
| <img src="images/design/severity-info.svg" alt="Three empty bars"> | "info severity" | `--soft` |

### Other signs

| Sign | Words | Colour | Meaning |
|---|---|---|---|
| <img src="images/design/sign-check.svg" alt="Tick"> | "Done", "Fine", "Every check that applies ran to the end." | `--clear` | A check ran. It says nothing about the file |
| <img src="images/design/sign-warning.svg" alt="Triangle with an exclamation mark"> | "1 gap in the checks", "Saw only a part", "Failed" | `--medium` | Something was not checked |
| The same triangle | "Problem" | `--high` | The computer cannot analyse files |
| The same triangle | "Note" | `--medium` | Advice about the computer |
| <img src="images/design/sign-question.svg" alt="Question mark in a dashed circle"> | "AI suggestion, unconfirmed" | `--question` | A claim by an AI. It is not a finding |
| <img src="images/design/sign-none.svg" alt="Dotted circle"> | "Waiting for its turn", "Running now" | `--soft`, `--ring` | A check that has not ended |

The triangle and the question mark each have more than one meaning. The word beside them tells which. Never show either without its word.

Signs are drawn in a 20 × 20 box with a line of 2, take the colour of the text, and are hidden from screen readers. Use `Sign`, `Glyph`, `State` and `SeverityMark` from [parts.tsx](../gui/src/parts.tsx).

## 5. Parts

Use these before you make a new one. There is no component library: a part is a class in `style.css`, a small React component, or both.

### Buttons

| Variant | Class | Use | Example |
|---|---|---|---|
| Main | `main` | The next step. One for each screen | "Choose files", "Write the report" |
| Plain | none | Everything else | "Check again", "Save HTML" |
| Quiet | `quiet` | Rarely needed, and easy to press by mistake | "Delete case" |
| Danger | `danger` | The button that deletes, only in a dialog | "Delete case" |
| Link | `link` | Changes the form without leaving the page | "I have a code and no password yet" |

- **States:** under the pointer the border turns to `--ring`. Disabled buttons are faded to 0.55. A button is disabled while its action runs. There is no spinner.
- **Keyboard:** Tab, then Enter or Space.
- **A link that looks like a button:** `a.main` or `a.button`. Use it when it opens a page. An arrow marks the ones that lead on.
- **Source:** `button` in `style.css`.

### Fields

| Variant | Example | Notes |
|---|---|---|
| Text | "Password, if a file is locked" | The label is above the field, or before it in a row |
| Password | "New password" | Has a button "Show" or "Hide" beside it |
| Search | "Name, address, hash or finding" | In the top bar. The label is hidden, but read aloud |
| List to choose from | "Sort by" | The browser's own list |
| Several lines | "Notes, which come first in the report" | Six lines high |
| Tick box | "Leave out the slower checks" | The browser's own box, in `--ring` |

- **States:** empty, filled, focus, disabled and read-only. Errors stand below the form as a [message](#messages), not in the field.
- **Keyboard:** the browser's own. Enter sends a form.
- **Source:** `input` in `style.css`, `Field` and `Secret` in [Account.tsx](../gui/src/Account.tsx).

### Filters

A row of choices of which one is on. The chosen one has a `--ring` border, a `--chosen` background and heavier text.

| Where | Built as | Keyboard |
|---|---|---|
| Case list, class `filters` | Buttons with `aria-pressed` | Tab to each, Enter or Space |
| Findings, events, text or bytes, class `filter` | Radio buttons | Tab to the row, then arrow keys |

Each filter of the case list and of the findings shows its number of rows. **Source:** [Inbox.tsx](../gui/src/Inbox.tsx), [sections.tsx](../gui/src/sections.tsx).

### Tabs

The parts of a case. They are links, so each has its own address and the Back button works.

- **States:** the open tab has a `--ring` line below it and `aria-current="page"`. A number follows the name if there is something to count.
- **Hidden tabs:** "Behaviour" without recorded events, "AI suggestions" without any, and "People" without accounts.
- **Keyboard:** Tab and Enter. Arrow keys do nothing, because these are links.
- **Source:** `TABS` in [CasePage.tsx](../gui/src/CasePage.tsx), `.tabs` in `style.css`.

### Lists, tables and the file tree

| Part | Class | Purpose | States |
|---|---|---|---|
| Case list | `cases` | One link for each case, over the full row | Under the pointer, focus, running, failed |
| Findings with evidence | `choices` | Choosing one shows its bytes | Under the pointer, chosen (`aria-pressed`) |
| Findings as links | `reasons` | Each leads to its evidence | None of its own |
| Gaps | `gaps` | What was not checked, with a violet line in front | None |
| File tree | `tree` | What came out of what. Each level is indented by 1.1rem | Under the pointer, selected (`aria-current`) |
| Table | `table` | Values in columns. The box `wide` scrolls sideways | A marked event has a `--ring` outline |
| Facts | `facts` | Names and values of one file | None |
| Checks one by one | `steps` | Live progress | Waiting, running, done, cut short |

Long lists stop at a limit and say so: "2 more are left out here. The report has all."

**Source:** [sections.tsx](../gui/src/sections.tsx), [Reasons.tsx](../gui/src/Reasons.tsx), [Checks.tsx](../gui/src/Checks.tsx), `Tree` in [CasePage.tsx](../gui/src/CasePage.tsx).

### Badges and counts

There are no pills or badges with a background of their own, except the short result above the tabs (`.slim .tone`). A state is a sign and a word in one colour (`State`). A count is a plain number in `--soft`.

### Boxes

| Class | Purpose |
|---|---|
| `card` | Groups a form or the matches of a case |
| `panel` | One of the panels beside a large result. Its title is small and soft |
| `headline` | The large result: full colour, cut corner, large sign |
| `slim` | The same result on one line, above every other tab |
| `early` | "No result yet", while the first checks run |
| `evidence` | The bytes behind a finding, with a title and buttons |
| `email` | Who sent an email and where its links lead. What does not fit has a sign and yellow words, such as "shows another address" |
| `remark` | A note that must be read before a list, as above the AI suggestions |

### Dialogs

There is one: deleting a case. It uses the browser's `<dialog>`, so the page behind it cannot be used.

- **Content:** a question as title, what will be lost, the danger button, then "Keep it".
- **Keyboard:** Escape closes it, and the focus returns to the button that opened it.
- **Use it only** for a step that cannot be undone.
- **Source:** `Delete` in [Summary.tsx](../gui/src/Summary.tsx).

### Messages

| Kind | Look | Read aloud | Source |
|---|---|---|---|
| Error | Text in a box with a red border, class `trouble` | At once (`role="alert"`) | `Trouble` in [parts.tsx](../gui/src/parts.tsx) |
| Status | Plain text where the action was, such as "Copied." | When there is a pause (`role="status"`) | Each screen |
| Progress | A thin bar with text above it | By its label | `ProgressBar` in [parts.tsx](../gui/src/parts.tsx) |
| Nothing there | One soft sentence, sometimes with the drawing | As normal text | Each screen |

An error box has no sign. Its words must say that something is wrong. There are no pop-up messages that vanish by themselves.

### Contents of a file

Shows a file as text or as bytes, and marks the evidence with `--evidence`. The box can be scrolled by keyboard. "Earlier" and "Later" move through a large file. "Find next" takes text, `hex:4d 5a` or a position such as `@0x400`. Unusual characters are spelled out, such as `\u{0}`. **Source:** [Viewer.tsx](../gui/src/Viewer.tsx), [bytes.ts](../gui/src/bytes.ts).

### Top bar

The head mark and wordmark lead to the case list. Then come "Cases" and "This computer", and the search. With accounts, "This computer" becomes "Server" and the person's name leads to their account. The first Tab on every page shows "Skip to the content". **Source:** `Header` and `Desk` in [App.tsx](../gui/src/App.tsx).

## 6. Screens

| Screen | Address | Main action |
|---|---|---|
| [Cases](#cases) | `#/` | "Choose files" |
| [Case](#case-to-check) | `#/case/7` | Depends on the case |
| [Findings](#case-findings) | `#/case/7/findings` | None |
| [Behaviour](#case-behaviour) | `#/case/6/behaviour` | None |
| [Addresses](#case-addresses) | `#/case/7/addresses` | None |
| [AI suggestions](#case-ai-suggestions) | `#/case/7/suggestions` | None |
| [Related cases](#case-related-cases) | `#/case/7/related` | None |
| [Checks](#case-checks) | `#/case/7/checks` | None |
| [Report](#case-report) | `#/case/7/report` | "Preview" |
| [People](#case-people) | `#/case/1/people` | "Share" |
| [One file](#case-one-file) | `#/case/7/file/…` | None |
| [Search](#search) | `#/search/…` | None |
| [This computer](#this-computer) | `#/computer` | None |
| [Sign in](#sign-in) | Any, when signed out | "Sign in" |
| [Account](#account) | `#/account` | "Change it" |

**On every screen**

- **No answer from the server:** the error "DeadDuck does not answer. Is it still running?" What was already loaded stays visible.
- **DeadDuck cannot analyse files:** an error on top that links to "Check this computer". Not shown in a picture.
- **Loading:** most screens show nothing until the answer comes. The case page says "Opening".

### Cases

**Purpose:** take in files, and find a case again.
**Layout:** the place to drop files, its options, then the list with filters and sorting. A row holds the number, name, result, gaps, files and date.
**Main action:** "Choose files". Dropping files does the same.

![The case list in the dark theme. On top is a dashed box with the words "Drop suspicious files here" and an orange button. Below are filters and eight cases, each with a sign and a result.](images/design/cases.webp)

![The case list in the light theme, with the same layout.](images/design/cases-light.webp)

| State | Picture |
|---|---|
| **Empty.** The drawing, "No cases yet", and what to do | ![An empty case list with the drawing of the duck and the title "No cases yet".](images/design/cases-empty.webp) |
| **Files held over the page.** The border becomes solid and orange. The words stay the same. *Demo state* | ![The place to drop files with a solid orange border while files are held over it.](images/design/cases-drop.webp) |
| **Error.** The list stays, with the message above it. *Demo state* | ![An error box above the list says "DeadDuck does not answer. Is it still running?"](images/design/cases-error.webp) |

- **Taking in files:** "Taking in 2 cases" below the options.
- **A case with checks running:** the progress in words and a bar, in the row.
- **No match for a filter:** "No case fits this filter now." and a button "Show all cases".
- **People who can only read** see no place to drop files.

### Case: to check

**Purpose:** answer what stands out, what that is worth, and what to do now.
**Layout:** the result, "What this does not tell" and "What to do next" side by side. Below are the file tree, the findings and the evidence of the chosen one. If the case began with an email, "The email" comes first: sender, address for answers, subject, sender check and links.
**Main action:** the one in "What to do next".

The dark theme is shown in [section 1](#1-design-in-one-minute).

![The same case in the light theme. The result is a dark yellow block with white text.](images/design/case-to-check-light.webp)

| State | Picture |
|---|---|
| **Nothing stands out.** Violet block, no main action | ![A violet block with a question mark says "Nothing stands out". The next step says "Nothing more to check here".](images/design/case-nothing.webp) |
| **Nothing stands out, with a gap.** The next step is to look by hand | ![The same block with "But not everything was checked, see below." The next step is "Look at the files yourself".](images/design/case-gaps.webp) |
| **A locked file.** The next step asks for its password | ![The next step has a password field and a button "Open it".](images/design/case-locked.webp) |
| **Checks running, no result yet.** The checks appear one by one. *Demo state* | ![A progress bar says "Quick checks: 6 done, 4 left". Below, "No result yet" and a list of checks.](images/design/case-running.webp) |
| **Deleting.** Only the owner sees the button | ![A dialog asks "Delete case 0007 for good?" with the buttons "Delete case" and "Keep it".](images/design/case-delete.webp) |

**The next step** also has these forms: "Wait for the checks to finish", "Finish the checks", "Run the failed checks again" and "Raise the limits of this case". They have no picture.

On all other tabs, one line with the short result takes the place of the three panels.

### Case: findings

**Purpose:** all findings, also those that do not stand out.
**Layout:** a filter by severity, then a list. High severity comes first. Each finding leads to its evidence.
**Empty:** "None."

![A list of findings with their number, severity, confidence, file and technique. Above it are filters from "high" to "info".](images/design/case-findings.webp)

![The same list in the light theme.](images/design/case-findings-light.webp)

### Case: behaviour

**Purpose:** what a sample did when it ran in a sandbox.
**Layout:** a tree of processes that filters the events below it, filters by kind, and a table. The tab exists only when something was recorded or sent.
**Empty:** "No behaviour has been recorded yet."

![Two processes, and below them a table of events with time, process, action and target.](images/design/case-behaviour.webp)

*Demo data: a made-up sandbox report. No sample ran.* The list "Runs in your sandbox" is also on this tab. It was **Not tested** and has no picture, because it needs a sandbox.

### Case: addresses

**Purpose:** traces to search for or block, such as addresses and paths.
**Layout:** a button that copies them all, a warning that ordinary software has them too, and a table.
**Empty:** the table has no rows. There is no sentence for it.

![A table with kind, value and place. Addresses are written as hxxp and with dots in brackets.](images/design/case-addresses.webp)

### Case: AI suggestions

**Purpose:** claims by an AI, kept apart from findings. The feature is experimental.
**Layout:** a note that none is a finding, then dashed boxes with "Accept" and "Dismiss".
**States:** unconfirmed, accepted, dismissed (struck through). "Undo" goes back.

![Two dashed boxes marked "AI suggestion, unconfirmed", each with the findings it rests on.](images/design/case-suggestions.webp)

*Demo data: the claims were written by hand. No AI made them.*

### Case: related cases

**Purpose:** earlier cases with something in common.
**Layout:** a box for each case with its result, the strength of the link, and what is shared.
**Empty:** "No other case has anything in common with this one."

![Two related cases. One shares two files, the other shares an address.](images/design/case-related.webp)

### Case: checks

**Purpose:** what ran, on which file, for how long, and how it ended.
**Layout:** a table. Checks that have not run come first, in a list of their own.
**Outcomes:** "Done", "Saw only a part", "Failed", "Ran out of time", "Skipped".

![A table of 14 checks. Each has a tick and the word "Done".](images/design/case-checks.webp)

### Case: report

**Purpose:** add notes, leave findings out, and save the report.
**Layout:** notes, tick boxes for findings, then buttons. The preview opens beside them.
**Main action:** "Preview". It also saves the notes.
**States:** "Save notes" becomes "Notes are saved". Until then, the tab says "not saved" and the notes wait there while you look at other pages. The browser asks before it closes the page. People who can only read cannot change the notes.

![The report tab with an empty field for notes, ticked findings, and buttons to preview or save.](images/design/case-report.webp)

![The report tab in the light theme.](images/design/case-report-light.webp)

![The report tab with its preview on the right.](images/design/report-preview.webp)

![The preview in the light theme.](images/design/report-preview-light.webp)

### Case: people

**Purpose:** who may read or change the case. It exists only on a [team server](team.md), which is off in the beta.
**Layout:** a table of people, then a form to add one.
**Main action:** "Share".
**States:** people who do not own the case see no form and no "Remove". When nobody is left to add: "Everybody has this case already."

![A table with two people and what each may do. Below it is a form to share the case.](images/design/case-people.webp)

*Demo data: the names are made up.*

### Case: one file

**Purpose:** the contents and facts of one file, with the evidence marked.
**Layout:** contents in the middle, facts on the right. A program has "Code" below its contents.
**Empty:** "The file is empty." **Unknown address:** "This case has no such file."

![The contents of a shortcut with its evidence marked in orange. On the right are its type, size, hash and findings.](images/design/case-file.webp)

![The same file in the light theme. The evidence is marked in pale orange.](images/design/case-file-light.webp)

| State | Picture |
|---|---|
| **A program, before it is taken apart.** | ![A small Linux program as bytes. Below, a button says "Take it apart".](images/design/case-code-before.webp) |
| **After.** A list of functions, with a field to find one | ![A list of ten functions with their address and size.](images/design/case-code-after.webp) |

*The program is a harmless "hello", compiled for these pictures.*

### Search

**Purpose:** find a name, address, hash or finding in all cases.
**Layout:** a box for each case, with its result and its matches.
**Too short a text:** the error "search for at least 3 characters".

![Ten matches in three cases, each case in its own box.](images/design/search.webp)

![The same matches in the light theme.](images/design/search-light.webp)

| State | Picture |
|---|---|
| **Empty** | ![The page says "No case has this. Try a shorter part of it."](images/design/search-none.webp) |

### This computer

**Purpose:** whether DeadDuck can work, and how to fix it if not. It is the same check as `deadduck doctor`.
**Layout:** a large answer, then a list. What needs work comes first, with the fix in bold.
**Loading:** "Checking. This takes a few seconds."

![A light block says "DeadDuck is ready. All 6 checks passed." Below are six checks marked "Fine".](images/design/computer-ready.webp)

![The same page in the light theme, where the block is dark.](images/design/computer-ready-light.webp)

| State | Picture |
|---|---|
| **A problem and a note.** *Demo state* | ![The block says "DeadDuck cannot analyse files yet". One check is marked "Problem", one "Note".](images/design/computer-problem.webp) |

### Sign in

**Purpose:** let people in.
**Layout:** the drawing, wordmark and tagline on the left, the form on the right.
**Main action:** "Sign in" or "Save the password".
**Error:** a message between the fields and the button.

![The sign-in page with the drawing on the left, and fields for name and password on the right.](images/design/sign-in.webp)

![The sign-in page in the light theme.](images/design/sign-in-light.webp)

| State | Picture |
|---|---|
| **First time, with a code** | ![Fields for a code and a new password, and the hint "At least 15 characters, such as four words."](images/design/choose-password.webp) |
| **On your own computer, without the key in the address** | ![The page says "Open DeadDuck from the terminal" and explains why.](images/design/front-no-key.webp) |

### Account

**Purpose:** change your password, or sign out. It exists only on a team server.
**Layout:** the name and "Sign out" on top, then one card.
**Main action:** "Change it". **Done:** "Your password is changed."

![The account page of the made-up user alice, with fields for the old and the new password.](images/design/account.webp)

## 7. Main journeys

### Scan a file

```mermaid
flowchart LR
    A[Cases] -->|drop or choose a file| B[Case in the list,<br/>checks running]
    B -->|open it| C{Result}
    C -->|3 findings to check| D[Read the evidence]
    C -->|Nothing stands out, no gaps| E[Look yourself if in doubt]
    C -->|Gaps| F[Do the next step:<br/>password, retry or look by hand]
```

### Read the evidence

```mermaid
flowchart LR
    A[Findings to check] -->|choose one| B[Its bytes, marked]
    B -->|Next place| B
    B -->|Open the file here| C[One file at that position]
    C -->|Back| A
```

### Write a report

```mermaid
flowchart LR
    A[Case] -->|Write the report| B[Add notes,<br/>untick findings]
    B -->|Preview| C[Notes are saved,<br/>preview opens]
    C --> D[Print, or save as PDF]
    B --> E[Save HTML, JSON or STIX]
```

## 8. The report and the command line

### What stays the same

| | Web interface | Report | Command line |
|---|---|---|---|
| Words of the result | Yes | The same | The same |
| Sentence below it | Yes | The same | The same |
| Says that there is no verdict | Yes | Yes | Yes |
| What was not checked | Yes | Yes | Yes |
| Sign and word together | Yes | Yes | Yes |
| Brand | Head and wordmark | Wordmark | Name only |
| Fonts | Bundled | The system's | The terminal's |
| Orange | Main action, selection, evidence | Wordmark only | The next step |

### Report

One HTML page that opens without a network. It has no scripts, links or image files. It follows the system's theme on a screen, and prints in the light one.

![The report in the dark theme: wordmark, case, a yellow block with the result, notes and evidence as bytes.](images/design/report-file.webp)

![The report in the light theme.](images/design/report-file-light.webp)

| Name in `report.py` | Light | Dark | Use |
|---|---|---|---|
| `--ink` | `#17181b` | `#f3ebe4` | Text |
| `--soft` | `#5a5964` | `#aeabb8` | Text of less weight |
| `--line` | `#d3d2da` | `#343740` | Lines |
| `--page` | `#ffffff` | `#111215` | Background. White, not grey, when light |
| `--panel` | `#f0f0f4` | `#1a1b1f` | Behind bytes |
| `--high` | `#b3261e` | `#ff6f61` | High severity |
| `--medium` | `#735400` | `#ffdc52` | Medium severity, findings to check |
| `--nothing` | `#5c4896` | `#c9b8f2` | "Nothing stands out" |
| `--on-tone` | `#ffffff` | `#17181b` | Text on yellow or violet |

The font is Segoe UI or the system's own, 1rem with a line height of 1.55. The page is at most 62rem wide. Severity is a word without bars. Evidence that is text appears as text with its line, and the marked part is bold and underlined, so that it survives printing. Other evidence appears as bytes.

### Command line

Colours are the terminal's own, except orange, so they fit a light and a dark window. There is no colour when the output goes to a file, or when `NO_COLOR` is set. Every line can be read without colour.

| Sign | Code | Colour | Meaning |
|---|---|---|---|
| `▲` | `33;1` | Yellow, bold | Findings to check |
| `?` | `35;1` | Magenta, bold | Nothing stands out |
| `+` | `31` | Red | A finding to check |
| `-` | `36` | Cyan | Looks ordinary |
| `!` | `33` | Yellow | Not checked, or advice from `doctor` |
| `✓` | `36` | Cyan | A check of the computer passed |
| `×` | `31` | Red | A required check of the computer failed. It is not about a sample |
| `NEXT` | `38;5;166` | Orange | The next command to type |

Real output for the case in the pictures, shortened with "...":

```text
$ deadduck show 7
Case 0007   message.eml   5 files

RESULT  ▲ 3 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
        Experimental, hardly tried so far: Windows shortcuts
  + Pushes its command out of sight with 200 blank characters                 F-4     high
  + Shows the icon of a document, but runs a command                          F-5     high
  + Downloads code and runs it at once, without saving it                     F-6     high
  - The receiving server confirmed the sender's domain (DMARC)                F-14    info

AI SUGGESTIONS, UNCONFIRMED: 2. Read them: deadduck suggestions 0007

NEXT  deadduck show F-4
...
```

Sections have titles in capitals: `RESULT`, `NOT CHECKED`, `SANDBOX`, `NEXT`. Errors start with `deadduck:` and go to the error output. The [command line guide](cli.md) lists every command and exit code.

## 9. Wording

**Tone.** Plain, short and calm. Say what is known and what is not. British spelling. Full sentences, except on buttons and labels. No jokes about the duck, no exclamation marks, no blame.

| Rule | Real example | Source |
|---|---|---|
| A button says what it does | "Write the report" | `gui/src/Summary.tsx` |
| Use everyday words | "Take it apart" | `gui/src/Code.tsx` |
| Say what a result does not mean | "Malware can still pass them all." | `gui/src/text.ts` |
| Say what a safe-looking sign is worth | "This proves nothing, because malware can carry stolen signatures." | `gui/src/Reasons.tsx` |
| Say why, if a rule surprises | "Addresses are written so that they cannot be opened by accident." | `gui/src/sections.tsx` |
| An empty screen says what to do | "Drop a file above to open your first one." | `gui/src/Inbox.tsx` |
| A dangerous step says what is lost | "Its samples, findings and notes go too." | `gui/src/Summary.tsx` |
| Mark what is experimental | "Experimental, hardly tried so far" | `gui/src/Summary.tsx` |

**Words to use**

| Use | Not |
|---|---|
| finding to check | threat, alert |
| "Nothing stands out" | safe, clean, harmless |
| gap in the checks | error, warning |
| case | job, project |
| AI suggestion | AI finding |

**Names, dates and numbers**

| What | Form | Example |
|---|---|---|
| Case | Four digits | `0007` |
| Finding | F and a number | `F-6` |
| Date in the web interface | Local time, in the form of the browser's language | Dec 28, 2026, 10:18 AM |
| Date in the report | UTC, and says so | 2026-12-28 10:18 UTC |
| Size | One decimal, steps of 1024 | 84 bytes, 1.8 KB |
| Count | A comma for thousands, and the right plural | 1 file, 1,200 files |
| Position in a file | Hexadecimal | `0x256` |
| Address from a sample | Cannot be opened | `hxxp://bad[.]example[.]com/a.ps1` |
| Page title | What, then the name | Case 0007, message.eml · DeadDuck |

Pass every text from a sample through `printable()`, and every address through `defanged()`. Both are in [text.ts](../gui/src/text.ts).

**Error messages** say what happened, then what to do.

| Message | Source |
|---|---|
| "DeadDuck does not answer. Is it still running?" | `gui/src/api.ts` |
| "Pack a folder into a ZIP first, then drop that." | `gui/src/Inbox.tsx` |
| "The browser did not allow copying." | `gui/src/sections.tsx` |
| "The file ends before that." | `gui/src/Viewer.tsx` |
| "search for at least 3 characters" | `src/deadduck/api/service.py` |

Messages from the server begin with a small letter, so they fit after `deadduck:` on the command line. Most screens show them unchanged.

## 10. Accessibility

Measured on 28 December 2026 in Chromium. The aim is WCAG 2.2 level AA: at least 4.5 for text, and 3 for signs, borders of controls and focus. [style.test.ts](../gui/tests/style.test.ts) checks the main pairs on every change.

### Contrast of text

Each cell is **light / dark**.

| Text | on `--page` | on `--panel` | on `--raised` | on `--chosen` |
|---|---|---|---|---|
| `--ink` | 16.30 / 15.89 | 17.75 / 14.60 | 15.07 / 12.83 | 15.97 / 12.13 |
| `--soft` | 6.33 / 8.31 | 6.89 / 7.63 | 5.85 / 6.71 | 6.20 / 6.34 |
| `--high` | 6.00 / 6.87 | 6.54 / 6.31 | 5.55 / 5.54 | 5.88 / 5.24 |
| `--medium` | 6.44 / 13.92 | 7.01 / 12.79 | 5.95 / 11.24 | 6.30 / 10.63 |
| `--clear` | 6.41 / 10.22 | 6.98 / 9.39 | 5.92 / 8.25 | 6.27 / 7.80 |
| `--question` | 6.83 / 10.37 | 7.44 / 9.52 | 6.31 / 8.37 | 6.69 / 7.91 |

| Text on colour | on `--high` | on `--medium` | on `--clear` | on `--question` |
|---|---|---|---|---|
| `--on-tone` | 6.54 / 6.51 | 7.01 / 13.20 | 6.98 / 9.68 | 7.44 / 9.82 |

| Text on orange | on `--orange` | on `--evidence` |
|---|---|---|
| `--on-orange` | 8.21 / 8.21 | 10.99 / 8.21 |

Disabled text is exempt from the rule. It is as low as 2.4 in the light theme and 3.2 in the dark one.

### Contrast of signs, borders and backgrounds

| Sign, border or background | on `--page` | on `--panel` | on `--field` |
|---|---|---|---|
| `--edge` | 3.42 / 4.51 | 3.72 / 4.15 | 3.72 / 4.51 |
| `--ring` | 4.34 / 8.67 | 4.72 / 7.96 | 4.72 / 8.67 |
| `--line` | 1.38 / 1.58 | 1.50 / 1.45 | 1.50 / 1.58 |
| `--orange` | 1.99 / 8.67 | 2.16 / 7.96 | 2.16 / 8.67 |
| `--raised` | 1.08 / 1.24 | 1.18 / 1.14 | 1.18 / 1.24 |
| `--chosen` | 1.02 / 1.31 | 1.11 / 1.20 | 1.11 / 1.31 |
| `--evidence` | 1.48 / 8.67 | 1.62 / 7.96 | 1.62 / 8.67 |

Below 3 on purpose or by mistake: `--line` only divides, except around [filters](#known-faults). `--orange` in the light theme always carries dark text, which has its own contrast. `--raised` and `--chosen` need a border or heavier text beside them. The severity and result signs use the text colours above.

### What was tried

| What | Result |
|---|---|
| Automatic check with axe-core, all screens, both themes | One moderate fault: the tagline is outside a landmark |
| Keyboard | Every control can be reached in a sensible order, with a visible focus of 3 px |
| Dialog | Escape closes it, and the focus returns |
| Less motion | The change of border colour is off |
| Narrow windows of 320, 390 and 768 px | No sideways scrolling of the page. The pages of the team server were not tried |
| High contrast ("forced colours"), imitated in the browser | Usable, with the fault below |

**Not tested:** screen readers, Safari, Firefox, a real Windows contrast theme, text at 200 %, touch, printing, and use by people with disabilities.

### Known faults

Do not copy these into a new screen.

1. After you open another page, the focus goes back to the top instead of to the new content.
2. The dialog for deleting puts the first focus on "Delete case".
3. In high contrast mode, the open tab and the chosen finding look like the others.
4. In the light theme, marked evidence differs from its background by only 1.62, and nothing but colour marks it.
5. The orange of the command line reaches only 3.80 on a white terminal.
6. Borders of filters use `--line`, which is below 3.
7. Most screens say nothing while they load.

## 11. Adding a screen

- [ ] It answers one question, and its title says which.
- [ ] It has at most one main button.
- [ ] It uses the parts of [section 5](#5-parts) and the names of [section 3](#3-design-values). No new colour value.
- [ ] Every state has a word. Signs come from [section 4](#4-results-and-signs).
- [ ] A result stands next to what was not checked. No word claims "safe" or "malicious".
- [ ] Empty, loading and error states have words.
- [ ] Text from a sample goes through `printable()`, addresses through `defanged()`.
- [ ] It works at 320 px and 1440 px, in both themes.
- [ ] It works with only the keyboard. The focus is visible, and lands on the new content.
- [ ] Words follow [section 9](#9-wording).
- [ ] It fits [what each interface may do](decisions/0006-what-each-interface-may-do.md).
- [ ] The route is in `App.tsx`, or the tab in `TABS` in `CasePage.tsx`.
- [ ] `npm run check`, `npm test` and `npm run e2e` pass in `gui/`. See [CONTRIBUTING](../CONTRIBUTING.md).
- [ ] This page and its pictures are up to date. List each new picture in `tests/fixtures/allowed.toml`.

## 12. Source map

| Section | Files |
|---|---|
| 1. Design in one minute | [0004-launch-goals.md](decisions/0004-launch-goals.md), [verdicts.md](verdicts.md), [Summary.tsx](../gui/src/Summary.tsx) |
| 2. Brand | [gui/public](../gui/public), [Wordmark.tsx](../gui/src/Wordmark.tsx), [Front.tsx](../gui/src/Front.tsx), [wordmark.svg](../src/deadduck/core/wordmark.svg) |
| 3. Design values | [style.css](../gui/src/style.css), [main.tsx](../gui/src/main.tsx) for the fonts, [hooks.ts](../gui/src/hooks.ts) for the wide window |
| 4. Results and signs | [parts.tsx](../gui/src/parts.tsx), [text.ts](../gui/src/text.ts) |
| 5. Parts | [parts.tsx](../gui/src/parts.tsx), [sections.tsx](../gui/src/sections.tsx), [style.css](../gui/src/style.css) |
| 6. Cases | [Inbox.tsx](../gui/src/Inbox.tsx), [cases.ts](../gui/src/cases.ts) |
| 6. Case | [CasePage.tsx](../gui/src/CasePage.tsx), [Summary.tsx](../gui/src/Summary.tsx), [Reasons.tsx](../gui/src/Reasons.tsx), [sections.tsx](../gui/src/sections.tsx), [Behaviour.tsx](../gui/src/Behaviour.tsx), [Suggestions.tsx](../gui/src/Suggestions.tsx), [Checks.tsx](../gui/src/Checks.tsx), [Report.tsx](../gui/src/Report.tsx), [People.tsx](../gui/src/People.tsx) |
| 6. One file | [FilePanel.tsx](../gui/src/FilePanel.tsx), [Viewer.tsx](../gui/src/Viewer.tsx), [Code.tsx](../gui/src/Code.tsx), [bytes.ts](../gui/src/bytes.ts) |
| 6. Search, computer, sign in, account | [SearchPage.tsx](../gui/src/SearchPage.tsx), [Computer.tsx](../gui/src/Computer.tsx), [Front.tsx](../gui/src/Front.tsx), [Account.tsx](../gui/src/Account.tsx) |
| 7. Main journeys | [App.tsx](../gui/src/App.tsx), [Summary.tsx](../gui/src/Summary.tsx) |
| 8. Report and command line | [report.py](../src/deadduck/core/report.py), [show.py](../src/deadduck/cli/show.py), [doctor.py](../src/deadduck/cli/doctor.py) |
| 9. Wording | [text.ts](../gui/src/text.ts), [text.py](../src/deadduck/core/text.py), [api.ts](../gui/src/api.ts) |
| 10. Accessibility | [style.css](../gui/src/style.css), [style.test.ts](../gui/tests/style.test.ts), [gui/e2e](../gui/e2e) |
| This page | [test_design_guide.py](../tests/unit/test_design_guide.py), [pictures](images/design) |
