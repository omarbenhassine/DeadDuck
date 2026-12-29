import { expect, type Page, test as plain } from "@playwright/test";

// Any script, dialog or blocked resource from a sample would show up here.
const test = plain.extend<{ page: Page }>({
  page: async ({ page }, use) => {
    const problems: string[] = [];
    page.on("console", (message) => {
      if (message.type() === "error") problems.push(message.text());
    });
    page.on("pageerror", (error) => problems.push(error.message));
    page.on("dialog", (dialog) => {
      problems.push(`dialog: ${dialog.message()}`);
      dialog.dismiss();
    });
    await page.goto("/#token=test");
    await expect(page.getByText("Drop suspicious files here")).toBeVisible();
    await use(page);
    expect(problems).toEqual([]);
  },
});

/** Takes a file into a new case and opens it. */
async function open(page: Page, content: string): Promise<string> {
  const name = `sample-${Math.random().toString(36).slice(2)}.txt`;
  const file = { name, mimeType: "text/plain", buffer: Buffer.from(content) };
  await page.locator("input[type=file]").setInputFiles(file);
  await page.getByRole("link", { name }).click();
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
  return name;
}

// The list is empty only at the start, so this comes before everything else.
test("the practice case opens from the empty list", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "No cases yet" })).toBeVisible();
  await page.getByRole("button", { name: "Open the practice case" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Practice case" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Result" })).toContainText("block list");
  await page.getByRole("button", { name: "Delete case" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete case" }).click();
  await expect(page.getByRole("heading", { name: "No cases yet" })).toBeVisible();
});

// This one comes next. The tests share their cases, and an address that is in more than five of
// them no longer relates them.
test("search and related cases lead to earlier cases", async ({ page }) => {
  const text = "evil and long enough to compare ".repeat(50);
  const first = await open(page, text);
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await open(page, `${text}.`);
  await page.getByRole("link", { name: "Related cases" }).click();
  await expect(page.getByRole("link", { name: new RegExp(`Case \\d+, ${first}`) })).toBeVisible();
  await page.getByRole("searchbox").fill("hxxp://bad[.]example");
  await page.keyboard.press("Enter");
  await expect(page.getByText("hxxp://bad[.]example/a").first()).toBeVisible();
  await expect(page.getByRole("link", { name: new RegExp(`Case \\d+, ${first}`) })).toBeVisible();
});

test("a dropped file shows its findings, and no verdict", async ({ page }) => {
  await open(page, "something evil");
  const result = page.getByRole("region", { name: "Result" });
  await expect(result).toContainText("1 finding to check");
  await expect(result).toContainText("DeadDuck gives no verdict");
  await expect(page.locator("main")).not.toContainText(/malicious|no threat found/i);
  // The hostile text of the finding is shown letter by letter.
  await expect(
    page.getByRole("button", { name: "Says evil <img src=x onerror=alert(1)>\\u{202e}" }),
  ).toBeVisible();
  await expect(page.locator("main img")).toHaveCount(0);
});

test("files inside files are listed under each other", async ({ page }) => {
  await open(page, "zip(harmless,zip(evil))");
  const tree = page.getByRole("navigation", { name: "Files of the case" });
  await expect(tree.getByRole("link")).toHaveCount(4);
  await tree.getByRole("link", { name: "harmless" }).click();
  await expect(page.getByRole("heading", { level: 2, name: "harmless" })).toBeVisible();
});

test("the token does not stay in the address", async ({ page }) => {
  expect(page.url()).not.toContain("test");
  await page.reload();
  await expect(page.getByText("Drop suspicious files here")).toBeVisible();
});

test("the letters and signs come from DeadDuck itself", async ({ page }) => {
  const others: string[] = [];
  page.on("request", (request) => {
    if (!request.url().startsWith(new URL(page.url()).origin)) others.push(request.url());
  });
  await open(page, "harmless");
  await page.evaluate(() => document.fonts.ready);
  const loaded = await page.evaluate(() =>
    [...document.fonts].filter((font) => font.status === "loaded").map((font) => font.family),
  );
  expect(loaded.join()).toContain("Chakra Petch");
  expect(loaded.join()).toContain("IBM Plex Sans");
  expect(others).toEqual([]);
  await expect(page.getByRole("link", { name: "DeadDuck" }).locator("img")).toHaveJSProperty(
    "complete",
    true,
  );
});

test("the case list can be filtered and sorted, and stays that way", async ({ page }) => {
  const bad = await open(page, "something evil");
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  const good = await open(page, "harmless");
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  const list = page.getByRole("region", { name: "Cases" });
  const names = list.getByRole("listitem");
  await expect(names.first()).toContainText(good);

  await page.getByLabel("Sort by").selectOption("Most to check first");
  await expect(names.first()).toContainText("1 finding to check");
  const filter = page.getByRole("button", { name: /^To check/ });
  await filter.click();
  await expect(filter).toHaveAttribute("aria-pressed", "true");
  await expect(list.getByRole("link", { name: good })).toHaveCount(0);

  await list.getByRole("link", { name: bad }).click();
  await expect(page.getByRole("heading", { level: 1, name: bad })).toBeVisible();
  await page.goBack();
  await expect(filter).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByLabel("Sort by")).toHaveValue("most");
  await page.getByRole("button", { name: /^All/ }).click();
  await expect(list.getByRole("link", { name: good })).toBeVisible();
});

test("on a phone the filters open with a button", async ({ page }) => {
  await open(page, "harmless");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  const filter = page.getByRole("button", { name: /^To check/ });
  await expect(filter).toBeHidden();
  await page.getByRole("button", { name: "Filter and sort" }).click();
  await expect(filter).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});

plain("without the token there is nothing to see", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading")).toHaveText("Open DeadDuck from the terminal");
});

/** Shows the open case as if its checks had ended in another way. */
async function pretend(page: Page, summary: object, work?: object): Promise<void> {
  await page.route(/\/cases\/\d+$/, async (route) => {
    const view = await (await route.fetch()).json();
    Object.assign(view.summary, summary);
    Object.assign(view.work, work);
    await route.fulfill({ json: view });
  });
  if (work) {
    await page.route(/\/cases\/\d+\/state$/, async (route) => {
      const state = await (await route.fetch()).json();
      Object.assign(state.work, work);
      await route.fulfill({ json: state });
    });
  }
  await page.reload();
}

test("the evidence of a reason is shown next to it", async ({ page }) => {
  await open(page, `${"harmless ".repeat(200)}something evil <script>alert(1)</script>`);
  const evidence = page.getByRole("complementary", { name: /^Evidence for F-/ });
  await expect(evidence.locator("mark")).toHaveText("evil");
  await expect(evidence.locator("mark")).toBeInViewport();
  await expect(evidence).toContainText("<script>alert(1)</script>");
  await expect(page.getByRole("button", { name: /^Says evil/ })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator(".choices").getByRole("complementary")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});

test("the next step is to give the password of a locked file", async ({ page }) => {
  await open(page, "harmless");
  await pretend(page, { next: "password", not_checked: ["a.zip: 1 file is password-protected"] });
  const result = page.getByRole("region", { name: "Result" });
  await expect(result).toContainText("1 gap in the checks");
  const sent = page.waitForRequest(/\/scan$/);
  await result.getByLabel("Password for the locked file").fill("infected");
  await result.getByRole("button", { name: "Open it" }).click();
  expect((await sent).postDataJSON()).toEqual({ passwords: ["infected"] });
});

test("there is no result before the quick checks are done", async ({ page }) => {
  await open(page, "harmless");
  const early = { next: "continue", not_checked: ["a: not finished"] };
  await pretend(page, early, { phase: "quick", done: 3, left: 4 });
  const result = page.getByRole("region", { name: "Result" });
  await expect(result).toContainText("No result yet");
  await expect(result.getByRole("status")).toHaveText("Quick checks: 3 done, 4 left");
  await expect(page.getByRole("button", { name: "Stop" })).toBeVisible();
  // The checks are listed one by one where the reasons will be.
  const steps = page.locator(".steps li");
  await expect(steps.filter({ hasText: "identify" })).toContainText(/Done in .* s, on sample-/);
});

test("checks that end while the page opens are not missed", async ({ page }) => {
  await open(page, "something evil");
  await expect(page.getByRole("status")).toBeEmpty();
  const once = { times: 1 };
  await page.route(
    /\/cases\/\d+$/,
    async (route) => {
      const view = await (await route.fetch()).json();
      Object.assign(view.summary, { to_check: [] });
      Object.assign(view.work, { phase: "quick", done: 3, left: 1 });
      await route.fulfill({ json: view });
    },
    once,
  );
  await page.reload();
  await expect(page.getByRole("region", { name: "Result" })).toContainText("1 finding to check");
});

test("related cases are looked up again when checks have finished", async ({ page }) => {
  const text = `the same harmless file ${Math.random()}`;
  const first = await open(page, text);
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await page.route(/\/related$/, (route) => route.fulfill({ json: [] }), { times: 1 });
  await open(page, text);
  await expect(page.getByRole("status")).toBeEmpty();
  await page.getByRole("link", { name: "Related cases" }).click();
  await expect(page.getByText("No other case has anything in common")).toBeVisible();
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("link", { name: new RegExp(`Case \\d+, ${first}`) })).toBeVisible();
});

test("an email shows its sender and where its links lead", async ({ page }) => {
  await open(page, "From: a message");
  const email = page.getByRole("region", { name: "The email" });
  await expect(email).toContainText("help[@]bad[.]example");
  await expect(email).toContainText("other[@]bad[.]example not the sender’s address");
  await expect(email).toContainText("SPF: pass DMARC: fail");
  await expect(email.getByRole("listitem").first()).toHaveText(
    /^“www.bank.example”\s+shows another address\s+hxxps:\/\/bad\[\.\]example\/a$/,
  );
  await expect(email).toContainText("Pay now <img src=x onerror=alert(1)>\\u{202e}");
  await expect(email.locator("a, img")).toHaveCount(0);
});

test("notes that are not saved wait until one comes back", async ({ page }) => {
  await open(page, "evil");
  await page.getByRole("link", { name: "Report", exact: true }).click();
  await page.getByLabel(/^Notes, which/).fill("half a thought");
  await page.getByRole("checkbox", { name: /Is short/ }).uncheck();
  await page.getByRole("link", { name: "To check" }).click();
  await expect(page.getByRole("link", { name: "Report not saved" })).toBeVisible();
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await expect(page.getByLabel("Sort by")).toBeVisible();
  // Closing or loading the page would lose them, so the browser asks first.
  const leaves = () =>
    page.evaluate(() => window.dispatchEvent(new Event("beforeunload", { cancelable: true })));
  expect(await leaves()).toBe(false);
  await page.goBack();
  await page.getByRole("link", { name: "Report not saved" }).click();
  await expect(page.getByLabel(/^Notes, which/)).toHaveValue("half a thought");
  await expect(page.getByRole("checkbox", { name: /Is short/ })).not.toBeChecked();
  await page.getByRole("button", { name: "Save notes" }).click();
  await expect(page.getByRole("button", { name: "Notes are saved" })).toBeDisabled();
  await expect(page.getByRole("link", { name: "Report", exact: true })).toBeVisible();
  expect(await leaves()).toBe(true);
  await page.reload();
  await expect(page.getByLabel(/^Notes, which/)).toHaveValue("half a thought");
});

test("a report holds the notes and leaves findings out", async ({ page }) => {
  await open(page, "zip(evil,b)");
  await page.getByRole("link", { name: "Report", exact: true }).click();
  await page.getByLabel(/^Notes, which/).fill("Seen <b>before</b>");
  await page.getByRole("checkbox", { name: /Is short/ }).uncheck();
  await page.getByRole("button", { name: "Preview" }).click();
  const report = page.frameLocator("iframe");
  await expect(report.getByText("Seen <b>before</b>")).toBeVisible();
  await expect(report.getByText("left 1 finding out")).toBeVisible();
  await expect(report.getByText("Is short")).toHaveCount(0);
  // The report keeps its own style, which the page's policy must allow.
  await expect(report.locator(".headline")).toHaveCSS("display", "flex");
  for (const [button, ending] of [
    ["Save HTML", ".html"],
    ["Save JSON", ".json"],
    ["Save STIX", "-stix.json"],
  ] as const) {
    const saved = page.waitForEvent("download");
    await page.getByRole("button", { name: button }).click();
    expect((await saved).suggestedFilename()).toMatch(
      new RegExp(`^deadduck-case-\\d+\\${ending}$`),
    );
  }
});

test("a sample is saved only in a locked ZIP", async ({ page }) => {
  await open(page, "evil program");
  await page.locator(".tree a").first().click();
  const saved = page.waitForEvent("download");
  await page.getByRole("button", { name: /Save as a ZIP/ }).click();
  expect((await saved).suggestedFilename()).toMatch(/^[0-9a-f]{16}\.zip$/);
});

test("the focus goes to the title of what opens", async ({ page }) => {
  await expect(page.locator("body")).toBeFocused();
  const name = await open(page, "something evil");
  await expect(page.getByRole("heading", { level: 1, name })).toBeFocused();
  // The tabs stay, and so does the focus on them.
  await page.getByRole("link", { name: /^Findings/ }).press("Enter");
  await expect(page.getByRole("link", { name: /^Findings/ })).toBeFocused();
  // A finding goes away with its list.
  await page.getByRole("link", { name: "Is short" }).press("Enter");
  await expect(page.locator(".pane h2").first()).toBeFocused();
  await page.getByRole("link", { name: "Cases", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Cases" })).toBeFocused();
  await page.goBack();
  await expect(page.getByRole("heading", { level: 1, name })).toBeFocused();
});

test("a slow answer is announced, and a mark is more than a colour", async ({ page }) => {
  await open(page, "something evil");
  const mark = page.locator(".evidence mark");
  await expect(mark).toHaveCSS("border-bottom-width", "2px");
  let answer = () => {};
  const asked = new Promise<void>((resolve) => {
    answer = resolve;
  });
  await page.route(/\/related$/, async (route) => {
    await asked;
    await route.continue();
  });
  await page.getByRole("link", { name: "Related cases" }).click();
  await expect(page.getByText("Loading", { exact: true })).toBeVisible();
  answer();
  await expect(page.getByText("Loading", { exact: true })).toHaveCount(0);
});

test("a contrast theme shows what is chosen", async ({ page }) => {
  await open(page, "something evil");
  await page.emulateMedia({ forcedColors: "active" });
  const colour = (name: RegExp) =>
    page.getByRole("link", { name }).evaluate((link) => getComputedStyle(link).borderBottomColor);
  await expect // the colour changes little by little
    .poll(async () => (await colour(/^To check/)) !== (await colour(/^Findings/)))
    .toBe(true);
  await expect(page.locator(".choices button")).toHaveCSS("outline-style", "solid");
});

test("a deleted case is gone", async ({ page }) => {
  const name = await open(page, "to be deleted");
  await page.getByRole("button", { name: "Delete case" }).click();
  // One Enter too many deletes nothing.
  await expect(page.getByRole("dialog").getByRole("button", { name: "Keep it" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.getByRole("button", { name: "Delete case" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete case" }).click();
  await expect(page.getByText("Drop suspicious files here")).toBeVisible();
  await expect(page.getByRole("link", { name })).toHaveCount(0);
});

test("a finding opens the file at its evidence", async ({ page }) => {
  await open(page, `${"harmless line\n".repeat(5000)}<script>alert(1)</script> evil here`);
  await page.getByRole("link", { name: "Open the file here" }).click();
  const content = page.getByRole("region", { name: "Contents of the file" });
  await expect(content.locator("mark")).toHaveText("evil");
  await expect(content.locator("mark")).toBeInViewport();
  await expect(content).toContainText("<script>alert(1)</script>");
  await page.getByRole("radio", { name: "Bytes" }).check();
  await expect(content.locator("mark").first()).toHaveText("65 76 69 6c ");
  await expect(content.locator("mark").first()).toBeInViewport();
});

test("a file can be searched and paged through", async ({ page }) => {
  await open(page, `${"x".repeat(40_000)}Needle${"y".repeat(40_000)}`);
  await page.locator(".tree a").first().click();
  const content = page.getByRole("region", { name: "Contents of the file" });
  const box = page.getByRole("textbox", { name: "Find in this file" });
  await box.fill("needle");
  await box.press("Enter");
  await expect(content.locator("mark")).toHaveText("Needle");
  await box.press("Enter");
  await expect(page.getByText("Started again from the top.")).toBeVisible();
  await box.fill("missing");
  await box.press("Enter");
  await expect(page.getByText("Not in this file.")).toBeVisible();
  await box.fill("@0x9c40");
  await box.press("Enter");
  await expect(content.locator("mark")).toHaveText("N");
  await page.getByRole("button", { name: "Later" }).click();
  await expect(page.getByText(/to 0x13886 of 0x13886/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Later" })).toBeDisabled();
  await page.goBack();
  await expect(content.locator("mark")).toHaveText("N");
});

test("a finding leads to what the sample did", async ({ page }) => {
  await open(page, "recorded by a sandbox");
  await page.getByRole("button", { name: "Writes a lot" }).click();
  await page.getByRole("link", { name: "Open what it did" }).click();
  const marked = page.locator("tr[aria-current]");
  await expect(marked).toContainText("C:\\900.txt");
  await expect(marked).toBeInViewport();
  await page.getByRole("link", { name: "Behaviour" }).click();
  await expect(marked).toHaveCount(0);
  await expect(page.getByText("999 events", { exact: true })).toBeVisible();
  await expect(page.locator("tbody tr")).toHaveCount(300);
  await page.getByRole("button", { name: "Show more" }).click();
  await expect(page.locator("tbody tr")).toHaveCount(600);
  await page.getByRole("radio", { name: "network" }).check();
  await expect(page.locator("tbody tr")).toHaveText(/bad\[\.\]example:443url: hxxp:\/\/bad/);
  await page.getByRole("radio", { name: "all" }).check();
  await page.getByRole("button", { name: /^cmd\.exe/ }).click();
  await expect(page.getByText("1 event of cmd.exe")).toBeVisible();
  await page.getByRole("button", { name: /^cmd\.exe/ }).click();
  await page.getByRole("textbox", { name: "Filter events" }).fill("c:\\77.TXT");
  await expect(page.locator("tbody tr")).toHaveCount(1);
});

test("an ordinary case has no behaviour to show", async ({ page }) => {
  await open(page, "nothing ran");
  await expect(page.getByRole("link", { name: "Behaviour" })).toHaveCount(0);
});

test("a program is taken apart when asked, and findings lead to its code", async ({ page }) => {
  const name = await open(page, `program ${Math.random()}`);
  const tree = page.getByRole("navigation", { name: "Files of the case" });
  await tree.getByRole("link", { name }).click();
  await page.getByRole("button", { name: "Take it apart" }).click();
  // The function with a finding comes first, and its hostile name is spelled out.
  const list = page.locator(".functions");
  await expect(list.getByRole("link").first()).toHaveText(
    "inject <img src=x onerror=alert(1)>\\u{202e}",
  );
  await expect(list.getByRole("listitem").first()).toContainText("Injects a thread");
  await expect(page.getByText("100 more. Write a part of the name")).toBeVisible();
  await page.getByLabel("Find a function").fill("0x401200");
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await list.getByRole("link").click();
  await expect(page.getByRole("heading", { level: 2, name: "decompiled.c" })).toBeVisible();
  await expect(page.locator("mark")).toContainText("FUN_2");

  await page.getByRole("link", { name: "To check", exact: true }).click();
  await page.locator(".pane").getByRole("button", { name: "Injects a thread" }).click();
  await page.getByRole("link", { name: "Open the code" }).click();
  await expect(page.locator("mark")).toContainText("// inject");
});

test("an Android app is taken apart into classes", async ({ page }) => {
  const name = await open(page, `app ${Math.random()}`);
  const tree = page.getByRole("navigation", { name: "Files of the case" });
  await tree.getByRole("link", { name }).click();
  await expect(page.getByText("jadx can turn this program back")).toBeVisible();
  await page.getByRole("button", { name: "Take it apart" }).click();
  await expect(page.getByText("9 classes. Those of common libraries come last")).toBeVisible();
  await page.getByLabel("Find a class").fill("C7");
  await expect(page.locator(".functions").getByRole("listitem")).toHaveText("a.C73 lines");
  await page.locator(".functions").getByRole("link").click();
  await expect(page.locator("mark")).toContainText("class C7");
});

test("other files have no code to show", async ({ page }) => {
  await open(page, "zip(harmless)");
  await page
    .getByRole("navigation", { name: "Files of the case" })
    .getByRole("link")
    .first()
    .click();
  await expect(page.getByRole("heading", { level: 2, name: "Contents" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Take it apart" })).toHaveCount(0);
});

test("what an AI suggests is marked, and judged by the analyst", async ({ page }) => {
  await open(page, `suggested evil ${Math.random()}`);
  const result = page.getByRole("region", { name: "Result" });
  await expect(result).toContainText("1 finding to check");
  await page.getByRole("link", { name: "AI suggestions" }).click();
  const item = page.locator(".suggestions li");
  await expect(item).toContainText("AI suggestion, unconfirmed");
  await expect(item).toContainText("Evil <img src=x onerror=alert(1)>\\u{202e}");
  await item.getByRole("button", { name: "Accept" }).click();
  await expect(item).toContainText("AI suggestion, accepted");
  await item.getByRole("button", { name: "Undo" }).click();
  await item.getByRole("button", { name: "Dismiss" }).click();
  await expect(item).toContainText("AI suggestion, dismissed");
  await expect(result).toContainText("1 finding to check");
  await item.getByRole("link", { name: /^F-/ }).click();
  await expect(page.locator("mark")).toHaveText("evil");
});

test("a case without suggestions does not mention them", async ({ page }) => {
  await open(page, "nobody said anything");
  await expect(page.getByRole("link", { name: "AI suggestions" })).toHaveCount(0);
});

test("this computer names its problems first, with how to fix them", async ({ page }) => {
  const tools = { name: "Analysis tools", ok: false, required: true };
  const checks = [
    { name: "Linux", ok: true, detail: "6.1", fix: "Use Linux", required: true },
    { name: "Memory", ok: false, detail: "4 GB", fix: "8 GB is better", required: false },
    { ...tools, detail: "24 of 26 ready\u202e", fix: "Install the tools" },
  ];
  await page.route(/\/health$/, (route) => route.fulfill({ json: checks }));
  await page.getByRole("link", { name: "This computer" }).click();
  await expect(page.getByRole("status")).toContainText("DeadDuck cannot analyse files yet");
  const lines = page.locator(".checks li");
  await expect(lines).toHaveText([
    "Analysis toolsProblem24 of 26 ready\\u{202e}Install the tools",
    "MemoryNote4 GB8 GB is better",
    "LinuxFine6.1",
  ]);
  checks.pop();
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("status")).toContainText("1 of 2 checks passed. The rest is advice.");
  for (const check of checks) check.ok = true;
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("status")).toContainText("DeadDuck is readyAll 2 checks passed.");
});
