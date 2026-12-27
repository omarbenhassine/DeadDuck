import { type Browser, expect, type Page, test } from "@playwright/test";

const SERVER = "http://127.0.0.1:8800/";
const PASSWORD = "correct horse battery";

/** A window of their own for somebody. */
async function enter(browser: Browser, name: string, password = PASSWORD): Promise<Page> {
  const page = await (await browser.newContext({ baseURL: SERVER })).newPage();
  await page.goto("/");
  await signIn(page, name, password);
  return page;
}

async function signIn(page: Page, name: string, password: string): Promise<void> {
  await expect(page.getByRole("heading", { name: "Sign in to DeadDuck" })).toBeVisible();
  await expect(page.getByText("Malware analysis tool")).toBeVisible();
  await page.getByLabel("Name").fill(name);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function open(page: Page, content: string): Promise<string> {
  const name = `sample-${Math.random().toString(36).slice(2)}.txt`;
  const file = { name, mimeType: "text/plain", buffer: Buffer.from(content) };
  await page.locator("input[type=file]").setInputFiles(file);
  await page.getByRole("link", { name }).click();
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
  return name;
}

test("two analysts share a case with separate rights", async ({ browser }) => {
  const alice = await enter(browser, "alice");
  const bob = await enter(browser, "bob");
  const name = await open(alice, "something evil and suggested");
  await expect(bob.getByText("No cases yet")).toBeVisible();

  await alice.getByRole("link", { name: "People" }).click();
  await alice.getByLabel("Share with").selectOption("bob");
  await alice.getByRole("button", { name: "Share" }).click();
  await expect(alice.getByLabel("What bob may do")).toHaveValue("reader");

  await bob.getByRole("link", { name }).click({ timeout: 10_000 });
  await expect(bob.getByRole("region", { name: "Result" })).toContainText("1 finding to check");
  for (const button of ["Delete case", "Check again"]) {
    await expect(bob.getByRole("button", { name: button })).toHaveCount(0);
    await expect(alice.getByRole("button", { name: button })).toBeVisible();
  }
  await bob.getByRole("link", { name: "AI suggestions" }).click();
  await expect(bob.getByText("AI suggestion, unconfirmed")).toBeVisible();
  await expect(bob.getByRole("button", { name: "Accept" })).toHaveCount(0);
  await bob.getByRole("link", { name: "Report", exact: true }).click();
  await expect(bob.getByRole("textbox", { name: "Notes" })).not.toBeEditable();
  await bob.getByRole("button", { name: "Preview" }).click();
  await expect(bob.locator("iframe")).toBeVisible();

  await alice.getByLabel("What bob may do").selectOption("editor");
  await expect(alice.getByLabel("What bob may do")).toHaveValue("editor");
  await bob.reload();
  await expect(bob.getByRole("button", { name: "Check again" })).toBeVisible();
  await expect(bob.getByRole("button", { name: "Delete case" })).toHaveCount(0);

  // Notes of two people at once do not overwrite each other.
  await alice.getByRole("link", { name: "Report", exact: true }).click();
  await alice.getByRole("textbox", { name: "Notes" }).fill("alice was here");
  await bob.getByRole("textbox", { name: "Notes" }).fill("bob was here");
  await bob.getByRole("button", { name: "Save notes" }).click();
  await expect(bob.getByText("Notes are saved")).toBeVisible();
  await alice.getByRole("button", { name: "Save notes" }).click();
  await expect(alice.getByRole("alert")).toContainText("Somebody else changed the notes");

  await alice.getByRole("link", { name: "People" }).click();
  await alice.getByRole("button", { name: "Take the case from bob" }).click();
  await expect(alice.getByLabel("What bob may do")).toHaveCount(0);
  await alice.getByRole("button", { name: "Take the case from alice" }).click();
  await expect(alice.getByRole("alert")).toContainText("only owner");
  await bob.reload();
  await expect(bob.getByRole("alert")).toContainText("there is no case");
});

test("a reader is offered nothing that only others may do", async ({ browser }) => {
  const rita = await enter(browser, "rita");
  await expect(rita.getByText("when somebody shares them with you")).toBeVisible();
  await expect(rita.getByText("Drop suspicious files here")).toHaveCount(0);
});

test("a wrong password, a code and a new password", async ({ browser }) => {
  const page = await enter(browser, "newcomer", "wrong");
  await expect(page.getByRole("alert")).toHaveText("the name or the password is wrong");
  await page.getByRole("button", { name: "I have a code" }).click();
  await page.getByLabel("Code").fill("test-code");
  await page.getByLabel("New password").fill("another good password");
  await page.getByRole("button", { name: "Show" }).click();
  await expect(page.getByLabel("New password")).toHaveAttribute("type", "text");
  await page.getByRole("button", { name: "Save the password" }).click();
  await page.getByRole("link", { name: "newcomer" }).click();
  await page.getByLabel("Password now").fill("another good password");
  await page.getByLabel("New password").fill(PASSWORD);
  await page.getByRole("button", { name: "Change it" }).click();
  await expect(page.getByText("Your password is changed.")).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await signIn(page, "newcomer", PASSWORD);
  await expect(page.getByText("Drop suspicious files here")).toBeVisible();
  await page.reload(); // the session lasts as long as the tab
  await expect(page.getByText("Drop suspicious files here")).toBeVisible();
});

test("a session that ends takes no work along", async ({ browser }) => {
  const page = await enter(browser, "alice");
  await open(page, "something evil");
  await page.getByRole("link", { name: "Report", exact: true }).click();
  await page.getByRole("textbox", { name: "Notes" }).fill("not saved yet");
  await page.evaluate(() => sessionStorage.setItem("deadduck-token", "ended"));
  await page.getByRole("button", { name: "Save notes" }).click();
  await signIn(page, "alice", PASSWORD);
  await expect(page.getByRole("textbox", { name: "Notes" })).toHaveValue("not saved yet");
  await page.getByRole("button", { name: "Save notes" }).click();
  await expect(page.getByText("Notes are saved")).toBeVisible();
  // Somebody else who signs in here starts afresh.
  await page.evaluate(() => sessionStorage.setItem("deadduck-token", "ended"));
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await signIn(page, "rita", PASSWORD);
  await expect(page.getByText("when somebody shares them with you")).toBeVisible();
});
