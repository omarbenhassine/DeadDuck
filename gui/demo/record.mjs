// Records the short film about the practice case, and the pictures for docs/demo.md.
//
//     node demo/record.mjs PROGRAM FILM [PICTURES]
//
// PROGRAM is an installed `deadduck`. It gets a home of its own that is deleted afterwards. The
// film shows the real program in real time. Only the typing on the first screen is imitated.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "@playwright/test";

const [program, film, pictures] = process.argv.slice(2);
if (!program || !film) throw new Error("usage: node demo/record.mjs PROGRAM FILM [PICTURES]");
const executablePath = process.env.DEADDUCK_TEST_BROWSER;
const size = { width: 1280, height: 800 };
const LIMIT = "Practice case. Detection has not been measured on real malware.";
const STYLE = `
  body { margin: 0; height: 100vh; box-sizing: border-box; background: #17181c; color: #f1f1f4;
         font: 24px/1.5 "IBM Plex Mono", "DejaVu Sans Mono", monospace; padding: 56px 64px; }
  main { font-family: "IBM Plex Sans", "DejaVu Sans", sans-serif; display: grid; height: 100%;
         align-content: center; gap: 24px; }
  h1 { font-size: 56px; margin: 0 } p { margin: 0; font-size: 30px; max-width: 32em }
  pre { margin: 0; white-space: pre-wrap }`;

const folder = mkdtempSync(join(tmpdir(), "deadduck-demo-"));
const browser = await chromium.launch(executablePath ? { executablePath } : {});
const context = await browser.newContext({
  viewport: size,
  colorScheme: "light",
  reducedMotion: "reduce",
  recordVideo: { dir: folder, size },
});
const page = await context.newPage();
page.setDefaultTimeout(30_000);
const started = Date.now();
let count = 0;

/** Puts words under the page, and gives people time to read them. */
async function say(text, seconds) {
  await page.evaluate((words) => {
    let box = document.getElementById("caption");
    if (!box) {
      box = document.createElement("div");
      box.id = "caption";
      Object.assign(box.style, {
        position: "fixed",
        inset: "auto 0 0 0",
        zIndex: "9999",
        padding: "20px 40px",
        background: "#17181c",
        color: "#ffffff",
        font: '26px/1.35 "IBM Plex Sans", "DejaVu Sans", sans-serif',
        textAlign: "center",
      });
      document.body.append(box);
      document.body.style.paddingBottom = "120px";
    }
    box.textContent = words;
  }, text);
  await page.waitForTimeout(seconds * 1000);
  if (pictures) {
    count += 1;
    await page.screenshot({ path: join(pictures, `${count}.png`) });
  }
}

/** Brings a part of the page to the top of the window. */
async function show(part) {
  await part.evaluate((element) => {
    window.scrollTo({ top: element.getBoundingClientRect().top + window.scrollY - 90 });
  });
}

const card = (title, text) =>
  page.setContent(`<style>${STYLE}</style><main><h1>${title}</h1><p>${text}</p></main>`);

if (pictures) mkdirSync(pictures, { recursive: true });
const server = spawn(program, ["gui", "--no-browser"], {
  env: { ...process.env, DEADDUCK_HOME: join(folder, "home"), PYTHONUNBUFFERED: "1" },
  stdio: ["ignore", "pipe", "inherit"],
});
try {
  let printed = "";
  const address = new Promise((resolve, reject) => {
    server.stdout.on("data", (data) => {
      printed += data;
      const found = printed.match(/http:\/\/127\.0\.0\.1:\S+/);
      if (found) resolve(found[0]);
    });
    server.on("exit", () => reject(new Error(`${program} ended: ${printed}`)));
  });
  address.catch(() => {});

  await card("DeadDuck", LIMIT);
  await page.waitForTimeout(5000);
  if (pictures) await page.screenshot({ path: join(pictures, "0.png") });

  await page.setContent(`<style>${STYLE}</style><pre id="screen">$ </pre>`);
  for (const letter of "deadduck gui") {
    await page.locator("#screen").evaluate((element, added) => element.append(added), letter);
    await page.waitForTimeout(70);
  }
  const target = await address;
  // The part after # is the key to this one session.
  const text = printed.replace(/#\S+/, "#...");
  await page.locator("#screen").evaluate((element, added) => element.append(added), `\n${text}`);
  await say("DeadDuck starts from the terminal, and opens in your browser.", 5);

  await page.goto(target);
  const open = page.getByRole("button", { name: "Open the practice case" });
  await open.waitFor();
  await show(open);
  await say("The practice case is a harmless, invented email. It is part of DeadDuck.", 5);
  await open.click();
  await page.getByRole("heading", { level: 1, name: "Practice case" }).waitFor();
  await say("DeadDuck takes the email apart. Each tool runs isolated, without a network.", 1);
  const result = page.getByRole("region", { name: "Result" });
  await result.getByText("2 findings to check").waitFor();
  await say("Two findings to check. DeadDuck gives no verdict: you decide.", 7);

  const files = page.getByRole("link", { name: /decoded-1\.txt/ }).first();
  await show(files);
  await say("The email held a locked archive, the archive a script, the script a command.", 8);
  await files.click();
  await page.getByText("Write-Output").first().waitFor();
  await say("This is the hidden command, decoded. Here it only prints a sentence.", 8);

  await page.getByRole("link", { name: "To check" }).click();
  const finding = page.getByRole("button", { name: /^Starts PowerShell with an encoded command/ });
  await finding.click();
  const evidence = page.getByRole("complementary", { name: /^Evidence for F-/ });
  await evidence.waitFor();
  await show(evidence);
  await say("Every finding leads to its evidence: these exact bytes of the script.", 8);

  await show(page.getByRole("heading", { level: 1, name: "Practice case" }));
  await say("Here every check ran to the end. If one had not, it would be listed here.", 8);

  await page.getByRole("link", { name: "Report", exact: true }).click();
  await page.getByRole("button", { name: "Preview" }).click();
  await say("The report has your notes and the findings that you choose.", 6);
  const saved = page.waitForEvent("download");
  await page.getByRole("button", { name: "Save HTML" }).click();
  const name = (await saved).suggestedFilename();
  await say(`Saved as ${name}. It opens without DeadDuck and without a network.`, 5);

  await page.goto("about:blank"); // the pages of DeadDuck forbid replacing their contents
  await card(LIMIT, "“Nothing stands out” never means that a file is safe.");
  await page.waitForTimeout(6000);
  if (pictures) await page.screenshot({ path: join(pictures, "last.png") });
  const seconds = Math.round((Date.now() - started) / 1000);
  await context.close();
  await page.video().saveAs(film);
  console.log(`${film}  ${seconds} seconds`);
  if (seconds < 60 || seconds > 90) throw new Error("The film should take 60 to 90 seconds");
} finally {
  server.kill("SIGINT");
  await browser.close();
  rmSync(folder, { recursive: true, force: true });
}
