// Run inside each disposable Windows guest. See docs/WINDOWS-PAIR.md.
import { acceptScreenOnly } from "./screen-only.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile } from "node:fs/promises";
import { isIPv4 } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { chromium } from "playwright-core";

const [role, expected, host] = process.argv.slice(2);
assert.equal(process.platform, "win32");
assert(["host", "controller"].includes(role));
assert(/^\d{9}$/.test(expected), "Expected the other guest's nine-digit desk ID");
if (role === "controller") {
  assert(isIPv4(host) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host),
    "Use the private IPv4 address of the host guest");
}

const profile = await mkdtemp(join(tmpdir(), "kc-pair-"));
const app = spawn(resolve("../../target/release/kconnect-desktop.exe"), [], {
  env: {
    ...process.env,
    WEBVIEW2_USER_DATA_FOLDER: profile,
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--remote-debugging-port=0 --remote-debugging-address=127.0.0.1",
  },
});

async function attach() {
  for (let attempt = 0; attempt < 120; attempt++) {
    assert.equal(app.exitCode, null, "Desktop process exited during startup");
    for (const folder of [profile, join(profile, "EBWebView")]) {
      const file = await readFile(join(folder, "DevToolsActivePort"), "utf8").catch(() => "");
      const port = Number(file.split("\n")[0]);
      if (port > 0) return chromium.connectOverCDP("http://127.0.0.1:" + port);
    }
    await sleep(250);
  }
  throw new Error("WebView2 did not publish its local testing endpoint");
}

let browser;
try {
  browser = await attach();
  const context = browser.contexts()[0];
  const page = context.pages()[0] ?? await context.waitForEvent("page");
  page.setDefaultTimeout(60000);
  const desk = page.locator(".fi-desk-id, .ps-desk-id");
  await desk.waitFor();
  const end = page.locator(".kc-end-pill");
  if (role === "host") {
    await acceptScreenOnly(page, expected);
    await end.waitFor();
  } else {
    const form = page.locator("form:has(input[type=text])").first();
    await form.locator("input[type=text]").fill(expected + "@" + host + ":7446");
    await form.locator("button[type=submit]").click();
    await end.waitFor();
    await page.locator("canvas.session-canvas:visible").first().waitFor();
    await page.locator(".session-canvas-wrap > .matte-card").waitFor({ state: "detached" });
    await end.click();
  }
  await end.waitFor({ state: "detached" });
  console.log("PASS", role);
} finally {
  await browser?.close();
  app.kill();
}
