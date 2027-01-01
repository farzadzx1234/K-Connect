import { acceptScreenOnly } from "./screen-only.mjs";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", (route) => {
    const { origin, pathname } = new URL(route.request().url());
    if (origin !== "http://localhost") return route.abort();
    return route.fulfill({ path: "dist" + (pathname === "/" ? "/index.html" : pathname) });
  });

  // Keep native operations out of this suite. Only capture the arguments sent to IPC.
  await page.addInitScript(() => {
    window.calls = [];
    if (new URL(location.href).searchParams.has("preview")) return;
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => 1,
      invoke: async (cmd, args) => {
        window.calls.push({ cmd, args });
        switch (cmd) {
          case "get_local_desk_info": return { device_id: "123456789", identity_fp_hex: "" };
          case "get_settings": return { display_name: "Test", max_bitrate_kbps: 16000, target_fps: 60 };
          case "get_session_state": return { state: "idle", monitors: [] };
          case "get_service_status": return { installed: false, running_as_system: false };
          case "get_server_status": return { state: "no_server" };
          case "list_lan_peers": return [];
          case "list_servers": return [{ id: "1", name: "Fixture", host: "localhost", spk_b64u: "", last_rtt_ms: null }];
          case "list_address_book": return [{ device_id: "111222333", label: "Fixture", tags: [] }];
          case "install_or_start_service": throw new Error("Service unavailable");
          case "connect_to_peer":
          case "add_server_manual": throw new Error("Mock IPC");
          default: return null;
        }
      },
    };
  });

  for (const lang of ["en", "fa"]) {
    for (const template of ["floating-island", "porcelain-studio"]) {
      const open = async (tab) => {
        await page.goto("http://localhost/?lang=" + lang + "&template=" + template + "&tab=" + tab);
        await page.waitForFunction(() => window.calls.some(({ cmd }) => cmd === "get_settings"));
      };
      const calls = (name) => page.evaluate((name) =>
        window.calls.filter(({ cmd }) => cmd === name).map(({ args }) => args), name);

      await open("desk");
      const form = page.locator("form:has(input[type=text])").first();
      const target = form.locator("input[type=text]");
      const key = form.locator("button:has(svg.lucide-key-round)");
      await target.fill("111222333");
      await key.click();
      for (const change of ["hide", "switch"]) {
        await form.locator("input[type=password]").fill("fixture");
        if (change === "hide") await key.click();
        else await target.fill("444555666");
        await form.locator("button[type=submit]").click();
        assert.equal((await calls("connect_to_peer")).at(-1).args.unattended_password, null);
        if (change === "hide") await key.click();
      }

      await open("settings");
      const rate = page.locator("#set-bitrate");
      await rate.fill("");
      assert.equal(await rate.inputValue(), "");
      assert.equal(await rate.evaluate((input) => input.checkValidity()), false);
      await rate.fill("9000");
      await page.locator("button:has(svg.lucide-sun), button:has(svg.lucide-moon)").last().click();
      assert.equal(await rate.inputValue(), "9000");
      await page.getByText(lang === "en" ? "Start Service" : "راه‌اندازی سرویس", { exact: true }).click();
      await page.getByRole("alert").filter({ hasText: "Service unavailable" }).waitFor();

      await open("servers");
      await page.locator("h1").first().locator("xpath=../..").locator("button").first().click();
      await page.fill("#srv-host", "localhost");
      await page.fill("#srv-spk", "fixture");
      for (const port of ["0", "65536", "1e3", "7443"]) {
        await page.fill("#srv-port", port);
        await page.press("#srv-port", "Enter");
      }
      assert.deepEqual((await calls("add_server_manual")).map((call) => call.args.port), [7443]);

      for (const [tab, cmd] of [["servers", "remove_server"], ["address_book", "delete_contact"]]) {
        await open(tab);
        const remove = page.locator("button:has(svg.lucide-trash-2)").first();
        await remove.click();
        await page.locator("dialog[open] .btn-secondary").click();
        assert.equal((await calls(cmd)).length, 0);
        await remove.click();
        await page.locator("dialog[open] .btn-destructive").click();
        assert.equal((await calls(cmd)).length, 1);
      }
      await page.goto("http://localhost/?preview=incoming&lang=" + lang + "&template=" + template);
      await page.locator("#inc-title").waitFor();
      await page.evaluate(() => {
        window.__TAURI_INTERNALS__ = {
          invoke: async (cmd, args) => {
            window.calls.push({ cmd, args });
            throw new Error("Mock IPC");
          },
        };
      });
      await acceptScreenOnly(page, "601349537");
      const { granted } = (await calls("respond_incoming_session")).at(-1).args;
      assert.deepEqual(Object.keys(granted).filter((key) => granted[key]).sort(),
        ["view_only", "view_screen"]);
      assert.deepEqual(errors, []);
      console.log("PASS", lang, template);
    }
  }
} finally {
  await browser.close();
}
