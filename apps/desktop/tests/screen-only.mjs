import assert from "node:assert/strict";

export async function acceptScreenOnly(page, expected) {
  const prompt = page.locator('[aria-labelledby="inc-title"]');
  const caller = prompt.locator(".ltr-num").first();
  assert.equal((await caller.innerText()).replace(/\s/g, ""), expected);
  // Restrict the grant to screen viewing. Never grant input, storage or clipboard.
  await prompt.locator("button[aria-expanded=false]").click();
  const toggles = prompt.getByRole("switch");
  await toggles.nth(7).waitFor();
  assert.equal(await toggles.count(), 8);
  for (let i = 7; i >= 0; i--) {
    const toggle = toggles.nth(i);
    const enabled = (await toggle.getAttribute("data-permission")) === "view_screen";
    if ((await toggle.getAttribute("aria-checked")) !== String(enabled)) await toggle.click();
  }
  assert.equal(await prompt.locator('[aria-checked=true]').count(), 1);
  assert.equal(await prompt.locator('[data-permission="view_screen"]').getAttribute("aria-checked"), "true");
  assert.equal((await caller.innerText()).replace(/\s/g, ""), expected);
  await prompt.locator("button.btn-primary").click();
}
