const { chromium } = require("playwright"),
  assert = require("node:assert"),
  fs = require("node:fs");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER || undefined,
    headless: true,
  });
  try {
    for (const width of [1280, 390]) {
      const page = await browser.newPage({
        viewport: { width, height: 820 },
        colorScheme: width === 390 ? "dark" : "light",
      });
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      page.setDefaultTimeout(6000);
      await page.goto(process.env.BASE_URL);
      await page.fill("#password", process.env.TEST_PASSWORD);
      await page.click("form button");
      await page.waitForSelector("canvas");
      for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0]) {
        if (width === 390) await page.click("#menu");
        await page.click('nav [data-n="' + i + '"]');
        await page.waitForFunction(
          () => document.querySelector("article").textContent !== "…",
        );
        await page.waitForTimeout(180);
        assert.equal(await page.textContent("#error"), "", "page " + i);
        assert(
          await page.evaluate(
            () => document.documentElement.scrollWidth <= innerWidth + 1,
          ),
          "overflow " + i,
        );
      }
      const navigate = async (n) => {
        if (width === 390) await page.click("#menu");
        await page.click('nav [data-n="' + n + '"]');
      };
      await page.evaluate(async () => {
        const Name = "UI demo";
        await api("save", "", "", { Profile: { Name, Strategy: "auto",
          Raw: "proxies: [{name: demo, type: socks5, server: 127.0.0.1, port: 1}]" } });
        await api("activate", Name);
      });
      await navigate(2);
      await page.waitForSelector(".choice .picked");
      await page.click(".chosen [data-a=select]");
      await page.waitForSelector(".choice .primary");
      await page.click('.choice [data-v=FASTEST]');
      await page.waitForSelector(".choice .picked");
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      await navigate(12);
      await page.waitForSelector(".svc");
      await page.click('[data-a=probe][data-n=YouTube]');
      await page.waitForSelector('.svc.failed [data-n=YouTube]');
      assert.equal(await page.textContent("#error"), "");
      await navigate(9);
      await page.click("[data-a=issue-diagnostics]");
      await page.waitForSelector("#temporary");
      await page.click("[data-a=revoke-diagnostics]");
      await page.waitForSelector("#temporary", {state:"detached"});
      await page.evaluate(async () => {
        await api("activate", "native");
        await api("delete", "UI demo");
      });
      await page.click("#theme");
      assert(
        await page.evaluate(
          () => document.documentElement.className === "dark",
        ),
      );
      assert.deepEqual(errors, []);
      console.log("WebUI OK", width);
      await page.close();
    }
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
