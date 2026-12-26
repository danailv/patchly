/// <reference lib="dom" />
/**
 * Checks what jsdom cannot: layout, security policies and accessibility in a real browser.
 * Needs `pnpm build` and Chromium, see CONTRIBUTING.md.
 */
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { extname } from "node:path";
import type { AxeResults } from "axe-core";
import { chromium, type Browser, type Page } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { scan } from "@patchly-cli/scanner";
import type { Report } from "@patchly-cli/shared";
import { renderHtml } from "../../packages/cli/src/html.ts";
import { createProject } from "../support/project.ts";
import { vulnerable } from "../support/sample-projects.ts";

const SITE = "http://viewer.test/";
const DIST = new URL("../../apps/dashboard/dist/", import.meta.url);
const TYPES: Record<string, string> = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
};

let browser: Browser;
let axe: string;
beforeAll(async () => {
  browser = await chromium.launch();
  axe = await readFile(createRequire(import.meta.url).resolve("axe-core"), "utf8");
});
afterAll(() => browser.close());

const scanSample = async () =>
  scan(await createProject(vulnerable.files), { toolVersion: "1.2.3", offline: true });

/** Opens a page whose files come from this repository. Anything else it asks for is a problem. */
async function open(
  width: number,
  path: string,
  report: Report,
): Promise<{ page: Page; problems: string[] }> {
  const page = await browser.newPage({ viewport: { width, height: 800 } });
  const problems: string[] = [];
  page.on("console", (message) => problems.push(message.text()));
  page.on("pageerror", (error) => problems.push(error.message));
  await page.route("**", async (route) => {
    const url = route.request().url();
    if (!url.startsWith(SITE)) {
      problems.push(`request to ${url}`);
      await route.abort();
    } else if (url === `${SITE}report.html`) {
      await route.fulfill({ contentType: "text/html", body: renderHtml(report) });
    } else {
      const file = url.slice(SITE.length) || "index.html";
      const body = await readFile(new URL(file, DIST));
      await route.fulfill({ contentType: TYPES[extname(file)] ?? "", body });
    }
  });
  await page.goto(SITE + path);
  return { page, problems };
}

async function expectGoodPage(page: Page): Promise<void> {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
  await page.evaluate(axe);
  const { violations } = await page.evaluate<AxeResults>("axe.run()");
  expect(violations.map((v) => `${v.id}: ${v.nodes[0]?.html ?? ""}`)).toEqual([]);
}

describe.each([
  ["desktop", 1366],
  ["phone", 375],
])("%s", (name, width) => {
  it("shows a report in the viewer", async () => {
    const report = await scanSample();
    const { page, problems } = await open(width, "", report);
    await expectGoodPage(page);
    const buffer = Buffer.from(JSON.stringify(report));
    await page.setInputFiles("input[type=file]", {
      name: "report.json",
      mimeType: "application/json",
      buffer,
    });
    await page.getByRole("heading", { level: 1, name: report.project.name ?? "" }).waitFor();
    await expectGoodPage(page);
    if (name === "phone") {
      await page.locator("[data-key]").first().click();
      await page.getByText("Back to the list").waitFor();
      await expectGoodPage(page);
      await page.getByText("Back to the list").click();
      await page.locator("[data-key]").first().waitFor();
    }
    expect(problems).toEqual([]);
  });

  it("shows the HTML report with its styles", async () => {
    const { page, problems } = await open(width, "report.html", await scanSample());
    // The page's own security policy blocks the styles when their hash is wrong.
    const font = await page.evaluate(() => getComputedStyle(document.body).fontSize);
    expect(font).toBe("15px");
    await expectGoodPage(page);
    expect(problems).toEqual([]);
  });
});
