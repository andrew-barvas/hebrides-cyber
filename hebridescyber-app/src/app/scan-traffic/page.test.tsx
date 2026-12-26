import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { CRAWL_LIMITS, CRAWLER_USER_AGENT } from "@/lib/scanners/crawler";
import ScanTrafficPage from "./page";

const source = (path: string) => readFileSync(path, "utf8");

describe("/scan-traffic", () => {
  it("gives the name and limits the crawler really uses", () => {
    const { container } = render(<ScanTrafficPage />);
    expect(screen.getByText(CRAWLER_USER_AGENT)).toBeInTheDocument();
    expect(container.textContent).toContain(`up to ${CRAWL_LIMITS.maxPages} pages, ${CRAWL_LIMITS.concurrency} at a time`);
    expect(container.textContent).toContain("User-agent: hebridescyber\nDisallow: /");
  });

  it("matches the code it can't read its figures from", () => {
    const { container } = render(<ScanTrafficPage />);
    expect(container.textContent).toContain("tries the 30 ports");
    expect((source("src/lib/scanners/portRisk.ts") + source("src/lib/scanners/ports.ts")).match(/^\s*\{?\s*(?:port: )?\d+[:,]/gm)?.length).toBe(30);
    expect(container.textContent).toContain("1,000 most common");
    expect(source("src/worker/tools/networkExposure.ts")).toContain('"-top-ports", "1000"');
    expect(source("src/lib/instantCheck.ts")).toContain("HebridesCyberInstantCheck/1.0");
  });

  it("owns up to what can look like an attack, for as long as the scanner sends it", () => {
    const { container } = render(<ScanTrafficPage />);
    const logins = source("src/lib/scanners/businessLogic.ts");
    expect(logins).toContain('body: "username=test&password=test"');
    expect(logins).toContain("const REQUEST_COUNT = 5;");
    expect(container.textContent).toMatch(/test \/ test up to five times in a row/);
    expect(logins).toContain("https://evil.example.com");
    expect(container.textContent).toContain("evil.example.com");
    expect(container.textContent).not.toMatch(/guess passwords|don't send (any )?attack/);
  });

  it("says that not every request names us, and who else uses the crawler's name", () => {
    const { container } = render(<ScanTrafficPage />);
    expect(container.textContent).toMatch(/Not every request names us/);
    expect(source("src/worker/tools/katana.ts")).toContain("CRAWLER_USER_AGENT");
    expect(container.textContent).toMatch(/ignores it uses the crawler's name too/);
  });
});
