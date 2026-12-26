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

  it("doesn't say every request names us, or that attack input is sent while it isn't", () => {
    const { container } = render(<ScanTrafficPage />);
    expect(container.textContent).toMatch(/Not every request names us/);
    expect(container.textContent).toMatch(/We don't send attack input/);
  });
});
