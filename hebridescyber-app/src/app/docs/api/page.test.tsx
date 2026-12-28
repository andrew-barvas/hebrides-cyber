import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { NOTICE_MONTHS, publishedOperations } from "@/lib/apiContract/openapi";
import { offeredScopes } from "@/lib/apiScopes";
import { GET as openApiJson } from "@/app/openapi.json/route";
import { TOOLS } from "@/lib/assistant/tools";
import ApiReferencePage, { metadata } from "./page";

describe("/docs/api", () => {
  it("shows every route, with its method, scope and a link that reaches it", () => {
    const { container } = render(<ApiReferencePage />);
    const routes = within(screen.getByRole("navigation", { name: "Routes" }));
    for (const op of publishedOperations()) {
      const entry = container.querySelector(`#${op.id}`)!;
      expect(entry.textContent, op.id).toContain(`${op.method.toUpperCase()} ${op.path}`);
      expect(entry.textContent).toContain(`Scope: ${op.scope}`);
      expect(routes.getByRole("link", { name: op.summary })).toHaveAttribute("href", `#${op.id}`);
    }
    for (const s of offeredScopes(false)) expect(screen.getAllByText(s).length).toBeGreaterThan(0);
    expect(new Set([...container.querySelectorAll("[id]")].map((e) => e.id)).size).toBe(container.querySelectorAll("[id]").length);
  });

  it("states the notice we give, and links the file and the CI templates", () => {
    const { container } = render(<ApiReferencePage />);
    expect(container.textContent).toContain(`at least ${NOTICE_MONTHS} months\u2019 notice`.replace("\u2019", "'"));
    for (const href of ["/openapi.json", "/docs/ci", "/dashboard/integrations"]) expect(container.querySelector(`a[href="${href}"]`), href).not.toBeNull();
    expect(container.textContent).not.toMatch(/undefined|\[object/);
  });

  // Exploit isn't launched (exploitLaunch.ts). At launch, this one goes.
  it("and /openapi.json name none of the unlaunched routes, scope or events", async () => {
    const { container } = render(<ApiReferencePage />);
    for (const text of [container.innerHTML, await openApiJson().text()]) {
      expect(text).toContain("/api/v1/scans");
      expect(text).not.toMatch(/engagements:read|v1\/engagements|engagement\.(finding|report|retest)_/);
    }
  });

  it("has a title and a description that fits a search result", () => {
    expect(String(metadata.title)).toMatch(/API reference/);
    expect(String(metadata.description).length).toBeLessThanOrEqual(160);
  });

  it("tells an assistant's owner every tool, the scopes each needs, and what to be careful of", () => {
    const { container } = render(<ApiReferencePage />);
    const section = container.querySelector("#assistant")!.closest("section")!;
    for (const t of TOOLS) expect(section.textContent, t.name).toContain(`${t.name}: ${t.scopes.join(" and ")}`);
    expect(section.textContent).toContain("https://www.hebridescyber.co.uk/api/mcp");
    expect(section.textContent).toMatch(/company that runs/);
    expect(section.textContent).toMatch(/can't start a scan/);
    expect(section.textContent).toMatch(/OAuth/);
  });
});
