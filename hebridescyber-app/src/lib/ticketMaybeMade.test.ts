import { afterEach, describe, expect, it, vi } from "vitest";
import { createJiraIssue, createLinearIssue } from "./ticketIntegrations";
import { createGitHubIssue, createServiceNowIncident } from "./ticketProviders";

const ticket = { title: "T", body: "B", reportUrl: "https://www.example.test" };
const TRACKERS = {
  Jira: () => createJiraIssue({ baseUrl: "https://acme.atlassian.net", email: "a@acme.test", apiToken: "t", projectKey: "SEC" }, ticket),
  Linear: () => createLinearIssue({ apiKey: "k", teamId: "t" }, ticket),
  ServiceNow: () => createServiceNowIncident({ instanceUrl: "https://acme.service-now.com", username: "u", password: "p" }, ticket),
  GitHub: () => createGitHubIssue({ token: "t", owner: "acme", repo: "web" }, ticket),
};
const threw = (code?: string) => vi.fn().mockRejectedValue(Object.assign(new TypeError("fetch failed"), code ? { cause: { code } } : {}));
const answered = (status: number, body = "{}") => vi.fn(async () => new Response(body, { status }));

// Trying again after one of these could leave the customer with two tickets.
describe.each(Object.entries(TRACKERS))("%s: a create that failed", (_name, create) => {
  afterEach(() => vi.unstubAllGlobals());

  it("may have made one when it timed out, dropped the connection or answered without one", async () => {
    for (const fetch of [vi.fn().mockRejectedValue(new DOMException("timed out", "TimeoutError")), threw("ECONNRESET"), answered(504, "<html>"), answered(200)]) {
      vi.stubGlobal("fetch", fetch);
      expect(await create()).toMatchObject({ ok: false, maybeMade: true });
    }
  });

  it("made none when it was never reached, or said it was busy", async () => {
    for (const fetch of [threw("ECONNREFUSED"), threw("ENOTFOUND"), answered(503, "<html>")]) {
      vi.stubGlobal("fetch", fetch);
      expect((await create()) as { maybeMade?: boolean }).not.toMatchObject({ maybeMade: true });
    }
  });
});

it("made none at an address we refuse to send to", async () => {
  expect(await createJiraIssue({ baseUrl: "http://169.254.169.254", email: "a", apiToken: "t", projectKey: "S" }, ticket)).toMatchObject({ ok: false, maybeMade: false });
});
