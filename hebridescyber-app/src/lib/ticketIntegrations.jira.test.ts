import { afterEach, describe, expect, it, vi } from "vitest";
import { getJiraIssue, isJiraCloudUrl, validateJiraCredentials } from "./ticketIntegrations";

const login = { email: "a@acme.test", apiToken: "t" };

describe("Jira addresses", () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each(["https://acme.atlassian.net", "https://acme.atlassian.net/"])("accepts %s", (url) => expect(isJiraCloudUrl(url)).toBe(true));

  it.each(["http://acme.atlassian.net", "https://169.254.169.254", "https://localhost:3000", "https://acme.atlassian.net.evil.test", "https://acme.atlassian.net@evil.test", "https://acme.atlassian.net:8443", "nonsense"])("refuses %s", (url) =>
    expect(isJiraCloudUrl(url)).toBe(false)
  );

  it("sends nothing to an address saved before they were checked, and follows no redirect", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    expect(await validateJiraCredentials({ baseUrl: "http://169.254.169.254", ...login })).toMatchObject({ ok: false });
    expect(await getJiraIssue({ baseUrl: "https://internal.test", ...login }, "SEC-1")).toMatchObject({ status: "unknown" });
    expect(fetchMock).not.toHaveBeenCalled();

    expect(await validateJiraCredentials({ baseUrl: "https://acme.atlassian.net/", ...login })).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledWith("https://acme.atlassian.net/rest/api/3/myself", expect.objectContaining({ redirect: "manual" }));
  });
});
