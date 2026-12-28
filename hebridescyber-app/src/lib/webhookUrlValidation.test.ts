import { describe, it, expect } from "vitest";
import { isRetiredTeamsWebhookUrl, isValidSlackWebhookUrl, isValidTeamsWebhookUrl } from "./webhookUrlValidation";

describe("isValidSlackWebhookUrl", () => {
  it("accepts a real Slack incoming webhook URL", () => {
    expect(isValidSlackWebhookUrl("https://hooks.slack.com/services/T00/B00/xyz")).toBe(true);
  });

  it("rejects http (non-TLS)", () => {
    expect(isValidSlackWebhookUrl("http://hooks.slack.com/services/T00/B00/xyz")).toBe(false);
  });

  it("rejects a lookalike host that merely contains hooks.slack.com", () => {
    expect(isValidSlackWebhookUrl("https://hooks.slack.com.evil.com/services/x")).toBe(false);
    expect(isValidSlackWebhookUrl("https://evil.com/hooks.slack.com")).toBe(false);
  });

  it("rejects private/internal/metadata targets", () => {
    expect(isValidSlackWebhookUrl("https://169.254.169.254/latest/meta-data")).toBe(false);
    expect(isValidSlackWebhookUrl("https://localhost/services/x")).toBe(false);
    expect(isValidSlackWebhookUrl("https://10.0.0.5/services/x")).toBe(false);
    expect(isValidSlackWebhookUrl("https://[::1]/services/x")).toBe(false);
  });

  it("rejects malformed URLs", () => {
    expect(isValidSlackWebhookUrl("not a url")).toBe(false);
    expect(isValidSlackWebhookUrl("")).toBe(false);
  });
});

describe("isValidTeamsWebhookUrl", () => {
  const HOST = "https://default1234.56.environment.api.powerplatform.com";
  const PATH = "/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke";

  it("accepts a webhook made with the Workflows app", () => {
    expect(isValidTeamsWebhookUrl(`${HOST}:443${PATH}?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sig=x`)).toBe(true);
  });

  it("rejects a Power Platform address that isn't a webhook", () => {
    expect(isValidTeamsWebhookUrl(`${HOST}/powerautomate/flows/abc`)).toBe(false);
  });

  it.each([
    "https://outlook.office.com/webhook/abc",
    "https://outlook.office365.com/webhook/abc",
    "https://mytenant.webhook.office.com/webhookb2/abc",
    `https://prod-01.uksouth.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke`,
  ])("knows Microsoft has retired %s", (url) => {
    expect(isValidTeamsWebhookUrl(url)).toBe(false);
    expect(isRetiredTeamsWebhookUrl(url)).toBe(true);
  });

  it("doesn't call a working or unrelated address retired", () => {
    expect(isRetiredTeamsWebhookUrl(HOST + PATH)).toBe(false);
    expect(isRetiredTeamsWebhookUrl("https://webhook.office.com.evil.com/x")).toBe(false);
    expect(isRetiredTeamsWebhookUrl("")).toBe(false);
  });

  it("rejects http (non-TLS)", () => {
    expect(isValidTeamsWebhookUrl(HOST.replace("https", "http") + PATH)).toBe(false);
  });

  it("rejects a host where the real domain is only a suffix-adjacent lookalike", () => {
    expect(isValidTeamsWebhookUrl(`https://environment.api.powerplatform.com.evil.com${PATH}`)).toBe(false);
    expect(isValidTeamsWebhookUrl(`https://evil.com/environment.api.powerplatform.com${PATH}`)).toBe(false);
  });

  it("rejects private/internal/metadata targets", () => {
    expect(isValidTeamsWebhookUrl(`https://169.254.169.254${PATH}`)).toBe(false);
    expect(isValidTeamsWebhookUrl(`https://localhost${PATH}`)).toBe(false);
    expect(isValidTeamsWebhookUrl(`https://192.168.1.1${PATH}`)).toBe(false);
  });

  it("rejects malformed URLs", () => {
    expect(isValidTeamsWebhookUrl("not a url")).toBe(false);
    expect(isValidTeamsWebhookUrl("")).toBe(false);
  });
});
