import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import CeAssessment from "./CeAssessment";
import { CE_QUESTIONS } from "@/lib/ceSelfAssessment";
import { summariseCeDevices } from "@/lib/deviceAgent/ceEvidence";
import type { Finding } from "@/lib/scanners";

// The latest-completed-scan query result the mocked supabase client returns.
const scanState: { findings: Finding[] | null } = { findings: null };

let scanError: { message: string } | null = null;
const scanFilters: Array<[string, unknown]> = [];

vi.mock("@/lib/auth", () => ({ getSession: async () => ({ access_token: "tok", user: { id: "me" } }) }));
vi.mock("@/lib/supabaseClient", () => ({
  supabase: {
    from: () => {
      const q = {
        select: () => q,
        eq: (column: string, value: unknown) => (scanFilters.push([column, value]), q),
        order: () => q,
        limit: () => q,
        maybeSingle: () =>
          Promise.resolve({
            data: scanState.findings ? { id: "s1", created_at: "t", scan_results: [{ results: { findings: scanState.findings } }] } : null,
            error: scanError,
          }),
      };
      return q;
    },
  },
}));

const fetchMock = vi.fn();
const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body });

beforeEach(() => {
  scanState.findings = null;
  scanError = null;
  scanFilters.length = 0;
  fetchMock.mockReset();
  fetchMock.mockResolvedValue(ok({ available: true, answers: [] }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe("CeAssessment", () => {
  it("scores this account's own scan, not one from a team it belongs to", async () => {
    render(<CeAssessment token="tok" />);
    await screen.findByText("Combined readiness");
    expect(scanFilters).toContainEqual(["owner", "me"]);
  });

  it("says so when the scan can't be read, rather than leaving its gaps out", async () => {
    scanError = { message: "timeout" };
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText(/couldn't load your latest scan/)).toBeInTheDocument();
    expect(screen.queryByText("Combined readiness")).toBeNull();
  });

  it("renders the questionnaire for every catalogued question", async () => {
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getByText("Combined readiness")).toBeInTheDocument());
    for (const q of CE_QUESTIONS) {
      expect(screen.getByText(q.prompt)).toBeInTheDocument();
    }
  });

  it("shows a not-enabled message before migration 061", async () => {
    fetchMock.mockResolvedValue(ok({ available: false, answers: [] }));
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText("Self-assessment not enabled yet")).toBeInTheDocument();
  });

  it("counts Threat Watch fixes, with an accepted risk as a gap, and says when it couldn't read them", async () => {
    scanState.findings = [];
    const none = { fixedInWindow: 0, fixedLate: 0, openInWindow: 0, openLate: 0, possiblyLate: 0, patchedUnconfirmed: 0, accepted: 0, acceptedLate: 0, gone: 0 };
    const threats = (reply: unknown) =>
      fetchMock.mockImplementation(async (url: string) => (String(url).startsWith("/api/threats/ce-evidence") ? reply : ok({ available: true, answers: [] })));
    threats(ok({ evidence: { ...none, accepted: 1 } }));
    const view = render(<CeAssessment token="tok" />);
    expect(await screen.findByText(/Accepting a risk doesn't meet the 14-day requirement/)).toBeInTheDocument();
    view.unmount();
    threats({ ok: false, status: 403, json: async () => ({}) });
    const free = render(<CeAssessment token="tok" />);
    await screen.findByText("Combined readiness");
    expect(screen.queryByText(/couldn't read your Threat Watch/)).not.toBeInTheDocument();
    free.unmount();
    threats({ ok: false, status: 500, json: async () => ({}) });
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText(/couldn't read your Threat Watch fixes/)).toBeInTheDocument();
  });

  it("shows what devices report beside each answer, and where it doesn't match", async () => {
    const evidence = summariseCeDevices([{ name: "Front desk", last_seen_at: "2026-12-31T08:00:00Z", token_expires_at: "2027-06-01T00:00:00Z", patch_status: "passes", posture: { items: [{ id: "firewall", state: "problem", detail: null }, { id: "antivirus", state: "ok", detail: null }] }, last_match: null }], new Date("2026-12-31T12:00:00Z"));
    fetchMock.mockImplementation(async (url: string) => (url === "/api/account/ce-devices" ? ok({ evidence }) : ok({ available: true, answers: [{ questionKey: "firewalls.host", answer: "yes" }] })));
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText(/Firewall: off \(1 device: Front desk\)/)).toBeInTheDocument();
    expect(screen.getByText(/Malware protection: running \(1 device\)/)).toBeInTheDocument();
    expect(screen.getByText(/This doesn't match your answer/)).toBeInTheDocument();
    expect(screen.getByText(/You answered "Yes", but the firewall is off/)).toBeInTheDocument();
    // Their answer is theirs: nothing was saved for them.
    expect(fetchMock.mock.calls.some((c) => c[1]?.method === "PUT")).toBe(false);
  });

  it("leaves devices out on a plan without them, and says when they couldn't be read", async () => {
    const devices = (status: number) => fetchMock.mockImplementation(async (url: string) => (url === "/api/account/ce-devices" ? { ok: false, status, json: async () => ({}) } : ok({ available: true, answers: [] })));
    devices(403);
    const free = render(<CeAssessment token="tok" />);
    await screen.findByText("Combined readiness");
    expect(screen.queryByText("Your devices")).toBeNull();
    free.unmount();
    devices(500);
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText(/couldn't read your devices/)).toBeInTheDocument();
  });

  describe("cloud services and renewal", () => {
    const profile = { available: true, cloudServices: [{ name: "Xero", mfa: "admins" }], certificateExpiresOn: null };
    const serve = (over: unknown = ok(profile), put: unknown = ok({ saved: true })) =>
      fetchMock.mockImplementation(async (url: string, init?: RequestInit) => (url === "/api/account/ce-profile" ? (init?.method === "PUT" ? put : over) : ok({ available: true, answers: [{ questionKey: "user-access.mfa", answer: "yes" }] })));
    const saved = () => fetchMock.mock.calls.filter((c) => c[0] === "/api/account/ce-profile" && c[1]?.method === "PUT").map((c) => JSON.parse(c[1].body));

    it("says what would fail the whole assessment, until it's turned on for everyone", async () => {
      serve();
      render(<CeAssessment token="tok" />);
      expect(await screen.findByText("This would fail the whole assessment by itself:")).toBeInTheDocument();
      expect(screen.getByText("MFA isn't on for everyone who uses Xero.")).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText("MFA on Xero"), { target: { value: "everyone" } });
      await waitFor(() => expect(screen.queryByText("This would fail the whole assessment by itself:")).toBeNull());
      expect(saved()).toEqual([{ cloudServices: [{ name: "Xero", mfa: "everyone" }] }]);
    });

    it("adds and removes services, and refuses one that's already there", async () => {
      serve();
      render(<CeAssessment token="tok" />);
      fireEvent.change(await screen.findByLabelText("Service"), { target: { value: "xero" } });
      fireEvent.click(screen.getByRole("button", { name: "Add service" }));
      expect(await screen.findByText("xero is already on the list.")).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText("Service"), { target: { value: " Slack " } });
      fireEvent.click(screen.getByRole("button", { name: "Add service" }));
      fireEvent.click(await screen.findByRole("button", { name: "Remove Xero" }));
      await waitFor(() => expect(screen.queryByLabelText("MFA on Xero")).toBeNull());
      expect(saved()).toEqual([{ cloudServices: [{ name: "Xero", mfa: "admins" }, { name: "Slack", mfa: "everyone" }] }, { cloudServices: [{ name: "Slack", mfa: "everyone" }] }]);
    });

    it("saves and clears the renewal date", async () => {
      serve();
      render(<CeAssessment token="tok" />);
      fireEvent.change(await screen.findByLabelText("Runs out on"), { target: { value: "2099-09-01" } });
      fireEvent.click(screen.getByRole("button", { name: "Save date" }));
      expect(await screen.findByText(/^Runs out on 1 September 2099, in \d+ days\.$/)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Clear" }));
      await waitFor(() => expect(screen.queryByText(/^Runs out on 1 September/)).toBeNull());
      expect(saved()).toEqual([{ certificateExpiresOn: "2099-09-01" }, { certificateExpiresOn: null }]);
    });

    it("keeps the list as it was when a change can't be saved", async () => {
      serve(ok(profile), { ok: false, status: 500, json: async () => ({}) });
      render(<CeAssessment token="tok" />);
      fireEvent.change(await screen.findByLabelText("MFA on Xero"), { target: { value: "everyone" } });
      expect(await screen.findByText(/^Couldn't save that/)).toBeInTheDocument();
      expect(screen.getByLabelText("MFA on Xero")).toHaveValue("admins");
    });

    it("says so when they can't be read, and leaves them out before the migration", async () => {
      serve({ ok: false, status: 500, json: async () => ({}) });
      const failed = render(<CeAssessment token="tok" />);
      expect(await screen.findByText(/couldn't read your cloud services/)).toBeInTheDocument();
      failed.unmount();
      serve(ok({ available: false, cloudServices: [], certificateExpiresOn: null }));
      render(<CeAssessment token="tok" />);
      await screen.findByText("Combined readiness");
      expect(screen.queryByText("Your cloud services")).toBeNull();
    });
  });

  it("saves an answer via PUT when a choice is clicked", async () => {
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getByText("Combined readiness")).toBeInTheDocument());

    const firstPrompt = CE_QUESTIONS[0].prompt;
    const group = screen.getByRole("group", { name: firstPrompt });
    fireEvent.click(group.querySelector("button")!); // "Yes"

    await waitFor(() => {
      const put = fetchMock.mock.calls.find((c) => c[1]?.method === "PUT");
      expect(put).toBeTruthy();
      const body = JSON.parse(put![1].body);
      expect(body.answers).toContainEqual(expect.objectContaining({ questionKey: CE_QUESTIONS[0].key, answer: "yes" }));
    });
  });

  it("reflects a loaded answer as pressed", async () => {
    fetchMock.mockResolvedValue(ok({ available: true, answers: [{ questionKey: CE_QUESTIONS[0].key, answer: "no" }] }));
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getByText("Combined readiness")).toBeInTheDocument());
    const group = screen.getByRole("group", { name: CE_QUESTIONS[0].prompt });
    const noButton = [...group.querySelectorAll("button")].find((b) => b.textContent === "No")!;
    expect(noButton.getAttribute("aria-pressed")).toBe("true");
  });

  it("folds the latest scan's findings into the control evidence", async () => {
    scanState.findings = [
      { severity: "critical", title: "No HTTPS", detail: "", checkId: "tls.no-https" },
    ];
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getByText("Combined readiness")).toBeInTheDocument());
    // Secure configuration carries a scan status once findings are present.
    expect(screen.getAllByText(/Scan evidence for this control/).length).toBeGreaterThan(0);
  });

  it("says when saved answers can't be loaded", async () => {
    fetchMock.mockImplementation(async (url: string) => (url === "/api/account/ce-assessment" ? { ok: false, status: 500, json: async () => ({}) } : ok({})));
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText("Could not load your saved answers.")).toBeInTheDocument();
  });

  it("says when an answer couldn't be saved", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "PUT") return { ok: false, status: 500, json: async () => ({}) };
      return ok({ available: true, answers: [] });
    });
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getByText("Combined readiness")).toBeInTheDocument());
    const group = screen.getByRole("group", { name: CE_QUESTIONS[0].prompt });
    fireEvent.click(group.querySelector("button")!);
    expect(await screen.findByText(/Couldn.t save your last answer/)).toBeInTheDocument();
  });

  it("adds Kit Watch's patch evidence to security update management", async () => {
    scanState.findings = [];
    fetchMock.mockImplementation(async (url: string) =>
      url === "/api/kit-watch"
        ? ok({ enabled: true, evidence: { itemsTracked: 2, itemsChecked: 2, itemsNeedingDetail: 0, openAlerts: 0, overdueAlerts: 1, patchedInWindow: 0, patchedLate: 0, medianDaysToPatch: null, unsupportedItems: 0, approachingItems: 0 } })
        : ok({ available: true, answers: [] })
    );
    render(<CeAssessment token="tok" />);
    expect(await screen.findByText(/Scan: 1 actively exploited flaw on your office kit open for more than 14 days/)).toBeInTheDocument();
  });

  it("leaves Kit Watch out when it isn't available", async () => {
    scanState.findings = [];
    fetchMock.mockImplementation(async (url: string) => {
      if (url === "/api/kit-watch") return { ok: false, status: 403, json: async () => ({}) };
      return ok({ available: true, answers: [] });
    });
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getByText("Combined readiness")).toBeInTheDocument());
    expect(screen.queryByText(/office kit/)).toBeNull();

    fetchMock.mockImplementation(async (url: string) => {
      if (url === "/api/kit-watch") throw new Error("offline");
      return ok({ available: true, answers: [] });
    });
    render(<CeAssessment token="tok" />);
    await waitFor(() => expect(screen.getAllByText("Combined readiness").length).toBe(2));
    expect(screen.queryByText(/office kit/)).toBeNull();
  });
});
