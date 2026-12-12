import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { campaignTrend, recommendations, summariseCampaign } from "@/lib/phishing/results";
import type { CampaignResults } from "@/lib/phishing/campaignStore";
import { CampaignResultsView } from "./CampaignResultsView";
import { LessonView } from "./LessonView";
import { EMPTY_FIELDS, fieldsFromTemplate, TemplateEditor, type EditorTemplate } from "./TemplateEditor";

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn(async () => ({ ok: true, status: 204 }) as Response);
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});
const posted = () => fetchMock.mock.calls.map((c) => JSON.parse(String((c[1] as RequestInit).body)) as Record<string, unknown>);

const lesson = { kind: "lesson" as const, preview: false, intro: "That was a practice email.", clues: ["The sender's address was unusual"], landing: "lesson" as const, reported: false, companyName: "Acme Ltd" };

describe("LessonView", () => {
  it("posts one load and shows the clues supportively", async () => {
    render(<LessonView token="r.tok" page={lesson} />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(posted()[0]).toEqual({ token: "r.tok", event: "loaded", webdriver: false });
    expect(screen.getByText("This was a practice phishing email")).toBeTruthy();
    expect(screen.getByText("The sender's address was unusual")).toBeTruthy();
    expect(screen.getByText(/Acme Ltd runs these practice emails/)).toBeTruthy();
    expect(document.body.textContent?.toLowerCase()).not.toMatch(/you failed/);
  });

  it("records nothing for a preview and thanks someone who reported", () => {
    render(<LessonView token="t.tok" page={{ ...lesson, preview: true, reported: true, companyName: null }} />);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText("Well spotted")).toBeTruthy();
    expect(screen.getByText(/Preview: nothing is recorded/)).toBeTruthy();
    expect(screen.getByText(/Your organisation runs/)).toBeTruthy();
  });

  it("never sends what was typed into the sign-in box", async () => {
    render(<LessonView token="r.tok" page={{ ...lesson, landing: "form" }} />);
    const inputs = Array.from(document.querySelectorAll("input"));
    expect(inputs).toHaveLength(2);
    for (const i of inputs) {
      expect(i.getAttribute("name")).toBeNull();
      expect(i.getAttribute("type")).toBe("text");
      expect(i.getAttribute("autocomplete")).toBe("off");
    }
    fireEvent.change(inputs[0], { target: { value: "ann@acme.example" } });
    fireEvent.change(inputs[1], { target: { value: "hunter2" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(posted()[1]).toEqual({ token: "r.tok", event: "submitted", webdriver: false });
    expect(JSON.stringify(fetchMock.mock.calls)).not.toMatch(/hunter2|ann@acme/);
    expect(screen.getByText(/cleared straight away/)).toBeTruthy();
  });

  it("explains an expired link without posting", () => {
    render(<LessonView token="bad" page={{ kind: "invalid" }} />);
    expect(screen.getByText("This link has expired")).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("TemplateEditor", () => {
  const tpl = (over: Partial<EditorTemplate> = {}): EditorTemplate => ({ id: "t1", status: "draft", version: 2, check_results: { blocking: [], notes: ["A note"], passed: true }, ...over });

  it("creates a draft from the fields as typed", () => {
    const onSave = vi.fn();
    render(<TemplateEditor initial={EMPTY_FIELDS} template={null} previewHtml={null} busy={false} onSave={onSave} />);
    fireEvent.change(screen.getByLabelText("Template name"), { target: { value: "Parcel" } });
    fireEvent.change(screen.getByLabelText("Sender address"), { target: { value: "Delivery" } });
    fireEvent.click(screen.getByRole("button", { name: "Add a clue" }));
    fireEvent.change(screen.getByLabelText("Clue 1"), { target: { value: "Unexpected parcel" } });
    fireEvent.change(screen.getByLabelText("Add a suggested clue"), { target: { selectedIndex: 1 } });
    fireEvent.change(screen.getByLabelText("Difficulty"), { target: { value: "hard" } });
    fireEvent.change(screen.getByLabelText("After the click"), { target: { value: "form" } });
    fireEvent.click(screen.getByRole("button", { name: "Create draft" }));
    const saved = onSave.mock.calls[0][0];
    expect(saved).toMatchObject({ name: "Parcel", senderLocalPart: "delivery", difficulty: "hard", landing: "form" });
    expect(saved.lessonClues).toHaveLength(2);
    expect(screen.queryByRole("button", { name: /Send a test/ })).toBeNull();
  });

  it("shows what blocks approval and disables approving", () => {
    const onApprove = vi.fn();
    render(<TemplateEditor initial={EMPTY_FIELDS} template={tpl({ check_results: { blocking: ["Add a lesson"], passed: false } })} previewHtml="<p>Hi Alex</p>" busy={false} onSave={vi.fn()} onApprove={onApprove} onTest={vi.fn()} onRetire={vi.fn()} />);
    expect(screen.getByText("Add a lesson")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Approve" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByLabelText("Preview").textContent).toContain("Hi Alex");
  });

  it("offers test, approve and retire once checks pass, and removes clues", () => {
    const onTest = vi.fn();
    const onApprove = vi.fn();
    const onRetire = vi.fn();
    const onSave = vi.fn();
    render(<TemplateEditor initial={{ ...EMPTY_FIELDS, lessonClues: ["a", "b"] }} template={tpl({ sole_approver: true })} previewHtml={null} busy={false} onSave={onSave} onApprove={onApprove} onTest={onTest} onRetire={onRetire} approveLabel="Approve after review" />);
    expect(screen.getByText("Every check passed")).toBeTruthy();
    expect(screen.getByText("A note")).toBeTruthy();
    expect(screen.getByText(/only possible approver/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Send a test to myself" }));
    fireEvent.click(screen.getByRole("button", { name: "Approve after review" }));
    fireEvent.click(screen.getByRole("button", { name: "Retire" }));
    fireEvent.click(screen.getAllByRole("button", { name: "Remove" })[0]);
    fireEvent.click(screen.getByRole("button", { name: "Save and check" }));
    expect(onTest).toHaveBeenCalled();
    expect(onApprove).toHaveBeenCalled();
    expect(onRetire).toHaveBeenCalled();
    expect(onSave.mock.calls[0][0].lessonClues).toEqual(["b"]);
  });

  it("saves an approved template as a new version", () => {
    render(<TemplateEditor initial={EMPTY_FIELDS} template={tpl({ status: "approved" })} previewHtml={null} busy={false} onSave={vi.fn()} onApprove={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Save as a new version" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(fieldsFromTemplate({ name: "n", subject: "s", sender_name: "x", sender_local_part: "y", body_html: "b", lesson_clues: ["c"], difficulty: "easy", landing: "lesson" })).toEqual({ name: "n", subject: "s", senderName: "x", senderLocalPart: "y", bodyHtml: "b", lessonClues: ["c"], difficulty: "easy", landing: "lesson" });
  });
});

describe("CampaignResultsView", () => {
  const recipients = Array.from({ length: 6 }, (_, i) => ({ id: `r${i}`, department: i < 5 ? "Sales" : "Legal", delivery_status: "sent" }));
  const events = [{ recipient_id: "r0", type: "reported" as const }, { recipient_id: "r1", type: "clicked" as const }, { recipient_id: "r1", type: "reported" as const }, { recipient_id: "r2", type: "scanned" as const }];
  const summary = summariseCampaign(recipients, events);
  const results = (over: Partial<CampaignResults> = {}): CampaignResults => ({
    summary,
    previous: { id: "p", name: "November", summary: { reportRate: 10, clickRate: 10 } },
    trend: campaignTrend(summary, { reportRate: 10, clickRate: 10 }),
    recommendations: recommendations(summary),
    people: [
      { id: "r0", email: "ann@acme.example", name: "Ann Lee", department: "Sales", delivery_status: "sent", sent_at: null, events: ["reported"] },
      { id: "r3", email: "bob@acme.example", name: null, department: "Sales", delivery_status: "sent", sent_at: null, events: [] },
    ],
    ...over,
  });

  it("leads with reporting, hides small departments and lets the engineer mark a report", () => {
    const onMark = vi.fn();
    render(<CampaignResultsView results={results()} onMarkReported={onMark} />);
    expect(screen.getByText(/reported it \(2\)/)).toBeTruthy();
    expect(screen.getAllByText(/vs November/)).toHaveLength(2);
    expect(screen.getByText(/1 smaller department not shown/)).toBeTruthy();
    expect(screen.getByText(/opened only by a mail filter/)).toBeTruthy();
    expect(screen.getByText(/reported it anyway/)).toBeTruthy();
    expect(screen.getByText("Nothing yet")).toBeTruthy();
    const marks = screen.getAllByRole("button", { name: "Mark reported" });
    expect(marks).toHaveLength(1);
    fireEvent.click(marks[0]);
    expect(onMark).toHaveBeenCalledWith("r3");
  });

  it("shows no per-person table without people", () => {
    render(<CampaignResultsView results={results({ people: [], previous: null })} />);
    expect(screen.queryByText(/Each person/)).toBeNull();
    expect(screen.queryByText(/vs November/)).toBeNull();
  });
});
