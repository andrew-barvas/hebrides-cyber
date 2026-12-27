import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { BURP, CSV, NESSUS, SARIF } from "@/lib/toolImport/fixtures";
import ImportResults from "./ImportResults";

const act = vi.fn();
// The readers load when a file is chosen. Loading them first keeps that out of each test's time.
beforeAll(async () => {
  await Promise.all([import("@/lib/toolImport/read"), import("@/lib/toolImport/plan")]);
}, 30_000);
beforeEach(() => {
  act.mockReset().mockResolvedValue(true);
});

const listed = [{ host: "portal.example.com", check_id: "import:nessus:104743", title: "T" }];
const show = (props: object = {}) => render(<ImportResults hosts={["portal.example.com"]} listed={[]} disabled={false} act={act} {...props} />);
const choose = (text: string) => fireEvent.change(screen.getByLabelText(/Results file/), { target: { files: [new File([text], "r.xml", { type: "text/xml" })] } });

describe("ImportResults", () => {
  it("previews first, then sends only the ticked findings and never the file", async () => {
    show();
    choose(NESSUS);
    expect(await screen.findByText(/TLS Version 1.0/)).toBeInTheDocument();
    expect(act).not.toHaveBeenCalled();
    expect(screen.getByText(/1 left out.*other\.example\.net \(1\)/)).toBeInTheDocument();
    expect(screen.getByText(/1 couldn't be read/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add 1 as a draft" }));
    await waitFor(() => expect(act).toHaveBeenCalledTimes(1));
    const [action, body, done] = act.mock.calls[0];
    expect(action).toBe("import_results");
    expect(body.items).toHaveLength(1);
    expect(Object.keys(body.items[0]).sort()).toEqual(["checkId", "cvssVector", "evidence", "host", "remediation", "severity", "title"]);
    expect(done({ added: 1, alreadyListed: 2, notInScope: 0, leftOut: 3 })).toBe("1 finding brought in as drafts. 2 were already listed. 3 more didn't fit: imports stop at 400, so there is room to add by hand.");
    await waitFor(() => expect(screen.queryByText(/TLS Version 1.0/)).toBeNull());
  });

  it("lets one be ticked or unticked", async () => {
    show();
    choose(NESSUS);
    fireEvent.click(await screen.findByRole("checkbox", { name: /TLS Version 1.0/ }));
    expect(screen.getByRole("button", { name: "Add 0 as drafts" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: /Nessus Scan Information/ }));
    expect(screen.getByRole("button", { name: "Add 1 as a draft" })).toBeEnabled();
  });

  it("can't tick one that is already listed", async () => {
    show({ listed });
    choose(NESSUS);
    expect(await screen.findByRole("checkbox", { name: /TLS Version 1.0/ })).toBeDisabled();
    expect(screen.getByText(/Already listed/)).toBeInTheDocument();
  });

  it("starts a very long list with only the worst 400 ticked", async () => {
    const item = (n: number) => `<ReportItem port="0" severity="${n === 600 ? 4 : 1}" pluginID="${n}" pluginName="Problem ${n}"/>`;
    show();
    choose(`<NessusClientData_v2><Report><ReportHost name="portal.example.com">${Array.from({ length: 601 }, (_, n) => item(n)).join("")}</ReportHost></Report></NessusClientData_v2>`);
    expect(await screen.findByRole("button", { name: "Add 400 as drafts" })).toBeEnabled();
    expect(screen.getAllByRole("checkbox")).toHaveLength(500);
    expect(screen.getAllByRole("checkbox")[0]).toBeChecked();
    expect(screen.getByText(/\[critical\] Problem 600/)).toBeInTheDocument();
    expect(screen.getByText(/101 more, the least severe, aren't shown/)).toBeInTheDocument();
  }, 20_000); // Finding 500 checkboxes by role is slow on a busy machine.

  it("says how many the tool had marked as false positives", async () => {
    show();
    choose(BURP);
    expect(await screen.findByText(/1 marked a false positive in Burp Suite/)).toBeInTheDocument();
  });

  it("says plainly why a file wasn't read, and when nothing in it applies", async () => {
    show();
    choose("hello");
    expect(await screen.findByText(/isn't a results file we can read/)).toBeInTheDocument();
    choose('{"site":[]}');
    expect(await screen.findByText(/Nothing in that file is about a system in scope/)).toBeInTheDocument();
  });

  it("asks which system results without one are about, and never picks for the analyst", async () => {
    show({ hosts: ["portal.example.com", "shop.example.com"] });
    choose(JSON.stringify(SARIF));
    const pick = await screen.findByLabelText(/3 results don't say which system they are about/);
    expect(pick).toHaveValue("");
    expect(screen.queryByText(/About js\/sql/)).toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: /No policy is set/ }));
    fireEvent.change(pick, { target: { value: "shop.example.com" } });
    expect(await screen.findByRole("checkbox", { name: /About js\/sql · shop\.example\.com/ })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /No policy is set/ })).not.toBeChecked(); // A choice already made stays.
    fireEvent.click(screen.getByRole("button", { name: "Add 2 as drafts" }));
    await waitFor(() => expect(act).toHaveBeenCalled());
    const { items } = act.mock.calls[0][1];
    expect(items.map((i: { host: string }) => i.host)).toEqual(["shop.example.com", "shop.example.com"]);
    expect(JSON.stringify(items)).not.toMatch(/RAW-|SNIPPET/);
  });

  it("asks even when only one system is in scope", async () => {
    show();
    choose(JSON.stringify({ version: "2.1.0", runs: [{ results: [{ ruleId: "a", message: { text: "Only in a file" } }] }] }));
    expect(await screen.findByLabelText(/1 result doesn't say which system it is about/)).toHaveValue("");
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByText(/Nothing in that file/)).toBeNull();
  });

  it("shows what the reader had to say about the file", async () => {
    show();
    choose(CSV);
    expect(await screen.findByText(/Rows that couldn't be read: 3/)).toBeInTheDocument();
    expect(screen.getByText(/1 couldn't be read.*Check it in the file/)).toBeInTheDocument();
  });

  it("offers an empty template", async () => {
    const saved: Blob[] = [];
    Object.assign(URL, { createObjectURL: vi.fn((b: Blob) => (saved.push(b), "blob:x")), revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    show();
    fireEvent.click(screen.getByRole("button", { name: "Download the empty template" }));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    expect((click.mock.contexts[0] as HTMLAnchorElement).download).toBe("findings-template.csv");
    expect(saved[0].type).toContain("text/csv");
    expect(saved[0].size).toBeGreaterThan(50);
    click.mockRestore();
  });

  it("keeps the preview when adding fails", async () => {
    act.mockResolvedValue(false);
    show();
    choose(NESSUS);
    fireEvent.click(await screen.findByRole("button", { name: "Add 1 as a draft" }));
    await waitFor(() => expect(act).toHaveBeenCalled());
    expect(screen.getByText(/TLS Version 1.0/)).toBeInTheDocument();
  });
});
