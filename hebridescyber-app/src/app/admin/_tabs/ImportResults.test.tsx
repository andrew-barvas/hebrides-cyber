import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { BURP, NESSUS } from "@/lib/toolImport/fixtures";
import ImportResults from "./ImportResults";

const act = vi.fn();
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
  });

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

  it("keeps the preview when adding fails", async () => {
    act.mockResolvedValue(false);
    show();
    choose(NESSUS);
    fireEvent.click(await screen.findByRole("button", { name: "Add 1 as a draft" }));
    await waitFor(() => expect(act).toHaveBeenCalled());
    expect(screen.getByText(/TLS Version 1.0/)).toBeInTheDocument();
  });
});
