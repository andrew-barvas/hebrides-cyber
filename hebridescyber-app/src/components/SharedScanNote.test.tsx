import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { scanActions } from "@/lib/scanRights";
import { SharedScanNote } from "./SharedScanNote";

const shared = (role: string, ticketing = false, ownerEmail: string | null = "boss@x.test") => <SharedScanNote state={{ kind: "shared", rights: { role, ownerEmail, ticketing, actions: scanActions(role) } }} />;

it("says whose it is and what this role may do", () => {
  const { rerender, container } = render(shared("developer", true));
  expect(container).toHaveTextContent("This scan belongs to boss@x.test. Your role on their team (developer) lets you read it, scan the site again, recheck a finding, mark findings and raise tickets.");
  rerender(shared("developer"));
  expect(container).toHaveTextContent("recheck a finding and mark findings.");
  rerender(shared("auditor", true, null));
  expect(container).toHaveTextContent("belongs to another account. Your role on their team (auditor) lets you read it. Exports");
});

it("is silent on your own scan and while it's finding out, and says when it couldn't", () => {
  const { rerender, container } = render(<SharedScanNote state={{ kind: "own" }} />);
  expect(container).toBeEmptyDOMElement();
  rerender(<SharedScanNote state={{ kind: "loading" }} />);
  expect(container).toBeEmptyDOMElement();
  rerender(<SharedScanNote state={{ kind: "unknown" }} />);
  expect(screen.getByText(/couldn't check what your role allows/)).toBeInTheDocument();
});
