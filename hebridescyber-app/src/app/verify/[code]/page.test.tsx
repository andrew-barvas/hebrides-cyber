import { beforeEach, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { LetterDetails } from "@/lib/engagementLetters";

const { checkLetter } = vi.hoisted(() => ({ checkLetter: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/engagementLetters", async (original) => ({ ...(await original<typeof import("@/lib/engagementLetters")>()), checkLetter }));
import VerifyLetterPage, { metadata } from "./page";

const details: LetterDetails = { customer: "Acme Ltd", reference: "ENG-1", tested_from: "2026-12-01T00:00:00Z", tested_to: "2026-12-05T00:00:00Z", systems: null, system_count: 2, areas_tested: ["Sign-in"], areas_not_applicable: [], findings: null, unconfirmed: null, last_retest_at: null };
const show = async (answer: object) => {
  checkLetter.mockResolvedValue(answer);
  render(await VerifyLetterPage({ params: Promise.resolve({ code: "X" }) }));
};
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

it("shows what the letter says, its limits, and any reason to be careful", async () => {
  await show({ ok: true, data: { status: "issued", code: "ABCDE", issuedAt: "2026-12-21T00:00:00Z", details, old: true, newerIssuedAt: "2026-12-22T00:00:00Z" } });
  expect(screen.getByText("Acme Ltd")).toBeInTheDocument();
  expect(screen.getByText(/doesn't say how many problems were found/)).toBeInTheDocument();
  expect(screen.getByText(/isn't a certificate/)).toBeInTheDocument();
  expect(screen.getByText(/A newer letter/)).toBeInTheDocument();
  expect(screen.getByText(/more than a year ago/)).toBeInTheDocument();
});

it("tells unknown, withdrawn and couldn't-check apart", async () => {
  await show({ ok: true, data: { status: "unknown" } });
  expect(screen.getByText(/We have no letter with this code/)).toBeInTheDocument();
  await show({ ok: true, data: { status: "withdrawn", withdrawnAt: "2026-12-22T00:00:00Z" } });
  expect(screen.getByText(/withdrawn on 22 December 2026/)).toBeInTheDocument();
  await show({ ok: false, error: { message: "down" } });
  expect(screen.getByRole("alert")).toHaveTextContent(/doesn't mean it isn't genuine/);
});

it("stays out of search engines and sends no referrer", () => {
  expect(metadata).toMatchObject({ robots: { index: false }, referrer: "no-referrer" });
});
