import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import AiThreatsPage, { metadata } from "./page";

const SOURCE = "https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company";
const words = () => `${render(<AiThreatsPage />).container.textContent} ${metadata.description}`.replace(/\s+/g, " ");

it("says what the $25 paid for: a scan, not a break-in", () => {
  const text = words();
  expect(text).toMatch(/\$25.{0,40}average cost of one completed scan/i);
  expect(text).not.toMatch(/(?:hack|compromis|breach)\w*[^.]{0,40}\$25/i);
  expect(text).not.toMatch(/\$25[^.]{0,40}(?:hack|compromis|breach)/i);
});

it("doesn't say small businesses were the victims, and names large ones", () => {
  const text = words();
  expect(text).not.toMatch(/SMEs|retailers and small businesses|your business is a target/i);
  expect(text).toMatch(/Fortune 500/);
  expect(text).toMatch(/two of (?:them|the companies)/i);
});

it("credits and links the report it relies on, and dates it", () => {
  const text = words();
  expect(screen.getAllByRole("link", { name: /Gambit Security/ })[0]).toHaveAttribute("href", SOURCE);
  expect(text).toMatch(/22 September 2026/);
  expect(text).not.toMatch(/Unit 42|reportedly still active/);
});

it("says a scan doesn't find the kind of flaw used in the published example", () => {
  expect(words()).toMatch(/doesn't test for.{0,60}SQL injection/i);
});
