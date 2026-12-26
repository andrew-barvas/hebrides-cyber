import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", () => ({ apiFetch }));
import EncryptionKeysCard from "./EncryptionKeysCard";

describe("EncryptionKeysCard", () => {
  beforeEach(() => {
    apiFetch.mockReset();
  });

  it("shows the code of each key", async () => {
    apiFetch.mockResolvedValue({ current: "0123abcd", second: null, secondState: "none" });
    render(<EncryptionKeysCard token="t" />);
    expect(await screen.findByText("0123abcd")).toBeTruthy();
    expect(screen.getByText("None")).toBeTruthy();
  });

  it("says when a key is missing or mistyped, or couldn't be read", async () => {
    apiFetch.mockResolvedValue({ current: null, second: null, secondState: "invalid" });
    const view = render(<EncryptionKeysCard token="t" />);
    expect(await screen.findByText("Not set, or not a valid key")).toBeTruthy();
    expect(screen.getByText(/or the same as the current one/)).toBeTruthy();
    view.unmount();
    apiFetch.mockRejectedValue(new Error("Request failed"));
    render(<EncryptionKeysCard token="t" />);
    expect(await screen.findByText("Request failed")).toBeTruthy();
  });
});
