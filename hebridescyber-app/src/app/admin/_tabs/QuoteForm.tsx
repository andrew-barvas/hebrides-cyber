"use client";

// Pricing one customer's request for a test, on the admin Engagements tab. The
// price is typed each time: there is no price list in the code.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { MAX_VALID_DAYS, USUAL_VALID_DAYS, VAT_KINDS, VAT_LABEL, dayAfter, hasRunOut, priceText, readPounds, type Quote, type Vat } from "@/lib/engagementQuoteRules";

const SELECT = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";
const PROFILES: Record<Quote["scan_profile"], string> = { exposure: "Exposure (default)", safe: "Passive only", offensive: "Active testing" };

type Props = { requestId: string; systems: string[]; last: Quote | null; busy: boolean; answer: (body: { action: string; requestId: string; [key: string]: unknown }) => Promise<void> };

export function QuoteStatus({ quote }: { quote: Quote }) {
  const text = {
    sent: hasRunOut(quote) ? `Ran out on ${quote.valid_until} with no answer` : `Waiting for their answer, until ${quote.valid_until}`,
    accepted: `Accepted by ${quote.accepted_name}`,
    declined: `Turned down${quote.decline_reason ? `: ${quote.decline_reason}` : ", with no reason given"}`,
    withdrawn: "Taken back",
  }[quote.status];
  return (
    <p className="whitespace-pre-wrap break-words">
      <b>Quote {quote.reference}:</b> {priceText(quote)}. {text}.
    </p>
  );
}

/** Starts from the last quote, so a change is a change and not a fresh start. */
export default function QuoteForm({ requestId, systems, last, busy, answer }: Props) {
  const [form, setForm] = useState({
    reference: last?.reference ?? "",
    systems: (last?.systems ?? systems).join("\n"),
    includes: last?.includes ?? "",
    days: last ? String(last.days) : "",
    price: last ? String(last.price_pence / 100) : "",
    vat: (last?.vat ?? "") as Vat | "",
    scanProfile: last?.scan_profile ?? "exposure",
    validUntil: dayAfter(USUAL_VALID_DAYS),
  });
  const field = (key: keyof typeof form) => ({ id: `quote-${key}-${requestId}`, value: form[key], onChange: (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value }) });
  const label = (key: keyof typeof form, text: string) => <Label htmlFor={`quote-${key}-${requestId}`}>{text}</Label>;
  const pricePence = readPounds(form.price);
  const days = Number(form.days);
  const list = form.systems.split(/[\s,;]+/).filter(Boolean);
  const ready = form.reference.trim() && list.length > 0 && form.includes.trim() && days > 0 && pricePence !== null && pricePence > 0 && form.vat && form.validUntil;
  return (
    <form
      className="grid w-full gap-3 rounded-md border border-cyberborder p-3 sm:grid-cols-2"
      onSubmit={(e) => {
        e.preventDefault();
        void answer({ requestId, action: "quote", reference: form.reference, scanProfile: form.scanProfile, systems: list, includes: form.includes, days, pricePence, vat: form.vat, validUntil: form.validUntil });
      }}
    >
      <div className="space-y-1">
        {label("reference", "Engagement reference")}
        <Input placeholder="ENG-2026-001" maxLength={200} {...field("reference")} />
      </div>
      <div className="space-y-1">
        {label("scanProfile", "Kind of test")}
        <select className={SELECT} {...field("scanProfile")}>
          {Object.entries(PROFILES).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        {label("price", "Price in pounds")}
        <Input inputMode="decimal" {...field("price")} />
      </div>
      <div className="space-y-1">
        {label("vat", "VAT")}
        <select className={SELECT} {...field("vat")}>
          <option value="">Choose</option>
          {VAT_KINDS.map((k) => (
            <option key={k} value={k}>
              {VAT_LABEL[k]}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        {label("days", "Days of work")}
        <Input type="number" min={0.5} max={100} step={0.5} {...field("days")} />
      </div>
      <div className="space-y-1">
        {label("validUntil", "Last day to accept")}
        <Input type="date" min={dayAfter(1)} max={dayAfter(MAX_VALID_DAYS)} {...field("validUntil")} />
      </div>
      <div className="space-y-1 sm:col-span-2">
        {label("systems", "Systems in the price, one on each line")}
        <Textarea {...field("systems")} />
      </div>
      <div className="space-y-1 sm:col-span-2">
        {label("includes", "What's included, in the customer's words")}
        <Textarea maxLength={2000} placeholder="For example: testing signed in as two customers, a written report, and one retest" {...field("includes")} />
      </div>
      <div className="space-y-2 sm:col-span-2">
        {pricePence !== null && pricePence > 0 && form.vat && <p className="text-sm">The customer will see: {priceText({ price_pence: pricePence, vat: form.vat })}</p>}
        <Button type="submit" disabled={busy || !ready}>
          {last?.status === "sent" ? "Replace the quote" : "Send the quote"}
        </Button>
      </div>
    </form>
  );
}
