"use client";

// Our quote for a test the customer asked about (migration 213), with what
// accepting it does and doesn't do beside the button.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { downloadFile } from "@/lib/downloadFile";
import { WHAT_ACCEPTING_MEANS, daysText, hasRunOut, priceText, type CustomerQuote } from "@/lib/engagementQuoteRules";

type Props = { quote: CustomerQuote; open: boolean; busy: boolean; accessToken: string; send: (body: object) => Promise<boolean> };

export default function QuoteCard({ quote, open, busy, accessToken, send }: Props) {
  const [answering, setAnswering] = useState<"accept" | "decline" | null>(null);
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const [pdfFailed, setPdfFailed] = useState(false);
  const ranOut = quote.status === "sent" && hasRunOut(quote);
  const canAnswer = open && quote.status === "sent" && !ranOut;
  const rows: Array<[string, string]> = [
    ["Price", priceText(quote)],
    ["Time", daysText(quote.days)],
    ["Systems", quote.systems.join(", ")],
    ["What's included", quote.includes],
    ["Reference", quote.reference],
  ];
  return (
    <section aria-label={`Quote ${quote.reference}`} className="mt-2 space-y-2 rounded-md border border-cyberborder p-3">
      <h3 className="font-medium">Our quote</h3>
      <dl className="space-y-1">
        {rows.map(([label, text]) => (
          <div key={label}>
            <dt className="text-cybermuted">{label}</dt>
            <dd className="whitespace-pre-wrap break-words">{text}</dd>
          </div>
        ))}
      </dl>
      {quote.status === "accepted" && (
        <p>
          Accepted by {quote.accepted_name} on {quote.answered_at?.slice(0, 10)}.
        </p>
      )}
      {quote.status === "declined" && <p>You turned this down on {quote.answered_at?.slice(0, 10)}.{open && " We can send you another, or you can cancel the request."}</p>}
      {open && ranOut && <p>This quote ran out on {quote.valid_until}. Email us if you&apos;d like a new one.</p>}
      {canAnswer && <p>You can accept it until the end of {quote.valid_until}.</p>}
      <div className="flex flex-wrap gap-2">
        {canAnswer && answering === null && (
          <>
            <Button size="sm" disabled={busy} onClick={() => setAnswering("accept")}>
              Accept this quote
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setAnswering("decline")}>
              Turn it down
            </Button>
          </>
        )}
        <Button size="sm" variant="ghost" onClick={async () => setPdfFailed(!(await downloadFile(`/api/engagement-requests?pdf=${quote.id}`, accessToken, "security-testing-quote.pdf")))}>
          Download as PDF
        </Button>
      </div>
      {pdfFailed && (
        <Alert variant="danger" role="alert">
          The PDF couldn&apos;t be made. Try again in a minute.
        </Alert>
      )}
      {canAnswer && answering === "accept" && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void send({ action: "accept_quote", quoteId: quote.id, name });
          }}
        >
          <p>{WHAT_ACCEPTING_MEANS}</p>
          <div className="space-y-1">
            <Label htmlFor={`quote-name-${quote.id}`}>Your full name</Label>
            <Input id={`quote-name-${quote.id}`} maxLength={200} autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" disabled={busy || !name.trim()}>
              Accept and book the test
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setAnswering(null)}>
              Not yet
            </Button>
          </div>
        </form>
      )}
      {canAnswer && answering === "decline" && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void send({ action: "decline_quote", quoteId: quote.id, reason });
          }}
        >
          <div className="space-y-1">
            <Label htmlFor={`quote-reason-${quote.id}`}>What would need to change? (optional)</Label>
            <Textarea id={`quote-reason-${quote.id}`} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" disabled={busy}>
              Turn down this quote
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setAnswering(null)}>
              Go back
            </Button>
          </div>
        </form>
      )}
    </section>
  );
}
