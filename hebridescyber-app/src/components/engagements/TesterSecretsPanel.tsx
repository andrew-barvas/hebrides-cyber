"use client";

// An engagement's passwords and keys, for a tester assigned to it. They can always
// add one they found. Opening one needs an admin's permission and open testing,
// which the server checks each time.
import { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/app/admin/_shared";
import { FoundSecretForm } from "@/components/engagements/FoundSecretForm";
import { SecretList, type OpenedSecret } from "@/components/engagements/SecretList";
import { Alert } from "@/components/ui/alert";
import { CardTitle } from "@/components/ui/card";
import type { SecretEntry } from "@/lib/engagementHandling";

const ROUTE = "/api/admin/engagement-handling";
type Data = { secrets: SecretEntry[]; mayOpen: boolean };

export default function TesterSecretsPanel({ engagementId, hosts, token }: { engagementId: string; hosts: string[]; token: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [notice, setNotice] = useState<{ variant: "success" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await apiFetch<Data>(`${ROUTE}?engagementId=${engagementId}`, token));
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load the passwords: ${(e as Error).message}` });
    }
  }, [engagementId, token]);
  useEffect(() => {
    void load();
  }, [load]);

  async function send<T>(body: Record<string, unknown>, done?: string): Promise<T | null> {
    setBusy(true);
    setNotice(null);
    try {
      const r = await apiFetch<T>(ROUTE, token, { method: "POST", body: JSON.stringify({ engagementId, ...body }) });
      if (done) {
        setNotice({ variant: "success", text: done });
        await load();
      }
      return r;
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
      return null;
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Passwords and keys</CardTitle>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      {data && (
        <>
          <p className="text-sm text-cybermuted">
            Never put one in a finding or a note. The customer can open any you save here.{" "}
            {data.mayOpen ? "Each time you open one, it's recorded." : "You can't open these: an admin has to allow it, and testing has to be open."}
          </p>
          <SecretList secrets={data.secrets} busy={busy} canOpen={() => data.mayOpen} onOpen={(id) => send<OpenedSecret>({ action: "open", secretId: id })} />
          <FoundSecretForm hosts={hosts} busy={busy} onSave={async (s) => (await send({ action: "add", ...s }, "Saved, encrypted. The customer can open it to change it.")) !== null} />
        </>
      )}
    </section>
  );
}
