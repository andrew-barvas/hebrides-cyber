"use client";

import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import AssetRegister from "@/components/assetRegister/AssetRegister";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";

// ?account=<owner id> opens a team's register (read-only unless you're an admin there).
// ?seen_by=<source> starts it filtered, as the Integrations page links to it.
function Register({ token }: { token: string | null }) {
  const params = useSearchParams();
  return <AssetRegister token={token} initialAccount={params?.get("account") ?? ""} initialSeenBy={params?.get("seen_by") ?? ""} />;
}

export default function AssetRegisterPage() {
  const { accessToken } = useAppSession();
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./assets --register"
        title="Asset register"
        description="One list of what your organisation runs: the websites we scan, the systems in your cloud accounts, the devices running our agent and your office kit. Set how much each matters and who looks after it."
      />
      <Suspense fallback={null}>
        <Register token={accessToken} />
      </Suspense>
    </div>
  );
}
