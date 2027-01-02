"use client";

import PlanUpsell from "@/components/PlanUpsell";
import SupplierRegister from "@/components/suppliers/SupplierRegister";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";

export default function SuppliersPage() {
  const { accessToken, plan } = useAppSession();

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./suppliers"
        title="Suppliers"
        description="Keep a register of the companies you rely on: what each can reach, how much you depend on them, the certificates they've given you and when you last reviewed them. We email you when a review is due or a certificate is running out, and use the register to draft your questionnaire answers."
      />
      {planIncludes(plan, "pro") ? <SupplierRegister token={accessToken} /> : <PlanUpsell plan={plan} />}
    </div>
  );
}
