"use client";

import { Suspense } from "react";
import { useParams, useSearchParams } from "next/navigation";
import AssetDetail from "@/components/assetRegister/AssetDetail";
import { useAppSession } from "@/components/app-shell/AppShell";

function Detail({ token }: { token: string | null }) {
  const id = useParams<{ id: string }>()?.id ?? "";
  const params = useSearchParams();
  return <AssetDetail token={token} id={id} account={params?.get("account") ?? ""} />;
}

export default function AssetDetailPage() {
  const { accessToken } = useAppSession();
  return (
    <Suspense fallback={null}>
      <Detail token={accessToken} />
    </Suspense>
  );
}
