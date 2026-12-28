import { Alert } from "@/components/ui/alert";

/** What a panel says about its last load and its last change. */
export function PartStatus({ failed, error, notice }: { failed: boolean; error: string | null; notice: string }) {
  return (
    <>
      {failed && <p className="text-sm text-warning">This may be out of date: it couldn&apos;t be loaded again.</p>}
      {error && (
        <Alert variant="danger" role="alert">
          {error}
        </Alert>
      )}
      <p role="status" className={notice ? "text-sm text-cybertext" : "sr-only"}>
        {notice}
      </p>
    </>
  );
}
