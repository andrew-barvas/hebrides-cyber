// The fingerprint of a finding's evidence (migration 120): the same text always
// gives the same one, so a later change shows.
type Props = { sha256?: string | null; shownSha256?: string | null; changedAt?: string | null };

export default function EvidenceFingerprint({ sha256, shownSha256, changedAt }: Props) {
  if (!sha256) return null;
  return (
    <div className="mt-2 text-xs text-cybermuted">
      <p>
        Evidence fingerprint (SHA-256): <code className="break-all">{sha256}</code>
      </p>
      {changedAt && (
        <p className="mt-1 text-warning">
          Changed on {changedAt.slice(0, 10)}, after it was first shared{shownSha256 && shownSha256 !== sha256 ? <>. It was <code className="break-all">{shownSha256}</code></> : ""}.
        </p>
      )}
    </div>
  );
}
