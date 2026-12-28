import type { AccountAccess } from "@/lib/useAccountRights";

/** On a page showing a team's scan: whose it is, and why some buttons aren't there. */
export function SharedAccountNote({ access }: { access: AccountAccess }) {
  if (access.state === "own" || access.state === "loading") return null;
  if (access.state === "unknown") {
    return (
      <p role="status" className="no-print text-sm text-warning">
        We couldn&apos;t check what you can do with this team&apos;s scan, so its buttons are hidden. Reload the page to try again.
      </p>
    );
  }
  return (
    <p className="no-print text-sm text-cybermuted">
      Shared with you by {access.ownerEmail ?? "a team you're on"}.{" "}
      {access.can.rescan
        ? "You can rescan it and work on its findings. Exports, share links and site settings are for the account's owner."
        : "You can read it. Changing anything is for the account's owner and the team's admins and developers."}
    </p>
  );
}
