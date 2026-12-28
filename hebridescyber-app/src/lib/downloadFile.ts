// Downloads a file from one of our own routes with the signed-in session. A
// download, not a new tab: a slow render can outlast the click, and a browser
// then blocks window.open as a pop-up. False when the route refused or failed.
export async function downloadFile(url: string, accessToken: string, fallbackName: string): Promise<boolean> {
  const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
  if (!r?.ok) return false;
  const name = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? fallbackName;
  const blobUrl = URL.createObjectURL(await r.blob());
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
  return true;
}
