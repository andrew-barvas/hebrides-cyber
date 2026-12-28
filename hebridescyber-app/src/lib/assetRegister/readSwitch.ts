// Which products read the asset register instead of their own older list
// (docs/ASSET-REGISTER.md 6.6). ONE_ASSET_LIST names them, comma separated:
// "threat_watch", "estate_map". Empty means none, and taking a name out is the
// way back: the older lists are still written.
export const REGISTER_READERS = ["threat_watch", "estate_map"] as const;
export type RegisterReader = (typeof REGISTER_READERS)[number];

export function readsRegister(reader: RegisterReader, env: Record<string, string | undefined> = process.env): boolean {
  return (env.ONE_ASSET_LIST ?? "").split(",").some((name) => name.trim() === reader);
}
