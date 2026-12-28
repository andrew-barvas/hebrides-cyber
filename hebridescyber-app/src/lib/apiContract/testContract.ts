// Test helper: does a real API response match the published contract? Used by
// the route tests under src/__tests__/api/v1.
import { expect } from "vitest";
import { z } from "zod";

type Node = { type?: string; properties?: Record<string, Node>; items?: Node; anyOf?: Node[] };

/** Fields in `value` that the schema doesn't name, as paths. */
export function undocumentedFields(schema: z.ZodType, value: unknown): string[] {
  const walk = (node: Node, v: unknown, path: string): string[] => {
    if (v === null || typeof v !== "object") return [];
    if (node.anyOf) return walk(node.anyOf.find((n) => n.type !== "null") ?? {}, v, path);
    if (Array.isArray(v)) return node.items ? v.flatMap((item, i) => walk(node.items!, item, `${path}[${i}]`)) : [];
    if (!node.properties) return []; // an open object: described in words only
    return Object.entries(v).flatMap(([key, child]) => {
      const at = path ? `${path}.${key}` : key;
      if (child === undefined) return [];
      const known = node.properties![key];
      return known ? walk(known, child, at) : [at];
    });
  };
  return walk(z.toJSONSchema(schema) as Node, value, "");
}

export function expectContract(schema: z.ZodType, value: unknown): void {
  // As it goes over the wire: undefined fields are dropped.
  const sent = JSON.parse(JSON.stringify(value));
  const parsed = schema.safeParse(sent);
  expect(parsed.success ? null : z.prettifyError(parsed.error)).toBeNull();
  expect(undocumentedFields(schema, sent)).toEqual([]);
}
