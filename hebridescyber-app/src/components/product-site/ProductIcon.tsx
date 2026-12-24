import { Crosshair, Radar, ScanSearch, Telescope, type LucideIcon } from "lucide-react";
import type { ProductId } from "@/lib/products";

const ICONS: Record<ProductId, LucideIcon> = {
  scanner: ScanSearch,
  lookout: Telescope,
  "threat-watch": Radar,
  exploit: Crosshair,
};

/** A product's icon. Decorative: the product's name is always beside it. */
export function ProductIcon({ id, className }: { id: ProductId; className?: string }) {
  const Icon = ICONS[id];
  return <Icon className={className} aria-hidden="true" />;
}
