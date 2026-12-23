// The product family, shown the same way wherever it appears. Links are
// absolute main-site URLs because /lookout is also served from its own
// subdomain, where only the product page itself exists (productSites.ts).
import { mainSiteUrl } from "@/lib/productSites";
import { visibleProducts, type ProductId } from "@/lib/products";
import { ProductIcon } from "./ProductIcon";
import { SectionHeading } from "./ProductSite";

/** "Works with": the other products, at the foot of a product page. */
export function RelatedProducts({ current, threatWatch }: { current: ProductId; threatWatch: boolean }) {
  const others = visibleProducts({ threatWatch }).filter((p) => p.id !== current);
  if (others.length === 0) return null;
  return (
    <section aria-labelledby="related-heading" className="pb-16">
      <SectionHeading
        id="related-heading"
        overline="one platform"
        title="Works with"
        intro="Every product uses the same account, the same verified sites and the same findings, so moving between them doesn't mean starting again."
      />
      <ul className="grid gap-4 md:grid-cols-2">
        {others.map((p) => (
          <li key={p.id}>
            <a href={mainSiteUrl(p.href)} className="flex h-full gap-4 rounded-lg border border-cyberborder bg-cyberpanel p-5 transition-colors hover:border-neon/50">
              <ProductIcon id={p.id} className="mt-0.5 size-5 shrink-0 text-neon" />
              <span>
                <span className="block font-semibold text-neon">
                  {p.name} <span aria-hidden="true">→</span>
                </span>
                <span className="mt-1 block text-sm text-cybermuted">{p.tagline}</span>
              </span>
            </a>
          </li>
        ))}
      </ul>
    </section>
  );
}
