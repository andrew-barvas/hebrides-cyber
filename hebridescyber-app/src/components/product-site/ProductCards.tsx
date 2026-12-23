// The product family, shown the same way wherever it appears. Links are
// absolute main-site URLs because /lookout is also served from its own
// subdomain, where only the product page itself exists (productSites.ts).
import { mainSiteUrl } from "@/lib/productSites";
import type { Product } from "@/lib/products";
import { visibleProducts, type ProductId } from "@/lib/products";
import { ProductIcon } from "./ProductIcon";
import { SectionHeading, Tick } from "./ProductSite";

export function ProductCard({ product }: { product: Product }) {
  return (
    <article className="flex flex-col rounded-xl border border-cyberborder bg-cyberpanel p-6 transition-colors hover:border-neon/50">
      <div className="flex items-center gap-3">
        <span className="flex size-10 items-center justify-center rounded-lg border border-neon/30 bg-neon/10 text-neon">
          <ProductIcon id={product.id} className="size-5" />
        </span>
        <h3 className="text-xl font-bold text-cybertext">{product.name}</h3>
      </div>
      <p className="mt-4 font-semibold text-cybertext">{product.question}</p>
      <p className="mt-2 text-sm leading-relaxed text-cybermuted">{product.summary}</p>
      <ul className="mt-4 flex-1 space-y-2 text-sm text-cybertext/80">
        {product.benefits.map((b) => (
          <Tick key={b}>{b}</Tick>
        ))}
      </ul>
      <p className="mt-5 border-t border-cyberborder pt-4 text-sm text-cybermuted">{product.price}</p>
      <a
        href={mainSiteUrl(product.href)}
        className="mt-3 inline-flex items-center justify-center rounded-md border border-neon/60 px-4 py-2.5 text-sm font-semibold text-neon transition-colors hover:bg-neon hover:text-cyberbg"
      >
        {product.cta}
      </a>
    </article>
  );
}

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
