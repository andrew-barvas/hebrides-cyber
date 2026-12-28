"use client";

// A header dropdown: a button that shows and hides a panel of ordinary links.
// Deliberately the disclosure pattern, not role="menu": these are links, so Tab
// moves through them as anywhere else on the page. Escape closes it and puts
// focus back on the button; clicking elsewhere, or tabbing out, closes it too.
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import Link from "next/link";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { isCurrent, type NavLink } from "@/lib/siteNav";
import { ProductIcon } from "@/components/product-site/ProductIcon";

type NavMenuProps = {
  label: string;
  links: NavLink[];
  pathname: string | null;
  /** Two columns, for the longer menus. */
  wide?: boolean;
  align?: "left" | "right";
  /** A strip under the links that is one link, with its last words drawn as a button. */
  cta?: { href: string; heading: string; text: string; button: string };
  /** Extra content under the links, such as Sign out. */
  children?: ReactNode;
};

export function NavMenu({ label, links, pathname, wide = false, align = "left", cta, children }: NavMenuProps) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panelId = useId();
  const holdsCurrent = links.some((l) => isCurrent(pathname, l.href)) || (cta !== undefined && isCurrent(pathname, cta.href));
  const showsProducts = links.some((l) => l.product);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(e: PointerEvent) {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key !== "Escape") return;
      setOpen(false);
      button.current?.focus();
    }
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  return (
    <div
      ref={root}
      className="relative"
      onBlur={(e) => {
        // relatedTarget is null when the window itself loses focus: leave it open then.
        if (e.relatedTarget && !root.current?.contains(e.relatedTarget as Node)) setOpen(false);
      }}
    >
      <button
        ref={button}
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
        className={cn("flex items-center gap-1 py-2 transition-colors hover:text-neon", (open || holdsCurrent) && "text-neon")}
      >
        {label}
        <ChevronDown className={cn("size-4 transition-transform", open && "rotate-180")} aria-hidden="true" />
      </button>
      <div
        id={panelId}
        hidden={!open}
        className={cn(
          "absolute top-full z-40 mt-2 rounded-xl border border-cyberborder bg-cyberpanel p-2 shadow-lg",
          align === "right" ? "right-0" : "left-0",
          wide ? "w-[34rem]" : showsProducts ? "w-[30rem]" : "w-80"
        )}
      >
        <ul className={cn(wide && "grid grid-cols-2 gap-1")}>
          {links.map((l) => (
            <li key={l.href}>
              <Link
                href={l.href}
                aria-current={pathname === l.href ? "page" : undefined}
                onClick={() => setOpen(false)}
                className={cn(
                  "rounded-lg px-3 transition-colors hover:bg-cyberborder/50",
                  l.product ? "flex gap-3 py-3" : "block py-2",
                  pathname === l.href && "bg-neon/10"
                )}
              >
                {l.product && (
                  <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-neon/10 text-neon">
                    <ProductIcon id={l.product} className="size-5" />
                  </span>
                )}
                <span className="block min-w-0 flex-1">
                  <span className="flex items-baseline justify-between gap-3">
                    <span className={cn("font-semibold", pathname === l.href ? "text-neon" : "text-cybertext")}>{l.label}</span>{" "}
                    {l.price && <span className="shrink-0 text-xs font-medium text-neon">{l.price}</span>}
                  </span>{" "}
                  {l.description && <span className="mt-0.5 block text-xs font-normal text-cybermuted">{l.description}</span>}
                </span>
              </Link>
            </li>
          ))}
        </ul>
        {cta && (
          <Link
            href={cta.href}
            aria-current={pathname === cta.href ? "page" : undefined}
            onClick={() => setOpen(false)}
            className="mt-2 flex items-center justify-between gap-4 rounded-lg border border-cyberborder bg-cyberbg p-3 transition-colors hover:border-neon/50"
          >
            <span className="block">
              <span className="block font-semibold text-cybertext">{cta.heading}</span>{" "}
              <span className="mt-0.5 block text-xs font-normal text-cybermuted">{cta.text}</span>
            </span>{" "}
            <span className="shrink-0 rounded-md bg-neon px-3 py-2 font-semibold text-cyberbg">{cta.button}</span>
          </Link>
        )}
        {children && <div className="mt-2 border-t border-cyberborder pt-2">{children}</div>}
      </div>
    </div>
  );
}
