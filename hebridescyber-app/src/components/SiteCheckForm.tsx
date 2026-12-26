// The "check my site free" box on the home page. A plain GET form, so it works
// without JavaScript: /check runs the check for ?url= on arrival (InstantCheck's
// initialUrl). `id` keeps the label tied to its own box when a page has two.
export default function SiteCheckForm({ id }: { id: string }) {
  return (
    <form action="/check" method="get" className="mx-auto flex max-w-xl flex-col gap-3 sm:flex-row">
      <label htmlFor={id} className="sr-only">
        Your website address
      </label>
      <input
        id={id}
        name="url"
        type="text"
        inputMode="url"
        autoComplete="url"
        required
        maxLength={253}
        placeholder="yourbusiness.com"
        className="flex-1 rounded-md border border-cyberborder bg-cyberbg px-4 py-3 text-base text-cybertext placeholder:text-cybermuted/70 focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
      />
      <button
        type="submit"
        className="rounded-md bg-neon px-6 py-3 font-semibold text-cyberbg shadow-glow hover:opacity-90 transition-opacity"
      >
        Check my site free
      </button>
    </form>
  );
}
