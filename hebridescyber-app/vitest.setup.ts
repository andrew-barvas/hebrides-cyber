import "@testing-library/jest-dom/vitest";

// jsdom doesn't implement ResizeObserver, which several dashboard
// components (charts, layout-measuring widgets) rely on — without this
// stub every test that renders one throws "ResizeObserver is not defined"
// before assertions even run.
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
global.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver;

// `TEST_DAYS_AHEAD=30 npm run test:unit` runs every test as if today were TEST_DAYS_AHEAD days
// from now. A test that compares a fixed date with the real clock then fails here,
// weeks before it would fail for real and stop a release. See test-clock.yml.
const daysAhead = Number(process.env.TEST_DAYS_AHEAD ?? 0);
if (daysAhead) {
  const RealDate = Date;
  const realNow = RealDate.now.bind(RealDate);
  const aheadNow = () => realNow() + daysAhead * 86_400_000;
  RealDate.now = aheadNow;
  globalThis.Date = new Proxy(RealDate, {
    apply: () => new RealDate(aheadNow()).toString(),
    construct: (target, args, newTarget) => Reflect.construct(target, args.length ? args : [aheadNow()], newTarget),
  });
}
