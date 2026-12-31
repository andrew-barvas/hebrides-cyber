// The database tests need a Postgres image, and public registries limit downloads
// from GitHub's shared runners: Docker Hub stopped them on 2026-12-16, and
// Amazon's mirror again and again from 2026-12-26. This runs the real step from the workflow, with a
// stand-in for docker.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

type Step = { name?: string; run?: string };
const job = parse(readFileSync(resolve(__dirname, "../../../.github/workflows/db-tests.yml"), "utf8")).jobs["db-tests"] as { services?: unknown; steps: Step[] };
const step = job.steps.find((s) => s.name === "Start Postgres");
const AMAZON = "public.ecr.aws/docker/library/postgres:16";
const DOCKER_HUB = "docker.io/library/postgres:16";
const GOOGLE = "mirror.gcr.io/library/postgres:16";

/** Runs the step. `serves` says which images can be pulled, `ready` whether Postgres answers. */
function start(serves: string[], ready = true) {
  const standIn = `
docker() {
  echo "docker $*" >&2
  case "$1" in
    pull) for a in "$@"; do last="$a"; done; case " ${serves.join(" ")} " in *" $last "*) return 0 ;; *) echo "Data limit exceeded" >&2; return 1 ;; esac ;;
    exec) return ${ready ? 0 : 1} ;;
  esac
}
sleep() { :; }
`;
  // -e, as GitHub runs a step's script.
  const run = spawnSync("bash", ["-e"], { input: standIn + step?.run, encoding: "utf8" });
  return { status: run.status, out: run.stdout, calls: run.stderr.split("\n").filter((l) => l.startsWith("docker ")) };
}
const pulls = (calls: string[]) => calls.filter((c) => c.startsWith("docker pull")).map((c) => c.split(" ").at(-1));

describe("starting Postgres for the database tests", () => {
  it("isn't a service container, which can only be fetched from one place", () => {
    expect(job.services).toBeUndefined();
    expect(step?.run).toBeTruthy();
  });

  it("comes before the tests", () => {
    const at = (match: (s: Step) => boolean) => job.steps.findIndex(match);
    expect(at((s) => s === step)).toBeGreaterThanOrEqual(0);
    expect(at((s) => s === step)).toBeLessThan(at((s) => s.run === "npm run test:db"));
  });

  it("uses the first registry that answers, and asks no other", () => {
    const { status, calls } = start([AMAZON, DOCKER_HUB, GOOGLE]);
    expect(status).toBe(0);
    expect(pulls(calls)).toEqual([AMAZON]);
    expect(calls.find((c) => c.startsWith("docker run"))).toMatch(new RegExp(` ${AMAZON}$`));
  });

  it.each([
    [DOCKER_HUB, [AMAZON, DOCKER_HUB]],
    [GOOGLE, [AMAZON, DOCKER_HUB, GOOGLE]],
  ])("falls back to %s when those before it refuse", (image, asked) => {
    const { status, calls } = start([image]);
    expect(status).toBe(0);
    expect(pulls(calls)).toEqual(asked);
    expect(calls.find((c) => c.startsWith("docker run"))).toMatch(new RegExp(` ${image}$`));
  });

  it("fails, saying why, when every registry keeps refusing", () => {
    const { status, out, calls } = start([]);
    expect(status).toBe(1);
    expect(out).toMatch(/::error::.*no test ran/i);
    expect(pulls(calls)).toHaveLength(9);
    expect(calls.some((c) => c.startsWith("docker run"))).toBe(false);
  });

  it("fails and shows Postgres's own log when it never answers", () => {
    const { status, calls } = start([AMAZON], false);
    expect(status).toBe(1);
    expect(calls.at(-1)).toBe("docker logs postgres");
  });
});
