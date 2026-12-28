// Runs the real worker process, as the workflow does, against a stand-in
// database, and reads what it prints.
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, it } from "vitest";

it("prints no customer address, from its own lines or from an error", async () => {
  let claims = 0;
  const server = createServer((req, res) => {
    const answer = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (req.url?.includes("/rpc/reset_stale_scan_jobs")) return answer(400, { message: "stale job for https://shop.example/ (owner@shop.example)" });
    if (req.url?.includes("/rpc/claim_scan_job")) {
      claims++;
      if (claims > 1) return answer(400, { message: "claim lost for shop.example" });
      return answer(200, [{ id: "job-1", owner: "o1", target_url: "https://shop.example/", scan_id: null, scan_profile: null }]);
    }
    return answer(400, { message: "refused for shop.example" });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const printed = await new Promise<string>((resolve) => {
      const env = { ...process.env, SUPABASE_URL: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, SUPABASE_SERVICE_ROLE_KEY: "test", SENTRY_DSN: "", RESEND_API_KEY: "", WORKER_ID: "w1" };
      execFile(process.execPath, ["--import", "tsx", "src/scripts/run-queued-scan-jobs.ts"], { env, timeout: 90_000 }, (_err, stdout, stderr) => resolve(stdout + stderr));
    });
    expect(printed).toContain("[w1] claimed [job job-1]");
    expect(printed).toContain("claim lost for");
    expect(printed).toContain("[w1] done");
    expect(printed).not.toContain("shop.example");
  } finally {
    server.close();
  }
}, 100_000);
