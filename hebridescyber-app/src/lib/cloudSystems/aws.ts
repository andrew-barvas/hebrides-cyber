// AWS's own lists of what is open to the internet, in every region the account
// uses. Signed GETs only (awsSigV4.ts), so nothing here can change anything.
import { XMLParser } from "fast-xml-parser";
import { signAwsGet, type AwsKeys } from "../awsSigV4";
import { Collector, isRefusal, MAX_PAGES, NOT_SIGNED_IN, requestInit } from "./collect";
import { dnsSystem } from "./dnsName";
import type { CloudListing, CloudService, ListOptions } from "./types";

export type AwsCredentials = AwsKeys | { roleArn: string; externalId: string };

type Node = Record<string, unknown>;
/** Lists in AWS's answers: a list of one would otherwise come back as the one. */
const REPEATED = new Set(["item", "member", "DBInstance", "DistributionSummary", "CNAME", "Bucket", "Grant", "HostedZone", "ResourceRecordSet", "ResourceRecord"]);
const parser = new XMLParser({ ignoreAttributes: true, parseTagValue: false, processEntities: true, htmlEntities: false, isArray: (name) => REPEATED.has(name) });

const obj = (v: unknown): Node => (v && typeof v === "object" && !Array.isArray(v) ? (v as Node) : {});
const at = (v: unknown, ...path: string[]): unknown => path.reduce<unknown>((o, k) => obj(o)[k], v);
const text = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
const list = (v: unknown): Node[] => (Array.isArray(v) ? v.map(obj) : []);

const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
/** S3's names for everyone, and for anyone with any AWS account. */
const PUBLIC_GROUP = /\/groups\/global\/(AllUsers|AuthenticatedUsers)$/;
const ZONE = /^(?:\/hostedzone\/)?([A-Z0-9]{1,32})$/;
/** Names in Route 53 end in a dot, and write what isn't a letter, number or hyphen as a code: "*" is \052. */
const plainName = (v: unknown) => (text(v) ?? "").replace(/\\052/g, "*").replace(/\.$/, "");
const isTrue = (v: unknown) => text(v)?.toLowerCase() === "true";
const HOME = "us-east-1";
const AT_ONCE = 10;

class AwsError extends Error {
  constructor(readonly status: number) {
    super(`AWS answered ${status}`);
  }
}

async function inTurn<T>(items: readonly T[], work: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(AT_ONCE, queue.length) }, async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) await work(item);
  }));
}

export async function listAwsSystems(credentials: AwsCredentials, { fetchImpl = fetch, signal, platform }: ListOptions & { /** Our own identity, which a role is taken with. */ platform?: AwsKeys | null } = {}): Promise<CloudListing> {
  async function get(keys: AwsKeys, host: string, path: string, query: Record<string, string>, region: string, service: string): Promise<Node> {
    const signed = signAwsGet(`https://${host}${path}?${new URLSearchParams(query)}`, keys, region, service);
    const res = await fetchImpl(signed.url, requestInit(signed.headers, signal));
    if (!res.ok) throw new AwsError(res.status);
    // The document's one root element, whatever it is called.
    const roots = Object.entries(parser.parse(await res.text()) as Node).filter(([k]) => k !== "?xml");
    if (roots.length !== 1) throw new Error("AWS's answer wasn't a document");
    return obj(roots[0][1]);
  }
  /** Every page of a list: `next` finds the marker in an answer, sent back as `param`. */
  async function pages(read: (extra: Record<string, string>) => Promise<Node>, param: string, next: (n: Node) => unknown, each: (n: Node) => void): Promise<void> {
    let marker: string | null = null;
    for (let page = 0; page < MAX_PAGES; page++) {
      const answer: Node = await read(marker ? { [param]: marker } : {});
      each(answer);
      marker = text(next(answer));
      if (!marker) return;
    }
    throw new Error("too many pages");
  }

  let keys: AwsKeys;
  let regions: string[];
  try {
    if ("roleArn" in credentials) {
      if (!platform) throw new Error("no AWS identity of our own to take the role with");
      const got = obj(at(await get(platform, "sts.amazonaws.com", "/", { Action: "AssumeRole", Version: "2011-06-15", RoleArn: credentials.roleArn, RoleSessionName: "hebrides-cyber-systems", ExternalId: credentials.externalId, DurationSeconds: "900" }, HOME, "sts"), "AssumeRoleResult", "Credentials"));
      const [accessKeyId, secretAccessKey, sessionToken] = [text(got.AccessKeyId), text(got.SecretAccessKey), text(got.SessionToken)];
      if (!accessKeyId || !secretAccessKey || !sessionToken) throw new Error("AWS gave no keys for the role");
      keys = { accessKeyId, secretAccessKey, sessionToken };
    } else keys = credentials;
    const answer = await get(keys, `ec2.${HOME}.amazonaws.com`, "/", { Action: "DescribeRegions", Version: "2016-11-15" }, HOME, "ec2");
    regions = list(at(answer, "regionInfo", "item")).map((r) => text(r.regionName)).filter((r): r is string => !!r && REGION.test(r));
  } catch (err) {
    if (err instanceof AwsError && isRefusal(err.status)) return NOT_SIGNED_IN;
    throw err;
  }
  if (regions.length === 0) throw new Error("AWS listed no regions");

  const out = new Collector();
  const perRegion: Array<{ service: CloudService; read: (region: string) => Promise<void> }> = [
    { service: "aws-ec2", read: async (region) => {
      const ask = (query: Record<string, string>) => get(keys, `ec2.${region}.amazonaws.com`, "/", { Version: "2016-11-15", ...query }, region, "ec2");
      try {
        await pages((x) => ask({ Action: "DescribeInstances", MaxResults: "1000", ...x }), "NextToken", (n) => n.nextToken, (n) => {
          for (const i of list(at(n, "reservationSet", "item")).flatMap((r) => list(at(r, "instancesSet", "item")))) {
            const name = text(list(at(i, "tagSet", "item")).find((t) => t.key === "Name")?.value) ?? text(i.instanceId) ?? "";
            if (text(i.ipAddress)) out.add("aws-ec2", `${name}, ${region}`, [text(i.ipAddress), text(i.dnsName)]);
          }
        });
      } finally {
        // Second, so an address keeps its server's name. One that isn't attached to anything has nothing behind it.
        for (const a of list(at(await ask({ Action: "DescribeAddresses" }), "addressesSet", "item"))) if (text(a.associationId)) out.add("aws-ec2", `Elastic IP, ${region}`, [text(a.publicIp)]);
      }
    } },
    { service: "aws-load-balancer", read: (region) =>
      pages((x) => get(keys, `elasticloadbalancing.${region}.amazonaws.com`, "/", { Action: "DescribeLoadBalancers", Version: "2015-12-01", ...x }, region, "elasticloadbalancing"), "Marker", (n) => at(n, "DescribeLoadBalancersResult", "NextMarker"), (n) => {
        for (const b of list(at(n, "DescribeLoadBalancersResult", "LoadBalancers", "member"))) if (b.Scheme === "internet-facing") out.add("aws-load-balancer", `${text(b.LoadBalancerName) ?? ""}, ${region}`, [text(b.DNSName)]);
      }) },
    { service: "aws-load-balancer", read: (region) =>
      pages((x) => get(keys, `elasticloadbalancing.${region}.amazonaws.com`, "/", { Action: "DescribeLoadBalancers", Version: "2012-06-01", ...x }, region, "elasticloadbalancing"), "Marker", (n) => at(n, "DescribeLoadBalancersResult", "NextMarker"), (n) => {
        for (const b of list(at(n, "DescribeLoadBalancersResult", "LoadBalancerDescriptions", "member"))) if (b.Scheme === "internet-facing") out.add("aws-load-balancer", `${text(b.LoadBalancerName) ?? ""}, ${region}`, [text(b.DNSName)]);
      }) },
    { service: "aws-rds", read: (region) =>
      pages((x) => get(keys, `rds.${region}.amazonaws.com`, "/", { Action: "DescribeDBInstances", Version: "2014-10-31", ...x }, region, "rds"), "Marker", (n) => at(n, "DescribeDBInstancesResult", "Marker"), (n) => {
        for (const d of list(at(n, "DescribeDBInstancesResult", "DBInstances", "DBInstance"))) if (isTrue(d.PubliclyAccessible)) out.add("aws-rds", `${text(d.DBInstanceIdentifier) ?? ""}, ${region}`, [text(at(d, "Endpoint", "Address"))]);
      }) },
  ];

  const jobs: Array<{ service: CloudService; run: () => Promise<void> }> = [
    ...regions.flatMap((region) => perRegion.map((l) => ({ service: l.service, run: () => l.read(region) }))),
    { service: "aws-cloudfront", run: () =>
      pages((x) => get(keys, "cloudfront.amazonaws.com", "/2020-05-31/distribution", x, HOME, "cloudfront"), "Marker", (n) => (n.IsTruncated === "true" ? n.NextMarker : null), (n) => {
        for (const d of list(at(n, "Items", "DistributionSummary"))) {
          const aliases = at(d, "Aliases", "Items", "CNAME");
          if (d.Enabled === "true") out.add("aws-cloudfront", text(d.Id) ?? "", [text(d.DomainName), ...(Array.isArray(aliases) ? aliases.map(text) : [])]);
        }
      }) },
    { service: "aws-route53", run: async () => {
      const zones: string[] = [];
      await pages((x) => get(keys, "route53.amazonaws.com", "/2013-04-01/hostedzone", x, HOME, "route53"), "marker", (n) => (isTrue(n.IsTruncated) ? n.NextMarker : null), (n) => {
        for (const z of list(at(n, "HostedZones", "HostedZone"))) {
          const id = ZONE.exec(text(z.Id) ?? "")?.[1];
          if (!id) throw new Error("a zone without its ID");
          // A private zone only answers inside the customer's own network.
          if (!isTrue(at(z, "Config", "PrivateZone"))) zones.push(id);
        }
      });
      let missed = false;
      await inTurn(zones, async (id) => {
        try {
          let from: Record<string, string> = {};
          for (let page = 0; page < MAX_PAGES; page++) {
            const n = await get(keys, "route53.amazonaws.com", `/2013-04-01/hostedzone/${id}/rrset`, from, HOME, "route53");
            for (const r of list(at(n, "ResourceRecordSets", "ResourceRecordSet"))) {
              const targets = [plainName(at(r, "AliasTarget", "DNSName")), ...list(at(r, "ResourceRecords", "ResourceRecord")).map((v) => plainName(v.Value))];
              const found = dnsSystem(text(r.Type) ?? "", plainName(r.Name), targets);
              if (found) out.add("aws-route53", found.name, [found.host]);
            }
            if (!isTrue(n.IsTruncated)) return;
            const [name, type, identifier] = [text(n.NextRecordName), text(n.NextRecordType), text(n.NextRecordIdentifier)];
            if (!name || !type) throw new Error("the next page wasn't named");
            from = { name, type, ...(identifier ? { identifier } : {}) };
          }
          throw new Error("too many pages");
        } catch {
          missed = true;
        }
      });
      if (missed) throw new Error("some zones couldn't be read");
    } },
    { service: "aws-s3", run: async () => {
      const buckets: Array<{ name: string; region: string }> = [];
      await pages((x) => get(keys, "s3.amazonaws.com", "/", { "max-buckets": "1000", ...x }, HOME, "s3"), "continuation-token", (n) => n.ContinuationToken, (n) => {
        for (const b of list(at(n, "Buckets", "Bucket"))) {
          const [name, region] = [text(b.Name) ?? "", text(b.BucketRegion) ?? ""];
          if (!BUCKET.test(name) || !REGION.test(region)) throw new Error("a bucket without its region");
          buckets.push({ name, region });
        }
      });
      let missed = false;
      await inTurn(buckets, async ({ name, region }) => {
        // By path, so that a name with dots still matches Amazon's certificate.
        const dotted = name.includes(".");
        const ask = async (what: string): Promise<Node> => {
          try {
            return await get(keys, dotted ? `s3.${region}.amazonaws.com` : `${name}.s3.${region}.amazonaws.com`, dotted ? `/${name}` : "/", { [what]: "" }, region, "s3");
          } catch (err) {
            if (err instanceof AwsError && err.status === 404) return {}; // that setting was never made
            throw err;
          }
        };
        try {
          let open = isTrue((await ask("policyStatus")).IsPublic);
          if (!open) {
            const byList = list(at(await ask("acl"), "AccessControlList", "Grant")).some((g) => PUBLIC_GROUP.test(text(at(g, "Grantee", "URI")) ?? ""));
            open = byList && !isTrue((await ask("publicAccessBlock")).IgnorePublicAcls);
          }
          if (open) out.add("aws-s3", `${name}, ${region}`, [`${name}.s3.${region}.amazonaws.com`]);
        } catch {
          missed = true;
        }
      });
      if (missed) throw new Error("some buckets couldn't be read");
    } },
  ];
  await inTurn(jobs, (j) => out.read(j.service, j.run));
  return out.listing();
}
