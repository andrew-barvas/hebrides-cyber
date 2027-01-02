// @vitest-environment node
// What each cloud account's own lists say is reachable from the internet
// (SC-35). The answers are shaped like the providers' documented ones.
import { describe, expect, it } from "vitest";
import { listAwsSystems } from "./aws";
import { listAzureSystems } from "./azure";
import { listCloudflareSystems } from "./cloudflare";

type Answer = { status?: number; body: unknown };
type Seen = { url: string; headers: Record<string, string>; body: string };

function web(answer: (url: URL) => Answer | undefined) {
  const seen: Seen[] = [];
  const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    seen.push({ url: url.href, headers: (init?.headers ?? {}) as Record<string, string>, body: String(init?.body ?? "") });
    const a = answer(url) ?? { status: 404, body: "" };
    return new Response(typeof a.body === "string" ? a.body : JSON.stringify(a.body), { status: a.status ?? 200 });
  }) as typeof fetch;
  return { fetchImpl, seen };
}

const AZURE = { tenantId: "11111111-1111-4111-8111-111111111111", clientId: "22222222-2222-4222-8222-222222222222", clientSecret: "s3cret", subscriptionId: "33333333-3333-4333-8333-333333333333" };
const token: Answer = { body: { access_token: "tok" } };
const azure = (lists: Record<string, Answer>) =>
  web((u) => (u.hostname === "login.microsoftonline.com" ? token : Object.entries(lists).find(([path]) => u.pathname.endsWith(path))?.[1] ?? { body: { value: [] } }));

describe("Azure", () => {
  it("lists what is open to the internet, by name, and leaves out what isn't", async () => {
    const { fetchImpl } = azure({
      "/publicIPAddresses": { body: { value: [
        { name: "vm1-ip", location: "uksouth", properties: { ipAddress: "20.1.2.3", dnsSettings: { fqdn: "VM1.uksouth.cloudapp.azure.com" } } },
        { name: "spare", location: "uksouth", properties: {} },
      ] } },
      "/sites": { body: { value: [
        { name: "shop", location: "UK South", properties: { state: "Running", defaultHostName: "shop.azurewebsites.net", hostNames: ["shop.azurewebsites.net", "www.example.com"] } },
        { name: "inside", location: "UK South", properties: { state: "Running", defaultHostName: "inside.azurewebsites.net", publicNetworkAccess: "Disabled" } },
      ] } },
      "/storageAccounts": { body: { value: [
        { name: "openfiles", location: "uksouth", properties: { allowBlobPublicAccess: true, primaryEndpoints: { blob: "https://openfiles.blob.core.windows.net/" } } },
        { name: "closed", location: "uksouth", properties: { allowBlobPublicAccess: false, primaryEndpoints: { blob: "https://closed.blob.core.windows.net/" } } },
      ] } },
      "/Microsoft.DBforPostgreSQL/flexibleServers": { body: { value: [
        { name: "pg", location: "uksouth", properties: { fullyQualifiedDomainName: "pg.postgres.database.azure.com", network: { publicNetworkAccess: "Enabled" } } },
        { name: "pg2", location: "uksouth", properties: { fullyQualifiedDomainName: "pg2.postgres.database.azure.com", network: { publicNetworkAccess: "Disabled" } } },
      ] } },
      "/Microsoft.Sql/servers": { body: { value: [{ name: "db", location: "uksouth", properties: { fullyQualifiedDomainName: "db.database.windows.net", publicNetworkAccess: "Enabled" } }] } },
      "/containerApps": { body: { value: [
        { name: "api", location: "uksouth", properties: { configuration: { ingress: { external: true, fqdn: "api.wild.uksouth.azurecontainerapps.io" } } } },
        { name: "job", location: "uksouth", properties: { configuration: { ingress: { external: false, fqdn: "job.internal.azurecontainerapps.io" } } } },
      ] } },
      "/profiles": { body: { value: [{ id: `/subscriptions/${AZURE.subscriptionId}/resourceGroups/rg/providers/Microsoft.Cdn/profiles/fd`, name: "fd", sku: { name: "Standard_AzureFrontDoor" } }] } },
      "/profiles/fd/afdEndpoints": { body: { value: [{ name: "edge", properties: { hostName: "edge-abc.z01.azurefd.net" } }] } },
    });
    const got = await listAzureSystems(AZURE, { fetchImpl });
    expect(got.signedIn).toBe(true);
    expect(got.unread).toEqual([]);
    expect(got.systems.map((s) => `${s.service} ${s.host} ${s.name}`).sort()).toEqual([
      "azure-app-service shop.azurewebsites.net shop, UK South",
      "azure-app-service www.example.com shop, UK South",
      "azure-container-apps api.wild.uksouth.azurecontainerapps.io api, uksouth",
      "azure-database db.database.windows.net db, uksouth",
      "azure-database pg.postgres.database.azure.com pg, uksouth",
      "azure-front-door edge-abc.z01.azurefd.net edge",
      "azure-public-ip 20.1.2.3 vm1-ip, uksouth",
      "azure-public-ip vm1.uksouth.cloudapp.azure.com vm1-ip, uksouth",
      "azure-storage openfiles.blob.core.windows.net openfiles, uksouth",
    ]);
  });

  it("reads every page, and never sends the token to another address", async () => {
    const next = `https://management.azure.com/subscriptions/${AZURE.subscriptionId}/providers/Microsoft.Web/sites?api-version=2023-12-01&$skiptoken=p2`;
    const site = (n: string) => ({ name: n, location: "uksouth", properties: { state: "Running", defaultHostName: `${n}.azurewebsites.net` } });
    const paged = web((u) => {
      if (u.hostname === "login.microsoftonline.com") return token;
      if (!u.pathname.endsWith("/Microsoft.Web/sites")) return { body: { value: [] } };
      return { body: u.searchParams.get("$skiptoken") ? { value: [site("two")] } : { value: [site("one")], nextLink: next } };
    });
    expect((await listAzureSystems(AZURE, { fetchImpl: paged.fetchImpl })).systems.map((s) => s.host)).toEqual(["one.azurewebsites.net", "two.azurewebsites.net"]);

    const hostile = azure({ "/Microsoft.Web/sites": { body: { value: [site("one")], nextLink: "https://evil.example/steal" } } });
    const got = await listAzureSystems(AZURE, { fetchImpl: hostile.fetchImpl });
    expect(hostile.seen.some((s) => s.url.includes("evil.example"))).toBe(false);
    expect(got.unread).toEqual(["azure-app-service"]);
  });

  it("names what it couldn't read, and still lists the rest", async () => {
    const { fetchImpl } = azure({
      "/Microsoft.Web/sites": { status: 403, body: { error: { code: "AuthorizationFailed" } } },
      "/Microsoft.Sql/servers": { status: 409, body: { error: { code: "MissingSubscriptionRegistration" } } },
      "/publicIPAddresses": { body: { value: [{ name: "ip", location: "uksouth", properties: { ipAddress: "20.1.2.3" } }] } },
    });
    const got = await listAzureSystems(AZURE, { fetchImpl });
    expect(got.unread).toEqual(["azure-app-service"]); // a service the subscription has never used isn't a failure
    expect(got.systems.map((s) => s.host)).toEqual(["20.1.2.3"]);
  });

  it("says when it couldn't sign in", async () => {
    const got = await listAzureSystems(AZURE, { fetchImpl: web(() => ({ status: 401, body: {} })).fetchImpl });
    expect(got).toMatchObject({ signedIn: false, systems: [] });
  });
});

describe("a provider that is down", () => {
  it.each([["an error", () => ({ status: 503, body: "" })], ["no answer", () => { throw new Error("timed out"); }]])("isn't reported as refused details: %s", async (_name, answer) => {
    await expect(listAzureSystems(AZURE, { fetchImpl: web(answer).fetchImpl })).rejects.toThrow();
    await expect(listAwsSystems(KEYS, { fetchImpl: web(answer).fetchImpl })).rejects.toThrow();
  });
});

const KEYS = { accessKeyId: "AKIAEXAMPLEEXAMPLE", secretAccessKey: "sk" };
const xml = (s: string): Answer => ({ body: `<?xml version="1.0"?>${s}` });
const REGIONS = xml("<DescribeRegionsResponse><regionInfo><item><regionName>eu-west-2</regionName></item><item><regionName>us-east-1</regionName></item></regionInfo></DescribeRegionsResponse>");
const EMPTY: Record<string, Answer> = {
  DescribeRegions: REGIONS,
  DescribeInstances: xml("<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"),
  DescribeAddresses: xml("<DescribeAddressesResponse><addressesSet/></DescribeAddressesResponse>"),
  DescribeLoadBalancers: xml("<DescribeLoadBalancersResponse><DescribeLoadBalancersResult/></DescribeLoadBalancersResponse>"),
  DescribeDBInstances: xml("<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances/></DescribeDBInstancesResult></DescribeDBInstancesResponse>"),
};
const aws = (over: (u: URL) => Answer | undefined) =>
  web((u) => {
    const own = over(u);
    if (own) return own;
    if (u.hostname === "s3.amazonaws.com") return xml("<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>");
    if (u.hostname === "route53.amazonaws.com") return xml("<ListHostedZonesResponse><HostedZones/><IsTruncated>false</IsTruncated></ListHostedZonesResponse>");
    if (u.hostname === "cloudfront.amazonaws.com") return xml("<DistributionList><IsTruncated>false</IsTruncated><Quantity>0</Quantity></DistributionList>");
    return EMPTY[u.searchParams.get("Action") ?? ""];
  });
const inLondon = (u: URL, action: string) => u.hostname.includes("eu-west-2") && u.searchParams.get("Action") === action;

describe("AWS", () => {
  it("lists what is open to the internet in every region, and leaves out what isn't", async () => {
    const { fetchImpl, seen } = aws((u) => {
      if (inLondon(u, "DescribeInstances"))
        return xml(`<DescribeInstancesResponse><reservationSet><item><instancesSet>
          <item><instanceId>i-1</instanceId><instanceState><name>running</name></instanceState><ipAddress>18.1.2.3</ipAddress><dnsName>ec2-18-1-2-3.eu-west-2.compute.amazonaws.com</dnsName><tagSet><item><key>Name</key><value>web &amp; api</value></item></tagSet></item>
          <item><instanceId>i-2</instanceId><instanceState><name>running</name></instanceState><privateIpAddress>10.0.0.4</privateIpAddress></item>
        </instancesSet></item></reservationSet></DescribeInstancesResponse>`);
      if (inLondon(u, "DescribeLoadBalancers") && u.searchParams.get("Version") === "2015-12-01")
        return xml(`<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers>
          <member><LoadBalancerName>front</LoadBalancerName><Scheme>internet-facing</Scheme><DNSName>front-1.eu-west-2.elb.amazonaws.com</DNSName></member>
          <member><LoadBalancerName>back</LoadBalancerName><Scheme>internal</Scheme><DNSName>internal-back.eu-west-2.elb.amazonaws.com</DNSName></member>
        </LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`);
      if (inLondon(u, "DescribeDBInstances"))
        return xml(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances>
          <DBInstance><DBInstanceIdentifier>orders</DBInstanceIdentifier><PubliclyAccessible>true</PubliclyAccessible><Endpoint><Address>orders.x.eu-west-2.rds.amazonaws.com</Address><Port>5432</Port></Endpoint></DBInstance>
          <DBInstance><DBInstanceIdentifier>private</DBInstanceIdentifier><PubliclyAccessible>false</PubliclyAccessible><Endpoint><Address>private.x.eu-west-2.rds.amazonaws.com</Address></Endpoint></DBInstance>
        </DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`);
      if (u.hostname === "cloudfront.amazonaws.com")
        return xml(`<DistributionList><IsTruncated>false</IsTruncated><Items><DistributionSummary><Id>E1</Id><DomainName>d1.cloudfront.net</DomainName><Enabled>true</Enabled>
          <Aliases><Quantity>1</Quantity><Items><CNAME>shop.example.com</CNAME></Items></Aliases>
          <Origins><Items><Origin><DomainName>origin.internal.example</DomainName></Origin></Items></Origins></DistributionSummary></Items></DistributionList>`);
      if (u.hostname === "s3.amazonaws.com")
        return xml("<ListAllMyBucketsResult><Buckets><Bucket><Name>open-files</Name><BucketRegion>eu-west-2</BucketRegion></Bucket><Bucket><Name>closed</Name><BucketRegion>eu-west-2</BucketRegion></Bucket><Bucket><Name>plain</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>");
      if (u.hostname.startsWith("open-files.")) return xml("<PolicyStatus><IsPublic>TRUE</IsPublic></PolicyStatus>");
      if (u.searchParams.has("acl")) return xml("<AccessControlPolicy><AccessControlList><Grant><Grantee><ID>me</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>");
      if (u.hostname.startsWith("closed.")) return xml("<PolicyStatus><IsPublic>FALSE</IsPublic></PolicyStatus>");
      if (u.hostname.startsWith("plain.")) return { status: 404, body: "<Error><Code>NoSuchBucketPolicy</Code></Error>" };
      return undefined;
    });
    const got = await listAwsSystems(KEYS, { fetchImpl });
    expect(got).toMatchObject({ signedIn: true, unread: [] });
    expect(got.systems.map((s) => `${s.service} ${s.host} ${s.name}`).sort()).toEqual([
      "aws-cloudfront d1.cloudfront.net E1",
      "aws-cloudfront shop.example.com E1",
      "aws-ec2 18.1.2.3 web & api, eu-west-2",
      "aws-ec2 ec2-18-1-2-3.eu-west-2.compute.amazonaws.com web & api, eu-west-2",
      "aws-load-balancer front-1.eu-west-2.elb.amazonaws.com front, eu-west-2",
      "aws-rds orders.x.eu-west-2.rds.amazonaws.com orders, eu-west-2",
      "aws-s3 open-files.s3.eu-west-2.amazonaws.com open-files, eu-west-2",
    ]);
    // Reads only: every request is a GET to AWS with a Describe, List or Get.
    expect(seen.every((s) => new URL(s.url).hostname.endsWith(".amazonaws.com") && s.body === "")).toBe(true);
  });

  it("calls an address by its server's name, whichever answer comes first", async () => {
    const { fetchImpl: quick } = aws((u) => {
      if (inLondon(u, "DescribeAddresses")) return xml("<DescribeAddressesResponse><addressesSet><item><publicIp>18.1.2.3</publicIp><associationId>a-1</associationId></item></addressesSet></DescribeAddressesResponse>");
      if (inLondon(u, "DescribeInstances")) return xml("<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId><ipAddress>18.1.2.3</ipAddress></item></instancesSet></item></reservationSet></DescribeInstancesResponse>");
      return undefined;
    });
    const fetchImpl = (async (input: string, init: RequestInit) => {
      if (input.includes("DescribeInstances")) await new Promise((r) => setTimeout(r, 20));
      return quick(input, init);
    }) as typeof fetch;
    expect((await listAwsSystems(KEYS, { fetchImpl })).systems.map((s) => s.name)).toEqual(["i-1, eu-west-2"]);
  });

  it("reads every page", async () => {
    const { fetchImpl } = aws((u) =>
      inLondon(u, "DescribeLoadBalancers") && u.searchParams.get("Version") === "2015-12-01"
        ? xml(`<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerName>n</LoadBalancerName><Scheme>internet-facing</Scheme><DNSName>${u.searchParams.get("Marker") === "a+/=" ? "two" : "one"}.elb.amazonaws.com</DNSName></member></LoadBalancers>${u.searchParams.get("Marker") ? "" : "<NextMarker>a+/=</NextMarker>"}</DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
        : undefined
    );
    expect((await listAwsSystems(KEYS, { fetchImpl })).systems.map((s) => s.host)).toEqual(["one.elb.amazonaws.com", "two.elb.amazonaws.com"]);
  });

  it("names what it couldn't read in any region, and still lists the rest", async () => {
    const { fetchImpl } = aws((u) => {
      if (inLondon(u, "DescribeDBInstances")) return { status: 403, body: "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>" };
      if (inLondon(u, "DescribeAddresses")) return xml("<DescribeAddressesResponse><addressesSet><item><publicIp>18.9.9.9</publicIp><associationId>a-1</associationId></item><item><publicIp>18.9.9.8</publicIp></item></addressesSet></DescribeAddressesResponse>");
      return undefined;
    });
    const got = await listAwsSystems(KEYS, { fetchImpl });
    expect(got.unread).toEqual(["aws-rds"]);
    expect(got.systems.map((s) => s.host)).toEqual(["18.9.9.9"]); // an address with nothing behind it isn't a system
  });

  const zone = (id: string, hidden = false) => `<HostedZone><Id>/hostedzone/${id}</Id><Name>example.com.</Name><Config><PrivateZone>${hidden}</PrivateZone></Config></HostedZone>`;
  const record = (name: string, type: string, ...values: string[]) => `<ResourceRecordSet><Name>${name}</Name><Type>${type}</Type><ResourceRecords>${values.map((v) => `<ResourceRecord><Value>${v}</Value></ResourceRecord>`).join("")}</ResourceRecords></ResourceRecordSet>`;
  const alias = (name: string, to: string) => `<ResourceRecordSet><Name>${name}</Name><Type>A</Type><AliasTarget><DNSName>${to}</DNSName></AliasTarget></ResourceRecordSet>`;
  const sets = (records: string, next = "") => xml(`<ListResourceRecordSetsResponse><ResourceRecordSets>${records}</ResourceRecordSets><IsTruncated>${next !== ""}</IsTruncated>${next}</ListResourceRecordSetsResponse>`);

  it("lists the names in Route 53 that lead somewhere, page by page", async () => {
    const { fetchImpl, seen } = aws((u) => {
      if (u.hostname !== "route53.amazonaws.com") return undefined;
      if (u.pathname.endsWith("/hostedzone"))
        return u.searchParams.get("marker") === "Z2" ? xml(`<R><HostedZones>${zone("Z2")}</HostedZones><IsTruncated>false</IsTruncated></R>`) : xml(`<R><HostedZones>${zone("Z1")}${zone("ZPRIVATE", true)}</HostedZones><IsTruncated>true</IsTruncated><NextMarker>Z2</NextMarker></R>`);
      if (u.pathname.endsWith("/Z2/rrset")) return sets(record("other.example.org.", "CNAME", "shops.myshopify.com."));
      if (u.searchParams.get("name") === "vpn.example.com." && u.searchParams.get("type") === "A" && u.searchParams.get("identifier") === "uk") return sets(record("vpn.example.com.", "A", "10.0.0.4", "20.1.2.3"));
      return sets(
        alias("example.com.", "d1.cloudfront.net.") + alias("staff.example.com.", "dualstack.internal-back-1.eu-west-2.elb.amazonaws.com.") + record("\\052.example.com.", "A", "20.1.2.3") + record("printer.example.com.", "A", "192.168.1.20") + record("_acme-challenge.example.com.", "CNAME", "x.acm-validations.aws.") + record("example.com.", "TXT", '"v=spf1 -all"'),
        "<NextRecordName>vpn.example.com.</NextRecordName><NextRecordType>A</NextRecordType><NextRecordIdentifier>uk</NextRecordIdentifier>"
      );
    });
    const got = await listAwsSystems(KEYS, { fetchImpl });
    expect(got.unread).toEqual([]);
    expect(got.systems.map((s) => `${s.service} ${s.host} ${s.name}`).sort()).toEqual([
      "aws-route53 example.com points to d1.cloudfront.net",
      "aws-route53 other.example.org points to shops.myshopify.com",
      "aws-route53 vpn.example.com points to 20.1.2.3",
    ]);
    expect(seen.some((s) => s.url.includes("ZPRIVATE"))).toBe(false);
  });

  it("marks Route 53 unread when one zone, or the list of them, can't be read", async () => {
    const answer = (bad: (u: URL) => boolean) =>
      aws((u) => (u.hostname !== "route53.amazonaws.com" ? undefined : bad(u) ? { status: 403, body: "" } : u.pathname.endsWith("/hostedzone") ? xml(`<R><HostedZones>${zone("Z1")}${zone("Z2")}</HostedZones><IsTruncated>false</IsTruncated></R>`) : sets(record("www.example.com.", "A", "20.1.2.3"))));
    const one = await listAwsSystems(KEYS, { fetchImpl: answer((u) => u.pathname.includes("/Z1/")).fetchImpl });
    expect(one).toMatchObject({ signedIn: true, unread: ["aws-route53"], systems: [{ host: "www.example.com" }] });
    const none = await listAwsSystems(KEYS, { fetchImpl: answer(() => true).fetchImpl });
    expect(none).toMatchObject({ signedIn: true, unread: ["aws-route53"], systems: [] });
  });

  it("lists a bucket opened by its access list, unless the bucket ignores access lists", async () => {
    const acl = xml(`<AccessControlPolicy><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`);
    const { fetchImpl } = aws((u) => {
      if (u.hostname === "s3.amazonaws.com")
        return xml("<ListAllMyBucketsResult><Buckets><Bucket><Name>old-files</Name><BucketRegion>eu-west-2</BucketRegion></Bucket><Bucket><Name>blocked</Name><BucketRegion>eu-west-2</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>");
      if (u.searchParams.has("policyStatus")) return { status: 404, body: "" };
      if (u.searchParams.has("acl")) return acl;
      if (u.hostname.startsWith("blocked.")) return xml("<PublicAccessBlockConfiguration><IgnorePublicAcls>true</IgnorePublicAcls></PublicAccessBlockConfiguration>");
      return undefined;
    });
    const got = await listAwsSystems(KEYS, { fetchImpl });
    expect(got.unread).toEqual([]);
    expect(got.systems.map((s) => s.host)).toEqual(["old-files.s3.eu-west-2.amazonaws.com"]);
  });

  it("says when it couldn't sign in", async () => {
    const got = await listAwsSystems(KEYS, { fetchImpl: web(() => ({ status: 401, body: "<Response><Errors><Error><Code>AuthFailure</Code></Error></Errors></Response>" })).fetchImpl });
    expect(got).toMatchObject({ signedIn: false, systems: [] });
  });

  it("uses a read-only role with our own identity and the customer's external ID", async () => {
    const { fetchImpl, seen } = aws((u) =>
      u.hostname === "sts.amazonaws.com"
        ? xml("<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAX</AccessKeyId><SecretAccessKey>t</SecretAccessKey><SessionToken>sess</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>")
        : undefined
    );
    const got = await listAwsSystems({ roleArn: "arn:aws:iam::123456789012:role/Audit", externalId: "hc-1" }, { fetchImpl, platform: KEYS });
    expect(got.signedIn).toBe(true);
    const assume = new URL(seen[0].url);
    expect([assume.searchParams.get("Action"), assume.searchParams.get("ExternalId")]).toEqual(["AssumeRole", "hc-1"]);
    expect(seen.slice(1).every((s) => s.headers["x-amz-security-token"] === "sess")).toBe(true);
  });
});

describe("Cloudflare", () => {
  const page = (result: unknown[], total_pages = 1): Answer => ({ body: { success: true, result, result_info: { total_pages } } });
  const ZONE = { id: "z1", name: "example.com", status: "active" };
  const dns = (records: unknown[], zones: unknown[] = [ZONE]) => web((u) => (u.pathname.endsWith("/zones") ? page(zones) : page(records)));
  const list = (w: ReturnType<typeof web>) => listCloudflareSystems({ apiToken: "tok" }, { fetchImpl: w.fetchImpl });

  it("lists the names that lead somewhere, and what they point to", async () => {
    const w = dns([
      { type: "A", name: "WWW.example.com", content: "203.0.113.9", proxied: true },
      { type: "A", name: "vpn.example.com", content: "20.1.2.3", proxied: false },
      { type: "AAAA", name: "six.example.com", content: "2606:4700::1", proxied: false },
      { type: "CNAME", name: "shop.example.com", content: "shops.myshopify.com", proxied: false },
      { type: "A", name: "printer.example.com", content: "192.168.1.20", proxied: false },
      { type: "A", name: "*.example.com", content: "20.1.2.3", proxied: false },
      { type: "CNAME", name: "s1._domainkey.example.com", content: "dkim.mail.test", proxied: false },
      { type: "TXT", name: "example.com", content: "v=spf1 -all" },
      { type: "MX", name: "example.com", content: "mx.mail.test" },
    ]);
    const got = await list(w);
    expect(got).toMatchObject({ signedIn: true, unread: [] });
    expect(got.systems.map((s) => `${s.service} ${s.host} ${s.name}`).sort()).toEqual([
      "cloudflare-dns shop.example.com points to shops.myshopify.com",
      "cloudflare-dns six.example.com points to 2606:4700::1",
      "cloudflare-dns vpn.example.com points to 20.1.2.3",
      "cloudflare-dns www.example.com points to 203.0.113.9, through Cloudflare",
    ]);
    expect(w.seen.every((s) => s.url.startsWith("https://api.cloudflare.com/") && s.headers.Authorization === "Bearer tok" && s.body === "")).toBe(true);
  });

  it("reads every page, and only the zones in use", async () => {
    const w = web((u) => {
      if (u.pathname.endsWith("/zones")) return page([ZONE, { id: "old", status: "moved" }]);
      if (u.pathname.includes("/old/")) throw new Error("asked about a zone that isn't in use");
      const n = u.searchParams.get("page");
      return page([{ type: "A", name: `p${n}.example.com`, content: "20.1.2.3" }], 3);
    });
    expect((await list(w)).systems.map((s) => s.host)).toEqual(["p1.example.com", "p2.example.com", "p3.example.com"]);
  });

  it.each([400, 401, 403])("a token turned away (%i) is refused, not an empty account", async (status) => {
    expect((await list(web(() => ({ status, body: {} })))).signedIn).toBe(false);
  });

  it("a token that can see no zone is refused, so it never clears the list", async () => {
    expect((await list(dns([], []))).signedIn).toBe(false);
  });

  it("names the DNS as not read when one zone fails, and keeps the others", async () => {
    const w = web((u) => (u.pathname.endsWith("/zones") ? page([ZONE, { id: "z2", status: "active" }]) : u.pathname.includes("/z2/") ? { status: 403, body: {} } : page([{ type: "A", name: "a.example.com", content: "20.1.2.3" }])));
    const got = await list(w);
    expect(got.unread).toEqual(["cloudflare-dns"]);
    expect(got.systems.map((s) => s.host)).toEqual(["a.example.com"]);
  });

  it("fails when Cloudflare is down, or doesn't say how much there is", async () => {
    await expect(list(web(() => ({ status: 500, body: {} })))).rejects.toThrow("500");
    await expect(list(web(() => ({ body: { success: true, result: [ZONE] } })))).rejects.toThrow("how many pages");
  });
});
