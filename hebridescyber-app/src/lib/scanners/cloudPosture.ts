// E-32: Cloud posture scanning — checks public misconfigurations in
// AWS/Azure/GCP accounts using read-only API calls. Requires stored
// credentials in cloud_credentials table.
//
// AWS S3 bucket policy checks, Azure storage account public access checks,
// and GCS bucket public access checks. Extended checks (IAM policy review
// beyond public-member bindings, network security groups, encryption-at-rest)
// are future work.
//
// AWS calls use SigV4-signed fetch (no SDK dependency) — the three S3
// APIs we need (ListBuckets, GetPublicAccessBlock, GetBucketPolicyStatus)
// are simple XML responses that don't need the full SDK. GCP has no
// equivalent simple request-signing scheme, so its service account
// authenticates via a self-signed JWT exchanged for an OAuth2 access token
// (RFC 7523), then calls the JSON Cloud Storage API directly — still no SDK
// dependency, just fetch + Node's crypto.
import { createHmac, createHash, createSign } from "crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { decryptCredentials } from "../credentialEncryption";
import type { Finding } from "./index";
import {
  AWS_PUBLIC_S3_BUCKET,
  AWS_PUBLIC_S3_POLICY,
  AWS_ACCOUNT_PUBLIC_ACCESS,
  AZURE_PUBLIC_BLOB,
  AZURE_HTTP_TRAFFIC,
  AZURE_WEAK_TLS,
  GCP_PUBLIC_ACCESS_PREVENTION,
  GCP_UNIFORM_ACCESS,
  GCP_PUBLIC_BUCKET,
  AWS_IAM_PASSWORD_POLICY,
  AWS_IAM_WEAK_PASSWORD_POLICY,
  AZURE_STORAGE_INFRA_ENCRYPTION,
} from "./remediationText";

const REQUEST_TIMEOUT_MS = 15_000;
const MAX_BUCKETS_TO_CHECK = 100;

export type CloudCheckResult =
  | { status: "checked"; findings: Finding[]; provider: string; /** checkIds this run couldn't read (findingLifecycle.ts). */ incompleteChecks?: string[] }
  | { status: "not_applicable"; note: string }
  | { status: "not_configured"; note: string }
  | { status: "error"; note: string; findings: Finding[] };

// What each check couldn't read goes in `incomplete`, so a refused credential
// or a timeout never marks last scan's findings fixed.
const AWS_BUCKET_IDS = ["cloudPosture.awsPublicS3", "cloudPosture.awsPublicS3Policy"];
const AZURE_IDS = ["cloudPosture.azurePublicBlob", "cloudPosture.azureHttpTraffic", "cloudPosture.azureWeakTls", "cloudPosture.azureInfraEncryption"];
const GCP_IDS = ["cloudPosture.gcpPublicAccessPrevention", "cloudPosture.gcpUniformAccess", "cloudPosture.gcpPublicBucket"];
const IDS_BY_PROVIDER: Record<string, string[]> = {
  aws: [...AWS_BUCKET_IDS, "cloudPosture.awsAccountPublicAccess", "cloudPosture.awsIamPasswordPolicy"],
  azure: AZURE_IDS,
  gcp: GCP_IDS,
};

// ---- AWS SigV4 signing helpers ---------------------------------------------

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

function sha256Hex(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

function getSignatureKey(secretKey: string, dateStamp: string, region: string, service: string): Buffer {
  const kDate = hmacSha256(`AWS4${secretKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, "aws4_request");
}

async function awsSignedFetch(
  url: string,
  credentials: { accessKeyId: string; secretAccessKey: string },
  region: string,
  service: string
): Promise<Response> {
  const parsedUrl = new URL(url);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const dateStamp = amzDate.slice(0, 8);

  const canonicalQuerystring = parsedUrl.searchParams.toString();
  const payloadHash = sha256Hex("");
  const canonicalHeaders = `host:${parsedUrl.host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";

  const canonicalRequest = [
    "GET",
    parsedUrl.pathname,
    canonicalQuerystring,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const signingKey = getSignatureKey(credentials.secretAccessKey, dateStamp, region, service);
  const signature = createHmac("sha256", signingKey).update(stringToSign).digest("hex");

  const authHeader = `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return fetch(url, {
    headers: {
      Authorization: authHeader,
      "x-amz-date": amzDate,
      "x-amz-content-sha256": payloadHash,
    },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
}

// ---- AWS S3 public bucket check --------------------------------------------

function extractXmlValues(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}>([^<]*)</${tag}>`, "g");
  const values: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) values.push(m[1]);
  return values;
}

function extractXmlBool(xml: string, tag: string): boolean | null {
  const match = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
  if (!match) return null;
  return match[1].toLowerCase() === "true";
}

export async function checkAwsPublicBuckets(credentials: {
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
}, incomplete: string[] = []): Promise<Finding[]> {
  const findings: Finding[] = [];
  const region = credentials.region || "us-east-1";

  try {
    // 1. ListBuckets — always goes to s3.amazonaws.com (global endpoint)
    const listRes = await awsSignedFetch(
      "https://s3.amazonaws.com/",
      credentials,
      "us-east-1",
      "s3"
    );
    if (!listRes.ok) {
      incomplete.push(...AWS_BUCKET_IDS);
      return findings;
    }
    const listXml = await listRes.text();

    const bucketNames = extractXmlValues(listXml, "Name");
    const bucketsToCheck = bucketNames.slice(0, MAX_BUCKETS_TO_CHECK);
    for (const b of bucketNames.slice(MAX_BUCKETS_TO_CHECK)) incomplete.push(...AWS_BUCKET_IDS.map((id) => `${id}:${b}`));

    // 2. For each bucket, check PublicAccessBlock and BucketPolicyStatus
    for (const bucket of bucketsToCheck) {
      try {
        // GetPublicAccessBlock
        const pabRes = await awsSignedFetch(
          `https://${bucket}.s3.${region}.amazonaws.com/?publicAccessBlock`,
          credentials,
          region,
          "s3"
        );

        if (pabRes.status === 404) {
          // No PublicAccessBlock configured at all — this is a finding
          findings.push({
            severity: "high",
            title: `AWS S3 bucket missing PublicAccessBlock: ${bucket}`,
            detail: `S3 bucket "${bucket}" has no PublicAccessBlock configuration. Without it, bucket policies and ACLs can grant public access.`,
            checkId: `cloudPosture.awsPublicS3:${bucket}`,
            remediation: AWS_PUBLIC_S3_BUCKET,
          });
          // Carry on to the policy: a bucket without the block is the one it matters most for.
        } else if (pabRes.ok) {
          const pabXml = await pabRes.text();
          const blockPublicAcls = extractXmlBool(pabXml, "BlockPublicAcls");
          const blockPublicPolicy = extractXmlBool(pabXml, "BlockPublicPolicy");
          const ignorePublicAcls = extractXmlBool(pabXml, "IgnorePublicAcls");
          const restrictPublicBuckets = extractXmlBool(pabXml, "RestrictPublicBuckets");

          if (!blockPublicAcls || !blockPublicPolicy || !ignorePublicAcls || !restrictPublicBuckets) {
            const missing: string[] = [];
            if (!blockPublicAcls) missing.push("BlockPublicAcls");
            if (!blockPublicPolicy) missing.push("BlockPublicPolicy");
            if (!ignorePublicAcls) missing.push("IgnorePublicAcls");
            if (!restrictPublicBuckets) missing.push("RestrictPublicBuckets");
            findings.push({
              severity: "high",
              title: `AWS S3 bucket has incomplete PublicAccessBlock: ${bucket}`,
              detail: `S3 bucket "${bucket}" does not have all four PublicAccessBlock settings enabled. Missing: ${missing.join(", ")}.`,
              checkId: `cloudPosture.awsPublicS3:${bucket}`,
              remediation: AWS_PUBLIC_S3_BUCKET,
            });
          }
        } else {
          incomplete.push(`cloudPosture.awsPublicS3:${bucket}`);
        }

        // GetBucketPolicyStatus — check if bucket policy grants public access
        const policyRes = await awsSignedFetch(
          `https://${bucket}.s3.${region}.amazonaws.com/?policyStatus`,
          credentials,
          region,
          "s3"
        );

        if (policyRes.ok) {
          const policyXml = await policyRes.text();
          const isPublic = extractXmlBool(policyXml, "IsPublic");
          if (isPublic === true) {
            findings.push({
              severity: "critical",
              title: `AWS S3 bucket policy allows public access: ${bucket}`,
              detail: `S3 bucket "${bucket}" has a bucket policy that grants public access. This may expose sensitive data to the internet.`,
              checkId: `cloudPosture.awsPublicS3Policy:${bucket}`,
              remediation: AWS_PUBLIC_S3_POLICY,
            });
          }
        } else if (policyRes.status !== 404) {
          // 404 is AWS saying the bucket has no policy.
          incomplete.push(`cloudPosture.awsPublicS3Policy:${bucket}`);
        }
      } catch {
        // Per-bucket errors (permissions, region mismatch): not looked at.
        incomplete.push(...AWS_BUCKET_IDS.map((id) => `${id}:${bucket}`));
      }
    }
  } catch {
    // ListBuckets failed — credential or network issue
    incomplete.push(...AWS_BUCKET_IDS);
  }
  return findings;
}

// ---- AWS IAM check: account-level S3 public access block -------------------

export async function checkAwsAccountPublicAccess(credentials: {
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
}, incomplete: string[] = []): Promise<Finding[]> {
  const findings: Finding[] = [];
  const region = credentials.region || "us-east-1";

  try {
    const res = await awsSignedFetch(
      `https://s3-control.${region}.amazonaws.com/v20180820/configuration/publicAccessBlock`,
      { ...credentials },
      region,
      "s3"
    );

    if (res.status === 404) {
      findings.push({
        severity: "high",
        title: "AWS account-level S3 PublicAccessBlock not configured",
        detail: "The AWS account does not have account-level S3 Block Public Access enabled. Individual buckets can be made public unless each one has its own block.",
        checkId: "cloudPosture.awsAccountPublicAccess",
        remediation: AWS_ACCOUNT_PUBLIC_ACCESS,
      });
    } else if (res.ok) {
      const xml = await res.text();
      const blockAll = extractXmlBool(xml, "BlockPublicAcls") &&
        extractXmlBool(xml, "BlockPublicPolicy") &&
        extractXmlBool(xml, "IgnorePublicAcls") &&
        extractXmlBool(xml, "RestrictPublicBuckets");

      if (!blockAll) {
        findings.push({
          severity: "medium",
          title: "AWS account-level S3 PublicAccessBlock is incomplete",
          detail: "The AWS account has S3 Block Public Access configured but not all four settings are enabled.",
          checkId: "cloudPosture.awsAccountPublicAccess",
          remediation: AWS_ACCOUNT_PUBLIC_ACCESS,
        });
      }
    } else {
      incomplete.push("cloudPosture.awsAccountPublicAccess");
    }
  } catch {
    // s3-control API may not be available
    incomplete.push("cloudPosture.awsAccountPublicAccess");
  }
  return findings;
}

// ---- AWS IAM account password policy (SCALE-3) -----------------------------
//
// Reuses awsSignedFetch exactly as the s3-control check does (global IAM
// endpoint, signed us-east-1/iam, GET query API). GetAccountPasswordPolicy
// returns 404 (NoSuchEntity) when no policy exists at all. Evidence discipline:
// a finding is pushed only on a positive 404 ("no policy") or a parsed policy
// that is genuinely weak; any other/failed response stays silent.
export async function checkAwsPasswordPolicy(credentials: {
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
}, incomplete: string[] = []): Promise<Finding[]> {
  const findings: Finding[] = [];
  try {
    const res = await awsSignedFetch(
      "https://iam.amazonaws.com/?Action=GetAccountPasswordPolicy&Version=2010-05-08",
      { ...credentials },
      "us-east-1",
      "iam",
    );

    if (res.status === 404) {
      findings.push({
        severity: "medium",
        title: "AWS account has no IAM password policy",
        detail: "No IAM account password policy is set, so console users can choose weak passwords with no length, complexity, expiry or reuse requirements.",
        checkId: "cloudPosture.awsIamPasswordPolicy",
        remediation: AWS_IAM_PASSWORD_POLICY,
      });
      return findings;
    }
    if (!res.ok) {
      incomplete.push("cloudPosture.awsIamPasswordPolicy");
      return findings;
    }

    const xml = await res.text();
    const minLen = Number(extractXmlValues(xml, "MinimumPasswordLength")[0] ?? "0");
    const maxAge = extractXmlBool(xml, "ExpirePasswords");
    const reusePrevention = extractXmlValues(xml, "PasswordReusePrevention")[0];

    const weaknesses: string[] = [];
    if (minLen > 0 && minLen < 14) weaknesses.push(`minimum length is ${minLen} (recommend ≥14)`);
    if (maxAge === false) weaknesses.push("passwords never expire");
    if (!reusePrevention) weaknesses.push("no password-reuse prevention");

    if (weaknesses.length > 0) {
      findings.push({
        severity: "low",
        title: "AWS IAM password policy is weaker than recommended",
        detail: `The IAM account password policy exists but: ${weaknesses.join("; ")}.`,
        checkId: "cloudPosture.awsIamPasswordPolicy",
        remediation: AWS_IAM_WEAK_PASSWORD_POLICY,
      });
    }
  } catch {
    // IAM not reachable or creds lack iam:GetAccountPasswordPolicy.
    incomplete.push("cloudPosture.awsIamPasswordPolicy");
  }
  return findings;
}

// ---- Azure storage public access check -------------------------------------

export async function checkAzurePublicStorage(credentials: {
  tenantId: string;
  clientId: string;
  clientSecret: string;
  subscriptionId: string;
}, incomplete: string[] = []): Promise<Finding[]> {
  const findings: Finding[] = [];
  try {
    const tokenRes = await fetch(
      `https://login.microsoftonline.com/${credentials.tenantId}/oauth2/v2.0/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "client_credentials",
          client_id: credentials.clientId,
          client_secret: credentials.clientSecret,
          scope: "https://management.azure.com/.default",
        }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }
    );
    if (!tokenRes.ok) {
      incomplete.push(...AZURE_IDS);
      return findings;
    }
    const { access_token } = (await tokenRes.json()) as { access_token: string };

    const storageRes = await fetch(
      `https://management.azure.com/subscriptions/${credentials.subscriptionId}/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01`,
      {
        headers: { Authorization: `Bearer ${access_token}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }
    );
    if (!storageRes.ok) {
      incomplete.push(...AZURE_IDS);
      return findings;
    }
    const { value: accounts } = (await storageRes.json()) as {
      value: Array<{
        name: string;
        properties?: {
          allowBlobPublicAccess?: boolean;
          minimumTlsVersion?: string;
          supportsHttpsTrafficOnly?: boolean;
          encryption?: { requireInfrastructureEncryption?: boolean };
        };
      }>;
    };

    for (const acct of accounts ?? []) {
      if (acct.properties?.allowBlobPublicAccess === true) {
        findings.push({
          severity: "high",
          title: `Azure Storage account allows public blob access: ${acct.name}`,
          detail: `Storage account "${acct.name}" has allowBlobPublicAccess enabled, meaning individual containers can be set to public.`,
          checkId: `cloudPosture.azurePublicBlob:${acct.name}`,
          remediation: AZURE_PUBLIC_BLOB,
        });
      }

      if (acct.properties?.supportsHttpsTrafficOnly === false) {
        findings.push({
          severity: "medium",
          title: `Azure Storage account allows HTTP traffic: ${acct.name}`,
          detail: `Storage account "${acct.name}" does not enforce HTTPS-only traffic. Data in transit may be intercepted.`,
          checkId: `cloudPosture.azureHttpTraffic:${acct.name}`,
          remediation: AZURE_HTTP_TRAFFIC,
        });
      }

      const tls = acct.properties?.minimumTlsVersion;
      if (tls && tls !== "TLS1_2") {
        findings.push({
          severity: "medium",
          title: `Azure Storage account allows weak TLS: ${acct.name}`,
          detail: `Storage account "${acct.name}" allows TLS version ${tls}. Minimum should be TLS 1.2.`,
          checkId: `cloudPosture.azureWeakTls:${acct.name}`,
          remediation: AZURE_WEAK_TLS,
        });
      }

      // Infrastructure (double) encryption at rest. Only flag an explicit
      // `false` — an absent field means the API view didn't include it, which
      // is not evidence either way (stay silent).
      if (acct.properties?.encryption?.requireInfrastructureEncryption === false) {
        findings.push({
          severity: "low",
          title: `Azure Storage account lacks infrastructure encryption: ${acct.name}`,
          detail: `Storage account "${acct.name}" is encrypted at rest with a single layer only; infrastructure (double) encryption is not enabled. Regulated workloads often require the second layer.`,
          checkId: `cloudPosture.azureInfraEncryption:${acct.name}`,
          remediation: AZURE_STORAGE_INFRA_ENCRYPTION,
        });
      }
    }
  } catch {
    // credential or network issue: not a finding, and not a clean result
    incomplete.push(...AZURE_IDS);
  }
  return findings;
}

// ---- GCP OAuth2 JWT-bearer token exchange -----------------------------------
//
// GCP has no simple "sign a GET request" scheme like AWS SigV4 — a service
// account authenticates by self-signing a JWT and exchanging it for a
// short-lived OAuth2 access token (RFC 7523), which is then sent as a normal
// Bearer token on subsequent calls.

/** Base64url encode (no padding), per RFC 4648 §5 — used for the JWT header/claims/signature. */
export function base64UrlEncode(input: Buffer | string): string {
  const base64 = Buffer.isBuffer(input) ? input.toString("base64") : Buffer.from(input).toString("base64");
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function getGcpAccessToken(serviceAccountKeyJson: string): Promise<string | null> {
  try {
    const key = JSON.parse(serviceAccountKeyJson) as {
      client_email?: string;
      private_key?: string;
      token_uri?: string;
    };
    const clientEmail = key.client_email;
    const privateKey = key.private_key;
    const tokenUri = key.token_uri || "https://oauth2.googleapis.com/token";
    if (!clientEmail || !privateKey) return null;

    const nowSeconds = Math.floor(Date.now() / 1000);
    const header = { alg: "RS256", typ: "JWT" };
    const claims = {
      iss: clientEmail,
      scope: "https://www.googleapis.com/auth/devstorage.read_only",
      aud: tokenUri,
      exp: nowSeconds + 3600,
      iat: nowSeconds,
    };

    const headerB64 = base64UrlEncode(JSON.stringify(header));
    const claimsB64 = base64UrlEncode(JSON.stringify(claims));
    const signingInput = `${headerB64}.${claimsB64}`;

    const signatureB64 = createSign("RSA-SHA256").update(signingInput).sign(privateKey, "base64");
    const signatureB64Url = base64UrlEncode(Buffer.from(signatureB64, "base64"));

    const jwt = `${signingInput}.${signatureB64Url}`;

    const tokenRes = await fetch(tokenUri, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: jwt,
      }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (!tokenRes.ok) return null;
    const { access_token } = (await tokenRes.json()) as { access_token: string };
    return access_token ?? null;
  } catch {
    return null;
  }
}

// ---- GCS public bucket check -------------------------------------------------

export async function checkGcpPublicStorage(credentials: {
  projectId: string;
  serviceAccountKey: string;
}, incomplete: string[] = []): Promise<Finding[]> {
  const findings: Finding[] = [];

  const accessToken = await getGcpAccessToken(credentials.serviceAccountKey);
  if (!accessToken) {
    incomplete.push(...GCP_IDS);
    return findings;
  }

  try {
    const listRes = await fetch(
      `https://storage.googleapis.com/storage/v1/b?project=${encodeURIComponent(credentials.projectId)}&fields=items(name)`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }
    );
    if (!listRes.ok) {
      incomplete.push(...GCP_IDS);
      return findings;
    }
    const { items } = (await listRes.json()) as { items?: Array<{ name: string }> };
    const names = (items ?? []).map((b) => b.name);
    const buckets = names.slice(0, MAX_BUCKETS_TO_CHECK);
    for (const b of names.slice(MAX_BUCKETS_TO_CHECK)) incomplete.push(...GCP_IDS.map((id) => `${id}:${b}`));

    for (const bucket of buckets) {
      try {
        const metaRes = await fetch(
          `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bucket)}?fields=iamConfiguration`,
          {
            headers: { Authorization: `Bearer ${accessToken}` },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
          }
        );

        if (metaRes.ok) {
          const meta = (await metaRes.json()) as {
            iamConfiguration?: {
              publicAccessPrevention?: string;
              uniformBucketLevelAccess?: { enabled?: boolean };
            };
          };

          const pap = meta.iamConfiguration?.publicAccessPrevention;
          if (pap !== "enforced") {
            findings.push({
              severity: "high",
              title: `GCS bucket missing Public Access Prevention: ${bucket}`,
              detail: `GCS bucket "${bucket}" does not have Public Access Prevention enforced (current: ${pap ?? "inherited"}). Without it, IAM bindings or ACLs can grant public access.`,
              checkId: `cloudPosture.gcpPublicAccessPrevention:${bucket}`,
              remediation: GCP_PUBLIC_ACCESS_PREVENTION,
            });
          }

          if (meta.iamConfiguration?.uniformBucketLevelAccess?.enabled === false) {
            findings.push({
              severity: "medium",
              title: `GCS bucket uses legacy ACLs instead of uniform access: ${bucket}`,
              detail: `GCS bucket "${bucket}" has Uniform bucket-level access disabled, meaning legacy per-object ACLs can grant access that's harder to audit for public exposure.`,
              checkId: `cloudPosture.gcpUniformAccess:${bucket}`,
              remediation: GCP_UNIFORM_ACCESS,
            });
          }
        } else {
          incomplete.push(`cloudPosture.gcpPublicAccessPrevention:${bucket}`, `cloudPosture.gcpUniformAccess:${bucket}`);
        }

        const iamRes = await fetch(
          `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bucket)}/iam`,
          {
            headers: { Authorization: `Bearer ${accessToken}` },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
          }
        );

        if (iamRes.ok) {
          const iamPolicy = (await iamRes.json()) as {
            bindings?: Array<{ role: string; members?: string[] }>;
          };
          const isPublic = (iamPolicy.bindings ?? []).some((b) =>
            (b.members ?? []).some((m) => m === "allUsers" || m === "allAuthenticatedUsers")
          );
          if (isPublic) {
            findings.push({
              severity: "critical",
              title: `GCS bucket is publicly accessible: ${bucket}`,
              detail: `GCS bucket "${bucket}" has an IAM binding granting access to "allUsers" or "allAuthenticatedUsers". This exposes its contents to the internet.`,
              checkId: `cloudPosture.gcpPublicBucket:${bucket}`,
              remediation: GCP_PUBLIC_BUCKET,
            });
          }
        } else {
          incomplete.push(`cloudPosture.gcpPublicBucket:${bucket}`);
        }
      } catch {
        // Per-bucket errors (permissions, deleted bucket): not looked at.
        incomplete.push(...GCP_IDS.map((id) => `${id}:${bucket}`));
      }
    }
  } catch {
    // ListBuckets failed — credential or network issue
    incomplete.push(...GCP_IDS);
  }

  return findings;
}

// ---- Orchestrator ----------------------------------------------------------

export async function runCloudPostureChecks(
  supabaseAdmin: SupabaseClient,
  ownerId: string
): Promise<CloudCheckResult> {
  try {
    const { data: creds, error } = await supabaseAdmin
      .from("cloud_credentials")
      .select("provider, credentials_encrypted")
      .eq("owner", ownerId);
    if (error) return { status: "error", note: "The stored cloud credentials couldn't be read.", findings: [] };

    if (!creds || creds.length === 0) {
      return { status: "not_configured", note: "No cloud credentials stored" };
    }

    const allFindings: Finding[] = [];
    const incomplete: string[] = [];

    for (const cred of creds) {
      let credentials: Record<string, string>;
      try {
        credentials = decryptCredentials(cred.credentials_encrypted);
      } catch {
        // Can't decrypt (CREDENTIALS_ENC_KEY missing or rotated) — skip this
        // credential rather than failing the whole scan or exposing anything.
        incomplete.push(...(IDS_BY_PROVIDER[cred.provider] ?? []));
        continue;
      }
      if (cred.provider === "aws" && credentials.accessKeyId) {
        const awsCreds = credentials as Parameters<typeof checkAwsPublicBuckets>[0];
        const [bucketFindings, accountFindings, passwordPolicyFindings] = await Promise.all([
          checkAwsPublicBuckets(awsCreds, incomplete),
          checkAwsAccountPublicAccess(awsCreds, incomplete),
          checkAwsPasswordPolicy(awsCreds, incomplete),
        ]);
        allFindings.push(...bucketFindings, ...accountFindings, ...passwordPolicyFindings);
      } else if (cred.provider === "azure" && credentials.tenantId) {
        const f = await checkAzurePublicStorage(credentials as Parameters<typeof checkAzurePublicStorage>[0], incomplete);
        allFindings.push(...f);
      } else if (cred.provider === "gcp" && credentials.serviceAccountKey) {
        const f = await checkGcpPublicStorage(credentials as Parameters<typeof checkGcpPublicStorage>[0], incomplete);
        allFindings.push(...f);
      } else {
        // A stored credential missing the fields its check needs was not used.
        incomplete.push(...(IDS_BY_PROVIDER[cred.provider] ?? []));
      }
    }

    const provider = creds.map((c) => c.provider).join(",");
    const unread = new Set(incomplete);
    const all = creds.flatMap((c) => IDS_BY_PROVIDER[c.provider] ?? []);
    if (all.length > 0 && all.every((id) => unread.has(id))) {
      return { status: "error", note: `Nothing could be read from the connected cloud account (${provider}). Check the stored credentials are still valid.`, findings: [] };
    }
    return { status: "checked", findings: allFindings, provider, ...(unread.size ? { incompleteChecks: [...unread] } : {}) };
  } catch (err) {
    return { status: "error", note: (err as Error).message, findings: [] };
  }
}
