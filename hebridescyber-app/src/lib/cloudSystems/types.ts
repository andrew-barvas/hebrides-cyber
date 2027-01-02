// The systems a connected cloud account says are open to the internet (SC-35).
// Pure, so browser code can import it.

/** Each list we read, with the name its provider gives the service. */
export const CLOUD_SERVICES = {
  "azure-public-ip": "Azure public IP addresses",
  "azure-app-service": "Azure App Service",
  "azure-static-web": "Azure Static Web Apps",
  "azure-container-apps": "Azure Container Apps",
  "azure-aks": "Azure Kubernetes Service",
  "azure-front-door": "Azure Front Door and CDN",
  "azure-api": "Azure API Management",
  "azure-database": "Azure databases",
  "azure-storage": "Azure Storage",
  "aws-ec2": "Amazon EC2",
  "aws-load-balancer": "AWS load balancers",
  "aws-cloudfront": "Amazon CloudFront",
  "aws-rds": "Amazon RDS",
  "aws-s3": "Amazon S3",
  "aws-route53": "Amazon Route 53 DNS",
  "cloudflare-dns": "Cloudflare DNS",
} as const;
export type CloudService = keyof typeof CLOUD_SERVICES;

export const isCloudService = (v: unknown): v is CloudService => typeof v === "string" && Object.hasOwn(CLOUD_SERVICES, v);

export type CloudSystem = { host: string; service: CloudService; /** What the customer calls it, and where it runs. */ name: string };

/** Everything we ask AWS for, here and in the posture checks (scanners/cloudPosture.ts). All read-only. */
export const AWS_READ_ACTIONS = [
  "cloudfront:ListDistributions",
  "ec2:DescribeAddresses",
  "ec2:DescribeInstances",
  "ec2:DescribeRegions",
  "elasticloadbalancing:DescribeLoadBalancers",
  "iam:GetAccountPasswordPolicy",
  "rds:DescribeDBInstances",
  "route53:ListHostedZones",
  "route53:ListResourceRecordSets",
  "s3:GetAccountPublicAccessBlock",
  "s3:GetBucketAcl",
  "s3:GetBucketPolicyStatus",
  "s3:GetBucketPublicAccessBlock",
  "s3:ListAllMyBuckets",
] as const;
export const AWS_READ_POLICY = JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: AWS_READ_ACTIONS, Resource: "*" }] }, null, 2);

export type CloudListing = {
  /** False when the account's details were refused, so nothing was read. */
  signedIn: boolean;
  systems: CloudSystem[];
  /** Services at least part of which couldn't be read. What they listed before still stands. */
  unread: CloudService[];
};

export type ListOptions = { fetchImpl?: typeof fetch; /** Ends the whole listing; what is left counts as unread. */ signal?: AbortSignal };
