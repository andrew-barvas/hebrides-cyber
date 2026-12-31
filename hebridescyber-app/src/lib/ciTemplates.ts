// The CI files customers download from /ci/ (public/ci/): one scan-gate
// script and a template per CI system that runs it. Listed once here for
// the /docs/ci page and its tests. Server-only. ciFiles.json is a copy of the
// folder, which ciFiles.test.ts keeps equal to what /ci/<file> serves.
import { createHash } from "node:crypto";
import files from "./ciFiles.json";

export const CI_SCRIPT = "hebrides-scan.sh";

export type CiTemplate = {
  id: string;
  name: string;
  /** File name under public/ci/, served at /ci/<file>. */
  file: string;
  /** Where it goes in the customer's repository. */
  saveAs: string;
  /** Where the API key is stored as a secret in that CI system. */
  secret: string;
};

export const CI_TEMPLATES: CiTemplate[] = [
  { id: "github-actions", name: "GitHub Actions", file: "github-actions.yml", saveAs: ".github/workflows/security-scan.yml", secret: "Settings → Secrets and variables → Actions" },
  { id: "gitlab", name: "GitLab CI", file: "gitlab-ci.yml", saveAs: ".gitlab-ci.yml (add the job, or include the file)", secret: "Settings → CI/CD → Variables (masked)" },
  { id: "azure-devops", name: "Azure DevOps", file: "azure-pipelines.yml", saveAs: "azure-pipelines.yml", secret: "Pipeline → Variables (keep this value secret)" },
  { id: "bitbucket", name: "Bitbucket Pipelines", file: "bitbucket-pipelines.yml", saveAs: "bitbucket-pipelines.yml", secret: "Repository settings → Repository variables (secured)" },
  { id: "jenkins", name: "Jenkins", file: "jenkinsfile.groovy", saveAs: "Jenkinsfile", secret: "Credentials → Secret text, id hebrides-cyber-api-key" },
];

export function readCiFile(file: string): string {
  const text = (files as Record<string, string>)[file];
  if (text === undefined) throw new Error(`${file} isn't in ciFiles.json`);
  return text;
}

/** SHA-256 of the file's bytes as served, for customers to check their copy. */
export function ciFileSha256(file: string): string {
  return createHash("sha256").update(readCiFile(file)).digest("hex");
}
