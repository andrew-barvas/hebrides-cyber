import { describe, expect, it } from "vitest";
import { signAwsGet } from "./awsSigV4";

const KEYS = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const AT = new Date("2015-08-30T12:36:00Z");

describe("signAwsGet", () => {
  it("sorts and encodes the query the way AWS does before signing", () => {
    const a = signAwsGet("https://ec2.eu-west-2.amazonaws.com/?Version=1&Action=X&Marker=a%2B%2F%3D%20*", KEYS, "eu-west-2", "ec2", AT);
    const b = signAwsGet("https://ec2.eu-west-2.amazonaws.com/?Marker=a%2B%2F%3D+*&Action=X&Version=1", KEYS, "eu-west-2", "ec2", AT);
    expect(a.url).toBe("https://ec2.eu-west-2.amazonaws.com/?Action=X&Marker=a%2B%2F%3D%20%2A&Version=1");
    expect(b).toEqual(a);
  });

  it("signs a role's session token", () => {
    const signed = signAwsGet("https://s3.amazonaws.com/", { ...KEYS, sessionToken: "tok" }, "us-east-1", "s3", AT);
    expect(signed.headers["x-amz-security-token"]).toBe("tok");
    expect(signed.headers.Authorization).toContain("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token");
  });

  // S3's documented "GET Bucket (List Objects)"-style example, from "Signature
  // Calculations for the Authorization Header": GET Bucket Lifecycle.
  it("matches AWS's published example", () => {
    const signed = signAwsGet("https://examplebucket.s3.amazonaws.com/?lifecycle", { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" }, "us-east-1", "s3", new Date("2013-05-24T00:00:00Z"));
    expect(signed.headers.Authorization).toContain("Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");
  });
});
