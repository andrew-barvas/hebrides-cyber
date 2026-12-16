import { describe, expect, it } from "vitest";
import { hostOf } from "../findingLifecycle";
import { assetRef, clipLabel, deviceAssetKey, isAssetKind, kitAssetKey, MAX_LABEL_LENGTH, serviceKey, sourceIdOfKey, webHostKey } from "./keys";

describe("webHostKey", () => {
  it("lower-cases, drops the trailing dot and the port", () => {
    expect(webHostKey("WWW.Example.COM.")).toBe("www.example.com");
    expect(webHostKey("https://www.example.com:8443/path?q=1")).toBe("www.example.com");
    expect(webHostKey("  example.com  ")).toBe("example.com");
  });

  it("collapses http and https targets for one host into one key", () => {
    expect(webHostKey("http://example.com")).toBe(webHostKey("https://example.com/"));
  });

  it("gives internationalised names in their punycode form, as new URL does", () => {
    expect(webHostKey("https://bücher.example")).toBe("xn--bcher-kva.example");
    expect(webHostKey("bücher.example")).toBe("xn--bcher-kva.example");
  });

  it("keeps www and the bare domain as two assets", () => {
    expect(webHostKey("www.example.com")).not.toBe(webHostKey("example.com"));
  });

  it("agrees with the findings' host key for ordinary targets", () => {
    for (const url of ["https://a.example", "http://Sub.A.Example:8080/x"]) expect(webHostKey(url)).toBe(hostOf(url));
  });

  it("refuses what isn't a usable hostname", () => {
    for (const bad of [null, undefined, "", "   ", "http://", "http://[::1]/", "a..b", `${"a".repeat(250)}.com`, "exa mple.com", "ftp://"]) {
      expect(webHostKey(bad as string)).toBeNull();
    }
  });
});

describe("serviceKey", () => {
  it("builds host:port/proto with a normalised host", () => {
    expect(serviceKey("WWW.Example.com.", 3389, "TCP")).toBe("www.example.com:3389/tcp");
    expect(serviceKey("example.com", 53, "udp")).toBe("example.com:53/udp");
  });

  it("refuses bad ports, protocols and hosts", () => {
    expect(serviceKey("example.com", 0, "tcp")).toBeNull();
    expect(serviceKey("example.com", 65536, "tcp")).toBeNull();
    expect(serviceKey("example.com", 1.5, "tcp")).toBeNull();
    expect(serviceKey("example.com", 22, "sctp")).toBeNull();
    expect(serviceKey("", 22, "tcp")).toBeNull();
  });
});

describe("device and kit keys", () => {
  it("prefix the source row id, as Threat Watch does", () => {
    expect(deviceAssetKey("d1")).toBe("device:d1");
    expect(kitAssetKey("k1")).toBe("kit:k1");
    expect(sourceIdOfKey("device", "device:d1")).toBe("d1");
    expect(sourceIdOfKey("kit_item", "kit:k1")).toBe("k1");
    expect(sourceIdOfKey("kit_item", "device:d1")).toBeNull();
    expect(sourceIdOfKey("web_host", "example.com")).toBeNull();
  });
});

describe("helpers", () => {
  it("knows the kinds", () => {
    expect(isAssetKind("web_host")).toBe(true);
    expect(isAssetKind("cloud_account")).toBe(false);
    expect(isAssetKind(3)).toBe(false);
  });

  it("makes one ref per kind and key", () => {
    expect(assetRef("web_host", "a.example")).toBe("web_host|a.example");
  });

  it("clips a long label without splitting an emoji", () => {
    expect(clipLabel("  short  ")).toBe("short");
    const long = "😀".repeat(MAX_LABEL_LENGTH + 5);
    const clipped = clipLabel(long);
    expect(Array.from(clipped)).toHaveLength(MAX_LABEL_LENGTH);
    expect(clipped.endsWith("…")).toBe(true);
  });
});
