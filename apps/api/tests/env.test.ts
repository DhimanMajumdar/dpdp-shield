import { afterEach, describe, expect, it } from "vitest";
import { loadEnv } from "../src/config/env";

describe("loadEnv", () => {
  const originalEnv = { ...process.env };

  afterEach(() => {
    process.env = { ...originalEnv };
  });

  it("loads defaults and normalizes PII_SERVICE_URL with path prefix", () => {
    delete process.env.API_PORT;
    process.env.PII_SERVICE_URL = "http://pii-detector:8000/api///";
    process.env.PII_SERVICE_TIMEOUT_MS = "3500";

    const env = loadEnv();

    expect(env.port).toBe(3000);
    expect(env.piiServiceUrl).toBe("http://pii-detector:8000/api");
    expect(env.piiServiceTimeoutMs).toBe(3500);
    expect(env.privacyPolicy).toEqual({
      version: "1.0",
      defaultAction: "mask",
      entities: {},
    });
  });

  it("loads and validates PRIVACY_POLICY_JSON when provided", () => {
    process.env.PRIVACY_POLICY_JSON = JSON.stringify({
      version: "1.0",
      defaultAction: "mask",
      entities: { IN_AADHAAR: "block", PERSON: "allow" },
    });

    const env = loadEnv();
    expect(env.privacyPolicy).toEqual({
      version: "1.0",
      defaultAction: "mask",
      entities: { IN_AADHAAR: "block", PERSON: "allow" },
    });

    process.env.PRIVACY_POLICY_JSON = "{invalid-json";
    expect(() => loadEnv()).toThrow(/PRIVACY_POLICY_JSON/i);
  });

  it("rejects invalid API_PORT, PII_SERVICE_URL, and PII_SERVICE_TIMEOUT_MS without leaking URLs", () => {
    process.env.API_PORT = "70000";
    expect(() => loadEnv()).toThrow(/API_PORT/);

    process.env.API_PORT = "3000";
    process.env.PII_SERVICE_URL = "not-a-url";
    expect(() => loadEnv()).toThrow(/PII_SERVICE_URL/);

    process.env.PII_SERVICE_URL = "ftp://localhost:8000";
    expect(() => loadEnv()).toThrow(/PII_SERVICE_URL protocol/);

    const credUrl = "http://admin:supersecret@localhost:8000";
    process.env.PII_SERVICE_URL = credUrl;
    expect(() => loadEnv()).toThrow(/credentials/);
    try {
      loadEnv();
    } catch (err) {
      expect((err as Error).message).not.toContain("admin");
      expect((err as Error).message).not.toContain("supersecret");
      expect((err as Error).message).not.toContain(credUrl);
    }

    process.env.PII_SERVICE_URL = "http://localhost:8000?token=abc";
    expect(() => loadEnv()).toThrow(/query strings or fragments/);

    process.env.PII_SERVICE_URL = "http://localhost:8000#section";
    expect(() => loadEnv()).toThrow(/query strings or fragments/);

    process.env.PII_SERVICE_URL = "http://localhost:8000";
    process.env.PII_SERVICE_TIMEOUT_MS = "50";
    expect(() => loadEnv()).toThrow(/PII_SERVICE_TIMEOUT_MS/);

    process.env.PII_SERVICE_TIMEOUT_MS = "5000";
    process.env.DATABASE_URL = "not-a-url";
    expect(() => loadEnv()).toThrow(/DATABASE_URL/);

    process.env.DATABASE_URL = "mysql://user:pass@localhost:3306/db";
    expect(() => loadEnv()).toThrow(/DATABASE_URL protocol/);

    const dbSecretUrl = "postgresql://dpdp:supersecretpass@localhost:5432";
    process.env.DATABASE_URL = dbSecretUrl;
    expect(() => loadEnv()).toThrow(/database name/);
    try {
      loadEnv();
    } catch (err) {
      expect((err as Error).message).not.toContain("supersecretpass");
      expect((err as Error).message).not.toContain(dbSecretUrl);
    }
  });
});
