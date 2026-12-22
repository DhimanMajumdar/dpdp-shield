import { describe, expect, it } from "vitest";
import {
  DEFAULT_PRIVACY_POLICY,
  DetectedSpan,
  PrivacyPolicy,
  evaluatePolicy,
  loadPrivacyPolicy,
  validatePrivacyPolicy,
} from "../src/services/policyEngine";

function span(
  entity_type: string,
  start = 0,
  end = 10,
  score = 0.85
): DetectedSpan {
  return { entity_type, start, end, score };
}

describe("loadPrivacyPolicy & validatePrivacyPolicy", () => {
  it("returns default policy when no configuration is provided", () => {
    expect(loadPrivacyPolicy()).toEqual({
      version: "1.0",
      defaultAction: "mask",
      entities: {},
    });
    expect(loadPrivacyPolicy("   ")).toEqual(DEFAULT_PRIVACY_POLICY);
  });

  it("loads and validates a complete custom policy JSON", () => {
    const raw = JSON.stringify({
      version: "1.0",
      defaultAction: "mask",
      entities: {
        IN_AADHAAR: "block",
        IN_PAN: "mask",
        IN_PHONE: "mask",
        IN_ADDRESS: "mask",
        EMAIL_ADDRESS: "mask",
        PERSON: "allow",
      },
    });

    const policy = loadPrivacyPolicy(raw);

    expect(policy).toEqual({
      version: "1.0",
      defaultAction: "mask",
      entities: {
        IN_AADHAAR: "block",
        IN_PAN: "mask",
        IN_PHONE: "mask",
        IN_ADDRESS: "mask",
        EMAIL_ADDRESS: "mask",
        PERSON: "allow",
      },
    });
  });

  it("rejects malformed JSON, invalid version, unknown keys, and invalid actions", () => {
    expect(() => loadPrivacyPolicy("{bad-json")).toThrow(/JSON/i);

    const invalidPolicies: unknown[] = [
      null,
      [],
      "string",
      { version: "2.0", defaultAction: "mask", entities: {} },
      { version: "1.0", defaultAction: "drop", entities: {} },
      { version: "1.0", defaultAction: "mask" },
      { version: "1.0", defaultAction: "mask", entities: [] },
      { version: "1.0", defaultAction: "mask", entities: {}, extra: true },
      {
        version: "1.0",
        defaultAction: "mask",
        entities: { US_SSN: "block" },
      },
      {
        version: "1.0",
        defaultAction: "mask",
        entities: { IN_PAN: "redact" },
      },
    ];

    for (const invalid of invalidPolicies) {
      expect(() => validatePrivacyPolicy(invalid)).toThrow();
    }
  });
});

describe("evaluatePolicy", () => {
  it("masks all supported entities under the default policy", () => {
    const detected = [
      span("PERSON", 0, 10),
      span("IN_PAN", 15, 25),
      span("EMAIL_ADDRESS", 30, 50),
    ];

    const result = evaluatePolicy(DEFAULT_PRIVACY_POLICY, detected);

    expect(result).toEqual({
      decision: "mask",
      blockedEntities: [],
      entitiesToMask: ["EMAIL_ADDRESS", "IN_PAN", "PERSON"],
      allowedEntities: [],
    });
  });

  it("handles allow, mask, and block actions and defaultAction fallback", () => {
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "block",
      entities: {
        PERSON: "allow",
        IN_PAN: "mask",
      },
    };

    expect(evaluatePolicy(policy, [span("PERSON")])).toEqual({
      decision: "allow",
      blockedEntities: [],
      entitiesToMask: [],
      allowedEntities: ["PERSON"],
    });

    expect(evaluatePolicy(policy, [span("PERSON"), span("IN_PAN")])).toEqual({
      decision: "mask",
      blockedEntities: [],
      entitiesToMask: ["IN_PAN"],
      allowedEntities: ["PERSON"],
    });

    // EMAIL_ADDRESS is not listed in entities, so it falls back to defaultAction ("block")
    expect(evaluatePolicy(policy, [span("EMAIL_ADDRESS")])).toEqual({
      decision: "block",
      blockedEntities: ["EMAIL_ADDRESS"],
      entitiesToMask: [],
      allowedEntities: [],
    });
  });

  it("enforces block > mask > allow precedence including overlapping spans", () => {
    const policy = loadPrivacyPolicy(
      JSON.stringify({
        version: "1.0",
        defaultAction: "mask",
        entities: {
          IN_ADDRESS: "allow",
          IN_AADHAAR: "block",
          IN_PAN: "mask",
        },
      })
    );

    // IN_AADHAAR [10, 22) overlaps with IN_ADDRESS [0, 40) -> block still wins
    const detected = [
      span("IN_ADDRESS", 0, 40, 0.9),
      span("IN_AADHAAR", 10, 22, 0.85),
      span("IN_PAN", 45, 55, 0.9),
    ];

    const result = evaluatePolicy(policy, detected);

    expect(result).toEqual({
      decision: "block",
      blockedEntities: ["IN_AADHAAR"],
      entitiesToMask: [],
      allowedEntities: [],
    });
  });

  it("deduplicates and sorts returned entity lists deterministically", () => {
    const policy = loadPrivacyPolicy(
      JSON.stringify({
        version: "1.0",
        defaultAction: "mask",
        entities: {
          PERSON: "allow",
        },
      })
    );

    const detected = [
      span("IN_PHONE", 50, 60),
      span("IN_PAN", 10, 20),
      span("IN_PHONE", 70, 80),
      span("PERSON", 0, 8),
      span("EMAIL_ADDRESS", 25, 45),
      span("PERSON", 90, 98),
    ];

    const first = evaluatePolicy(policy, detected);
    const second = evaluatePolicy(policy, detected);

    expect(first).toEqual(second);
    expect(first).toEqual({
      decision: "mask",
      blockedEntities: [],
      entitiesToMask: ["EMAIL_ADDRESS", "IN_PAN", "IN_PHONE"],
      allowedEntities: ["PERSON"],
    });
  });

  it("returns allow with empty lists when no entities are detected", () => {
    const strictPolicy = loadPrivacyPolicy(
      JSON.stringify({
        version: "1.0",
        defaultAction: "block",
        entities: {},
      })
    );

    expect(evaluatePolicy(strictPolicy, [])).toEqual({
      decision: "allow",
      blockedEntities: [],
      entitiesToMask: [],
      allowedEntities: [],
    });
  });

  it("rejects unknown detected entity types explicitly instead of allowing them", () => {
    const allowPolicy = loadPrivacyPolicy(
      JSON.stringify({
        version: "1.0",
        defaultAction: "allow",
        entities: {},
      })
    );

    expect(() =>
      evaluatePolicy(allowPolicy, [span("US_SSN", 0, 11)])
    ).toThrow(/Unsupported detected entity type/i);
  });

  it("does not mutate input policy or detected entity arrays", () => {
    const policy = loadPrivacyPolicy(
      JSON.stringify({
        version: "1.0",
        defaultAction: "mask",
        entities: { PERSON: "allow" },
      })
    );
    const detected: DetectedSpan[] = [
      span("IN_PAN", 10, 20),
      span("PERSON", 0, 8),
    ];
    const detectedSnapshot = JSON.stringify(detected);
    const policySnapshot = JSON.stringify(policy);

    evaluatePolicy(policy, detected);

    expect(JSON.stringify(detected)).toBe(detectedSnapshot);
    expect(JSON.stringify(policy)).toBe(policySnapshot);
  });
});
