import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app";
import { AuditLogInput, AuditLogger } from "../src/services/auditService";
import {
  DetectRequestPayload,
  MaskRequestPayload,
  PiiClient,
  PiiServiceInvalidResponseError,
  PiiServiceTimeoutError,
  PiiServiceUnavailableError,
  PiiServiceUpstreamError,
  SUPPORTED_ENTITIES,
  SupportedEntity,
} from "../src/services/piiClient";
import { PrivacyPolicy } from "../src/services/policyEngine";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function createSpyAuditLogger(): {
  auditLogger: AuditLogger;
  events: AuditLogInput[];
} {
  const events: AuditLogInput[] = [];
  return {
    events,
    auditLogger: {
      record: async (entry) => {
        events.push(entry);
      },
    },
  };
}

describe("POST /v1/mask", () => {
  it("returns masked text and metadata from detector", async () => {
    const mockClient: PiiClient = {
      detect: async () => ({
        entities: [
          {
            entity_type: "IN_PAN",
            start: 4,
            end: 14,
            score: 0.55,
          },
        ],
      }),
      mask: async () => ({
        masked_text: "PAN <IN_PAN>.",
        entities: [
          {
            entity_type: "IN_PAN",
            start: 4,
            end: 14,
            score: 0.55,
            placeholder: "<IN_PAN>",
          },
        ],
        entity_counts: { IN_PAN: 1 },
      }),
    };

    const app = buildApp({ piiClient: mockClient });
    const response = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: {
        text: "PAN ABCPE1234F.",
        score_threshold: 0.4,
        entities: ["IN_PAN"],
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      masked_text: "PAN <IN_PAN>.",
      entities: [
        {
          entity_type: "IN_PAN",
          start: 4,
          end: 14,
          score: 0.55,
          placeholder: "<IN_PAN>",
        },
      ],
      entity_counts: { IN_PAN: 1 },
    });

    await app.close();
  });

  it("rejects unknown properties, invalid types, and blank/oversized text without leaking raw PII", async () => {
    const mockClient: PiiClient = {
      detect: async () => ({ entities: [] }),
      mask: async () => {
        throw new Error("Should not be called on invalid input");
      },
    };
    const app = buildApp({ piiClient: mockClient });
    const rawPan = "ABCPE1234F";

    const unknownProp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}`, extra_field: "unexpected" },
    });
    const boolThreshold = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}`, score_threshold: true },
    });
    const stringThreshold = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}`, score_threshold: "0.5" },
    });
    const badEntity = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}`, entities: ["UNKNOWN_TYPE"] },
    });
    const blankText = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "   \n\t  " },
    });
    const oversizedText = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `${rawPan}${"A".repeat(50000)}` },
    });

    for (const resp of [
      unknownProp,
      boolThreshold,
      stringThreshold,
      badEntity,
      blankText,
      oversizedText,
    ]) {
      expect(resp.statusCode).toBe(400);
      expect(resp.body).not.toContain(rawPan);
    }

    await app.close();
  });

  it("maps timeout, unavailable, and upstream/malformed errors safely without leaking PII", async () => {
    const rawPan = "ABCPE1234F";
    const cases: Array<{ err: Error; expectedStatus: number }> = [
      { err: new PiiServiceTimeoutError(), expectedStatus: 504 },
      { err: new PiiServiceUnavailableError(), expectedStatus: 503 },
      { err: new PiiServiceInvalidResponseError("bad"), expectedStatus: 502 },
      { err: new PiiServiceUpstreamError(500), expectedStatus: 502 },
    ];

    for (const { err, expectedStatus } of cases) {
      const app = buildApp({
        piiClient: {
          detect: async () => ({
            entities: [
              { entity_type: "IN_PAN", start: 4, end: 14, score: 0.55 },
            ],
          }),
          mask: async () => {
            throw err;
          },
        },
      });

      const resp = await app.inject({
        method: "POST",
        url: "/v1/mask",
        payload: { text: `PAN ${rawPan}` },
      });

      expect(resp.statusCode).toBe(expectedStatus);
      expect(resp.body).not.toContain(rawPan);
      await app.close();
    }
  });

  it("preserves GET /health regression", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const app = buildApp({ auditLogger });
    const response = await app.inject({
      method: "GET",
      url: "/health",
    });

    expect(response.statusCode).toBe(200);
    expect((response.json() as { status: string }).status).toBe("ok");
    expect(events).toHaveLength(0);

    await app.close();
  });

  it("audits successful masking with server-generated requestId and ignores client header", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const app = buildApp({
      auditLogger,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_PAN", start: 4, end: 14, score: 0.55 },
          ],
        }),
        mask: async () => ({
          masked_text: "PAN <IN_PAN>.",
          entities: [
            {
              entity_type: "IN_PAN",
              start: 4,
              end: 14,
              score: 0.55,
              placeholder: "<IN_PAN>",
            },
          ],
          entity_counts: { IN_PAN: 1 },
        }),
      },
    });

    const response = await app.inject({
      method: "POST",
      url: "/v1/mask",
      headers: {
        "x-request-id": "client-spoofed-id",
      },
      payload: { text: "PAN ABCPE1234F." },
    });

    expect(response.statusCode).toBe(200);
    expect(events).toHaveLength(1);
    expect(events[0].requestId).toMatch(UUID_REGEX);
    expect(events[0].requestId).not.toBe("client-spoofed-id");
    expect(events[0].eventType).toBe("pii.mask");
    expect(events[0].outcome).toBe("success");
    expect(events[0].httpStatus).toBe(200);
    expect(events[0].durationMs).toBeGreaterThanOrEqual(0);
    expect(events[0].entityCounts).toEqual({ IN_PAN: 1 });
    expect(events[0].errorCategory).toBeNull();

    await app.close();
  });

  it("audits 400 validation, 413 payload-too-large, and upstream/unexpected failures once", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const app = buildApp({
      auditLogger,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_PAN", start: 4, end: 14, score: 0.55 },
          ],
        }),
        mask: async () => {
          throw new Error("unexpected boom");
        },
      },
    });

    // AJV validation failure (400)
    const badSchema = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "PAN ABCPE1234F", extra: true },
    });
    expect(badSchema.statusCode).toBe(400);

    // Malformed JSON (400)
    const badJson = await app.inject({
      method: "POST",
      url: "/v1/mask",
      headers: { "content-type": "application/json" },
      payload: "{bad-json",
    });
    expect(badJson.statusCode).toBe(400);

    // Route-level whitespace validation (400)
    const blankText = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "   " },
    });
    expect(blankText.statusCode).toBe(400);

    // Payload exceeding Fastify's default 1 MiB bodyLimit (413)
    const tooLarge = await app.inject({
      method: "POST",
      url: "/v1/mask",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ text: "A".repeat(1_100_000) }),
    });
    expect(tooLarge.statusCode).toBe(413);

    // Unexpected 500 error in route handler
    const unexpected = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "PAN ABCPE1234F" },
    });
    expect(unexpected.statusCode).toBe(500);

    expect(events).toHaveLength(5);
    expect(events.map((e) => [e.httpStatus, e.errorCategory, e.entityCounts])).toEqual([
      [400, "validation_error", {}],
      [400, "validation_error", {}],
      [400, "validation_error", {}],
      [413, "validation_error", {}],
      [500, "internal_error", {}],
    ]);

    await app.close();
  });

  it("audits mapped detector errors with exact categories", async () => {
    const cases: Array<{ err: Error; status: number; category: string }> = [
      { err: new PiiServiceTimeoutError(), status: 504, category: "pii_service_timeout" },
      { err: new PiiServiceUnavailableError(), status: 503, category: "pii_service_unavailable" },
      { err: new PiiServiceInvalidResponseError("bad"), status: 502, category: "pii_service_invalid_response" },
      { err: new PiiServiceUpstreamError(500), status: 502, category: "pii_service_error" },
    ];

    for (const { err, status, category } of cases) {
      const { auditLogger, events } = createSpyAuditLogger();
      const app = buildApp({
        auditLogger,
        piiClient: {
          detect: async () => ({
            entities: [
              { entity_type: "IN_PAN", start: 4, end: 14, score: 0.55 },
            ],
          }),
          mask: async () => {
            throw err;
          },
        },
      });

      const resp = await app.inject({
        method: "POST",
        url: "/v1/mask",
        payload: { text: "PAN ABCPE1234F" },
      });

      expect(resp.statusCode).toBe(status);
      expect(events).toHaveLength(1);
      expect(events[0].outcome).toBe("failure");
      expect(events[0].httpStatus).toBe(status);
      expect(events[0].errorCategory).toBe(category);
      expect(events[0].entityCounts).toEqual({});

      await app.close();
    }
  });

  it("preserves fail-open behavior when audit persistence fails", async () => {
    const failingAuditLogger: AuditLogger = {
      record: async () => {
        throw new Error("PostgreSQL connection refused");
      },
    };
    const rawPan = "ABCPE1234F";

    const app = buildApp({
      auditLogger: failingAuditLogger,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_PAN", start: 4, end: 14, score: 0.55 },
          ],
        }),
        mask: async () => ({
          masked_text: "PAN <IN_PAN>.",
          entities: [
            {
              entity_type: "IN_PAN",
              start: 4,
              end: 14,
              score: 0.55,
              placeholder: "<IN_PAN>",
            },
          ],
          entity_counts: { IN_PAN: 1 },
        }),
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}.` },
    });

    expect(resp.statusCode).toBe(200);
    expect(resp.json()).toEqual({
      masked_text: "PAN <IN_PAN>.",
      entities: [
        {
          entity_type: "IN_PAN",
          start: 4,
          end: 14,
          score: 0.55,
          placeholder: "<IN_PAN>",
        },
      ],
      entity_counts: { IN_PAN: 1 },
    });
    expect(resp.body).not.toContain(rawPan);

    await app.close();
  });

  it("preserves fail-open behavior on upstream failure when audit persistence fails", async () => {
    const dbErrorText = "PostgreSQL connection refused";
    const failingAuditLogger: AuditLogger = {
      record: async () => {
        throw new Error(dbErrorText);
      },
    };
    const rawPan = "ABCPE1234F";

    const app = buildApp({
      auditLogger: failingAuditLogger,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_PAN", start: 4, end: 14, score: 0.55 },
          ],
        }),
        mask: async () => {
          throw new PiiServiceTimeoutError();
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}.` },
    });

    expect(resp.statusCode).toBe(504);
    expect(resp.json()).toEqual({
      error: "pii_service_timeout",
      message: "PII detection service timed out.",
    });
    expect(resp.body).not.toContain(rawPan);
    expect(resp.body).not.toContain(dbErrorText);

    await app.close();
  });

  it("masks all detected entities under the default policy", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const maskPayloads: MaskRequestPayload[] = [];

    const app = buildApp({
      auditLogger,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_PAN", start: 4, end: 14, score: 0.85 },
            { entity_type: "EMAIL_ADDRESS", start: 21, end: 37, score: 0.95 },
          ],
        }),
        mask: async (payload) => {
          maskPayloads.push(payload);
          return {
            masked_text: "PAN <IN_PAN>, email <EMAIL_ADDRESS>.",
            entities: [
              {
                entity_type: "IN_PAN",
                start: 4,
                end: 14,
                score: 0.85,
                placeholder: "<IN_PAN>",
              },
              {
                entity_type: "EMAIL_ADDRESS",
                start: 21,
                end: 37,
                score: 0.95,
                placeholder: "<EMAIL_ADDRESS>",
              },
            ],
            entity_counts: { IN_PAN: 1, EMAIL_ADDRESS: 1 },
          };
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "PAN ABCPE1234F, email user@example.com." },
    });

    expect(resp.statusCode).toBe(200);
    expect(maskPayloads).toHaveLength(1);
    expect(maskPayloads[0].entities).toEqual(["EMAIL_ADDRESS", "IN_PAN"]);
    expect(events).toHaveLength(1);
    expect(events[0].outcome).toBe("success");
    expect(events[0].entityCounts).toEqual({ IN_PAN: 1, EMAIL_ADDRESS: 1 });

    await app.close();
  });

  it("skips /mask and preserves original text for allow-only or empty detections", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    let maskCalls = 0;
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "mask",
      entities: { PERSON: "allow" },
    };

    const app = buildApp({
      auditLogger,
      privacyPolicy: policy,
      piiClient: {
        detect: async () => ({
          entities: [{ entity_type: "PERSON", start: 6, end: 17, score: 0.85 }],
        }),
        mask: async () => {
          maskCalls += 1;
          throw new Error("/mask should not be called for allow-only");
        },
      },
    });

    const allowResp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "Hello Aarav Sharma" },
    });

    expect(allowResp.statusCode).toBe(200);
    expect(allowResp.json()).toEqual({
      masked_text: "Hello Aarav Sharma",
      entities: [],
      entity_counts: {},
    });
    expect(maskCalls).toBe(0);
    expect(events).toHaveLength(1);
    expect(events[0].outcome).toBe("success");
    expect(events[0].httpStatus).toBe(200);
    expect(events[0].entityCounts).toEqual({});
    expect(events[0].errorCategory).toBeNull();

    await app.close();
  });

  it("masks only entities configured for masking and preserves allowed entities", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const maskPayloads: MaskRequestPayload[] = [];
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "mask",
      entities: {
        PERSON: "allow",
        IN_PAN: "mask",
        EMAIL_ADDRESS: "mask",
      },
    };

    const app = buildApp({
      auditLogger,
      privacyPolicy: policy,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "PERSON", start: 0, end: 12, score: 0.85 },
            { entity_type: "IN_PAN", start: 21, end: 31, score: 0.85 },
            { entity_type: "EMAIL_ADDRESS", start: 33, end: 49, score: 0.95 },
          ],
        }),
        mask: async (payload) => {
          maskPayloads.push(payload);
          return {
            masked_text: "Aarav Sharma has PAN <IN_PAN>, <EMAIL_ADDRESS>.",
            entities: [
              {
                entity_type: "IN_PAN",
                start: 21,
                end: 31,
                score: 0.85,
                placeholder: "<IN_PAN>",
              },
              {
                entity_type: "EMAIL_ADDRESS",
                start: 33,
                end: 49,
                score: 0.95,
                placeholder: "<EMAIL_ADDRESS>",
              },
            ],
            entity_counts: { IN_PAN: 1, EMAIL_ADDRESS: 1 },
          };
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: {
        text: "Aarav Sharma has PAN ABCPE1234F, user@example.com.",
      },
    });

    expect(resp.statusCode).toBe(200);
    expect(maskPayloads).toHaveLength(1);
    expect(maskPayloads[0].entities).toEqual(["EMAIL_ADDRESS", "IN_PAN"]);
    expect(resp.json().masked_text).toContain("Aarav Sharma");
    expect(resp.json().masked_text).not.toContain("ABCPE1234F");
    expect(resp.json().masked_text).not.toContain("user@example.com");
    expect(events).toHaveLength(1);
    expect(events[0].outcome).toBe("success");
    expect(events[0].entityCounts).toEqual({ IN_PAN: 1, EMAIL_ADDRESS: 1 });

    await app.close();
  });

  it("blocks request when any detected entity has block precedence over mask and allow", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    let maskCalls = 0;
    const rawAadhaar = "2345 6789 0123";
    const rawPan = "ABCPE1234F";
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "mask",
      entities: {
        IN_AADHAAR: "block",
        IN_PAN: "mask",
        PERSON: "allow",
      },
    };

    const app = buildApp({
      auditLogger,
      privacyPolicy: policy,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "PERSON", start: 0, end: 12, score: 0.85 },
            { entity_type: "IN_PAN", start: 17, end: 27, score: 0.85 },
            { entity_type: "IN_AADHAAR", start: 36, end: 50, score: 0.9 },
          ],
        }),
        mask: async () => {
          maskCalls += 1;
          throw new Error("/mask should not be called when blocked");
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: {
        text: `Aarav Sharma PAN ${rawPan} Aadhaar ${rawAadhaar}`,
      },
    });

    expect(resp.statusCode).toBe(422);
    expect(resp.json()).toEqual({
      error: "policy_blocked",
      message: "Request blocked by privacy policy.",
      blocked_entities: ["IN_AADHAAR"],
    });
    expect(resp.body).not.toContain(rawAadhaar);
    expect(resp.body).not.toContain(rawPan);
    expect(resp.body).not.toContain("Aarav Sharma");
    expect(resp.body).not.toContain("defaultAction");
    expect(maskCalls).toBe(0);
    expect(events).toHaveLength(1);
    expect(events[0].outcome).toBe("failure");
    expect(events[0].httpStatus).toBe(422);
    expect(events[0].errorCategory).toBe("policy_blocked");
    expect(events[0].entityCounts).toEqual({});

    await app.close();
  });

  it("returns unique, sorted blocked_entities for multiple and duplicate blocked detections", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    let maskCalls = 0;
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "allow",
      entities: {
        IN_PAN: "block",
        IN_AADHAAR: "block",
      },
    };

    const app = buildApp({
      auditLogger,
      privacyPolicy: policy,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_PAN", start: 0, end: 10, score: 0.85 },
            { entity_type: "IN_AADHAAR", start: 11, end: 25, score: 0.9 },
            { entity_type: "IN_PAN", start: 26, end: 36, score: 0.8 },
          ],
        }),
        mask: async () => {
          maskCalls += 1;
          throw new Error("/mask should not be called when blocked");
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: "ABCPE1234F 2345 6789 0123 XYZPE5678G" },
    });

    expect(resp.statusCode).toBe(422);
    expect(resp.json()).toEqual({
      error: "policy_blocked",
      message: "Request blocked by privacy policy.",
      blocked_entities: ["IN_AADHAAR", "IN_PAN"],
    });
    expect(maskCalls).toBe(0);
    expect(events).toHaveLength(1);
    expect(events[0].errorCategory).toBe("policy_blocked");

    await app.close();
  });

  it("prevents caller entity filters from bypassing block rules", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const detectPayloads: DetectRequestPayload[] = [];
    let maskCalls = 0;
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "mask",
      entities: {
        IN_AADHAAR: "block",
      },
    };

    const app = buildApp({
      auditLogger,
      privacyPolicy: policy,
      piiClient: {
        detect: async (payload) => {
          detectPayloads.push(payload);
          return {
            entities: [
              { entity_type: "IN_AADHAAR", start: 8, end: 22, score: 0.9 },
            ],
          };
        },
        mask: async () => {
          maskCalls += 1;
          throw new Error("/mask should not be called when blocked");
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: {
        text: "Aadhaar 2345 6789 0123",
        entities: ["IN_PAN"],
      },
    });

    expect(detectPayloads).toHaveLength(1);
    expect(detectPayloads[0].entities).toEqual([...SUPPORTED_ENTITIES]);
    expect(resp.statusCode).toBe(422);
    expect(resp.json()).toEqual({
      error: "policy_blocked",
      message: "Request blocked by privacy policy.",
      blocked_entities: ["IN_AADHAAR"],
    });
    expect(maskCalls).toBe(0);
    expect(events).toHaveLength(1);
    expect(events[0].errorCategory).toBe("policy_blocked");

    await app.close();
  });

  it("handles detection failures without calling /mask and audits once", async () => {
    const rawPan = "ABCPE1234F";
    const cases: Array<{ err: Error; status: number; category: string }> = [
      { err: new PiiServiceTimeoutError(), status: 504, category: "pii_service_timeout" },
      { err: new PiiServiceUnavailableError(), status: 503, category: "pii_service_unavailable" },
      { err: new PiiServiceInvalidResponseError("bad"), status: 502, category: "pii_service_invalid_response" },
      { err: new PiiServiceUpstreamError(500), status: 502, category: "pii_service_error" },
    ];

    for (const { err, status, category } of cases) {
      const { auditLogger, events } = createSpyAuditLogger();
      let maskCalls = 0;
      const app = buildApp({
        auditLogger,
        piiClient: {
          detect: async () => {
            throw err;
          },
          mask: async () => {
            maskCalls += 1;
            throw new Error("/mask should not be called when detect fails");
          },
        },
      });

      const resp = await app.inject({
        method: "POST",
        url: "/v1/mask",
        payload: { text: `PAN ${rawPan}` },
      });

      expect(resp.statusCode).toBe(status);
      expect(resp.body).not.toContain(rawPan);
      expect(maskCalls).toBe(0);
      expect(events).toHaveLength(1);
      expect(events[0].outcome).toBe("failure");
      expect(events[0].httpStatus).toBe(status);
      expect(events[0].errorCategory).toBe(category);
      expect(events[0].entityCounts).toEqual({});

      await app.close();
    }
  });

  it("preserves fail-open behavior on policy_blocked when audit persistence fails", async () => {
    const dbErrorText = "PostgreSQL connection refused";
    const rawAadhaar = "2345 6789 0123";
    const failingAuditLogger: AuditLogger = {
      record: async () => {
        throw new Error(dbErrorText);
      },
    };
    const policy: PrivacyPolicy = {
      version: "1.0",
      defaultAction: "mask",
      entities: { IN_AADHAAR: "block" },
    };

    const app = buildApp({
      auditLogger: failingAuditLogger,
      privacyPolicy: policy,
      piiClient: {
        detect: async () => ({
          entities: [
            { entity_type: "IN_AADHAAR", start: 8, end: 22, score: 0.9 },
          ],
        }),
        mask: async () => {
          throw new Error("/mask should not be called when blocked");
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `Aadhaar ${rawAadhaar}` },
    });

    expect(resp.statusCode).toBe(422);
    expect(resp.json()).toEqual({
      error: "policy_blocked",
      message: "Request blocked by privacy policy.",
      blocked_entities: ["IN_AADHAAR"],
    });
    expect(resp.body).not.toContain(rawAadhaar);
    expect(resp.body).not.toContain(dbErrorText);

    await app.close();
  });

  it("forwards score_threshold to both detect and mask requests", async () => {
    const detectPayloads: DetectRequestPayload[] = [];
    const maskPayloads: MaskRequestPayload[] = [];

    const app = buildApp({
      piiClient: {
        detect: async (payload) => {
          detectPayloads.push(payload);
          return {
            entities: [
              { entity_type: "IN_PAN", start: 4, end: 14, score: 0.75 },
            ],
          };
        },
        mask: async (payload) => {
          maskPayloads.push(payload);
          return {
            masked_text: "PAN <IN_PAN>.",
            entities: [
              {
                entity_type: "IN_PAN",
                start: 4,
                end: 14,
                score: 0.75,
                placeholder: "<IN_PAN>",
              },
            ],
            entity_counts: { IN_PAN: 1 },
          };
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: {
        text: "PAN ABCPE1234F.",
        score_threshold: 0.65,
      },
    });

    expect(resp.statusCode).toBe(200);
    expect(detectPayloads).toHaveLength(1);
    expect(detectPayloads[0].score_threshold).toBe(0.65);
    expect(maskPayloads).toHaveLength(1);
    expect(maskPayloads[0].score_threshold).toBe(0.65);

    await app.close();
  });

  it("fails safely with 500 when detect returns an unsupported entity type", async () => {
    const { auditLogger, events } = createSpyAuditLogger();
    const rawPan = "ABCPE1234F";
    let maskCalls = 0;

    const app = buildApp({
      auditLogger,
      piiClient: {
        detect: async () => ({
          entities: [
            {
              entity_type: "UNSUPPORTED_TYPE" as unknown as SupportedEntity,
              start: 4,
              end: 14,
              score: 0.9,
            },
          ],
        }),
        mask: async () => {
          maskCalls += 1;
          throw new Error("/mask should not be called on unsupported entity");
        },
      },
    });

    const resp = await app.inject({
      method: "POST",
      url: "/v1/mask",
      payload: { text: `PAN ${rawPan}` },
    });

    expect(resp.statusCode).toBe(500);
    expect(resp.json()).toEqual({
      error: "internal_error",
      message: "An unexpected error occurred.",
    });
    expect(resp.body).not.toContain(rawPan);
    expect(maskCalls).toBe(0);
    expect(events).toHaveLength(1);
    expect(events[0].outcome).toBe("failure");
    expect(events[0].httpStatus).toBe(500);
    expect(events[0].errorCategory).toBe("internal_error");
    expect(events[0].entityCounts).toEqual({});

    await app.close();
  });
});
