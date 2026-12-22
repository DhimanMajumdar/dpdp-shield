import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app";
import { AuditLogInput, AuditLogger } from "../src/services/auditService";
import {
  PiiClient,
  PiiServiceInvalidResponseError,
  PiiServiceTimeoutError,
  PiiServiceUnavailableError,
  PiiServiceUpstreamError,
} from "../src/services/piiClient";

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
});
