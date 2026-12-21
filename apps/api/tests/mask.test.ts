import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app";
import {
  PiiClient,
  PiiServiceInvalidResponseError,
  PiiServiceTimeoutError,
  PiiServiceUnavailableError,
  PiiServiceUpstreamError,
} from "../src/services/piiClient";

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
    const app = buildApp();
    const response = await app.inject({
      method: "GET",
      url: "/health",
    });

    expect(response.statusCode).toBe(200);
    expect((response.json() as { status: string }).status).toBe("ok");

    await app.close();
  });
});
