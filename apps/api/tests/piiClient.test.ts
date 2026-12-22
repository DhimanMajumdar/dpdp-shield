import { describe, expect, it } from "vitest";
import {
  HttpPiiClient,
  PiiServiceInvalidResponseError,
  PiiServiceTimeoutError,
  PiiServiceUnavailableError,
  PiiServiceUpstreamError,
  SUPPORTED_ENTITIES,
  validateDetectResponse,
  validateMaskResponse,
} from "../src/services/piiClient";

describe("HttpPiiClient", () => {
  it("returns validated masking response on 200 OK", async () => {
    const validPayload = {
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
    };

    const client = new HttpPiiClient({
      baseUrl: "http://localhost:8000/",
      timeoutMs: 2000,
      fetchFn: async () =>
        new Response(JSON.stringify(validPayload), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });

    const result = await client.mask({ text: "PAN ABCPE1234F." });
    expect(result).toEqual(validPayload);
  });

  it("distinguishes timeout errors from network errors", async () => {
    const timeoutErr = new Error("The operation timed out");
    timeoutErr.name = "TimeoutError";

    const timeoutClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => {
        throw timeoutErr;
      },
    });

    await expect(timeoutClient.mask({ text: "hello" })).rejects.toBeInstanceOf(
      PiiServiceTimeoutError
    );

    const unavailableClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => {
        throw new TypeError("fetch failed");
      },
    });

    await expect(unavailableClient.mask({ text: "hello" })).rejects.toBeInstanceOf(
      PiiServiceUnavailableError
    );
  });

  it("throws PiiServiceUpstreamError on non-2xx responses", async () => {
    const client = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => new Response("Internal error", { status: 500 }),
    });

    await expect(client.mask({ text: "hello" })).rejects.toBeInstanceOf(
      PiiServiceUpstreamError
    );
  });

  it("throws PiiServiceInvalidResponseError on malformed JSON", async () => {
    const client = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => new Response("not-json", { status: 200 }),
    });

    await expect(client.mask({ text: "hello" })).rejects.toBeInstanceOf(
      PiiServiceInvalidResponseError
    );
  });

  it("validates offsets using Unicode code-point length for supplementary characters", async () => {
    // "😀 ABCPE1234F" has 12 Unicode code points (Python len) vs 13 UTF-16 code units.
    const text = "😀 ABCPE1234F";
    const validResponse = {
      masked_text: "😀 <IN_PAN>",
      entities: [
        {
          entity_type: "IN_PAN",
          start: 2,
          end: 12,
          score: 0.55,
          placeholder: "<IN_PAN>",
        },
      ],
      entity_counts: { IN_PAN: 1 },
    };

    const validClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () =>
        new Response(JSON.stringify(validResponse), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });

    await expect(validClient.mask({ text })).resolves.toEqual(validResponse);

    const outOfRangeResponse = {
      ...validResponse,
      entities: [{ ...validResponse.entities[0], end: 13 }],
    };

    const invalidClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () =>
        new Response(JSON.stringify(outOfRangeResponse), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });

    await expect(invalidClient.mask({ text })).rejects.toBeInstanceOf(
      PiiServiceInvalidResponseError
    );
  });

  it("detects entities on 200 OK and forwards explicit supported entities", async () => {
    const validDetect = {
      entities: [
        {
          entity_type: "IN_PAN",
          start: 4,
          end: 14,
          score: 0.9,
        },
      ],
    };

    let capturedUrl = "";
    let capturedBody = "";
    const client = new HttpPiiClient({
      baseUrl: "http://localhost:8000/",
      timeoutMs: 2000,
      fetchFn: async (input, init) => {
        capturedUrl = String(input);
        capturedBody = String(init?.body ?? "");
        return new Response(JSON.stringify(validDetect), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    const result = await client.detect({
      text: "PAN ABCPE1234F.",
      entities: [...SUPPORTED_ENTITIES],
    });

    expect(capturedUrl).toBe("http://localhost:8000/detect");
    expect(JSON.parse(capturedBody)).toEqual({
      text: "PAN ABCPE1234F.",
      entities: [...SUPPORTED_ENTITIES],
    });
    expect(result).toEqual(validDetect);
  });

  it("validates detect offsets using Unicode code-point length and maps detect errors", async () => {
    const text = "😀 ABCPE1234F";
    const validDetect = {
      entities: [{ entity_type: "IN_PAN", start: 2, end: 12, score: 0.9 }],
    };

    const okClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () =>
        new Response(JSON.stringify(validDetect), { status: 200 }),
    });
    await expect(okClient.detect({ text })).resolves.toEqual(validDetect);

    const outOfRangeClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            entities: [{ entity_type: "IN_PAN", start: 2, end: 13, score: 0.9 }],
          }),
          { status: 200 }
        ),
    });
    await expect(outOfRangeClient.detect({ text })).rejects.toBeInstanceOf(
      PiiServiceInvalidResponseError
    );

    const timeoutErr = new Error("Timed out");
    timeoutErr.name = "TimeoutError";
    const timeoutClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => {
        throw timeoutErr;
      },
    });
    await expect(timeoutClient.detect({ text: "hello" })).rejects.toBeInstanceOf(
      PiiServiceTimeoutError
    );

    const unavailableClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => {
        throw new TypeError("fetch failed");
      },
    });
    await expect(
      unavailableClient.detect({ text: "hello" })
    ).rejects.toBeInstanceOf(PiiServiceUnavailableError);

    const upstreamClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => new Response("err", { status: 500 }),
    });
    await expect(
      upstreamClient.detect({ text: "hello" })
    ).rejects.toBeInstanceOf(PiiServiceUpstreamError);

    const badJsonClient = new HttpPiiClient({
      baseUrl: "http://localhost:8000",
      timeoutMs: 1000,
      fetchFn: async () => new Response("{bad", { status: 200 }),
    });
    await expect(badJsonClient.detect({ text: "hello" })).rejects.toBeInstanceOf(
      PiiServiceInvalidResponseError
    );
  });
});

describe("validateDetectResponse", () => {
  it("rejects malformed root, unsupported entity types, invalid offsets, and invalid scores", () => {
    expect(() => validateDetectResponse(null, 20)).toThrow(
      PiiServiceInvalidResponseError
    );
    expect(() => validateDetectResponse({ entities: "bad" }, 20)).toThrow(
      PiiServiceInvalidResponseError
    );
    expect(() =>
      validateDetectResponse(
        { entities: [{ entity_type: "US_SSN", start: 0, end: 5, score: 0.9 }] },
        20
      )
    ).toThrow(PiiServiceInvalidResponseError);

    for (const [start, end] of [
      [-1, 5],
      [5, 5],
      [10, 5],
      [0, 21],
    ]) {
      expect(() =>
        validateDetectResponse(
          { entities: [{ entity_type: "IN_PAN", start, end, score: 0.9 }] },
          20
        )
      ).toThrow(PiiServiceInvalidResponseError);
    }

    for (const score of [Number.NaN, Number.POSITIVE_INFINITY, -0.1, 1.1]) {
      expect(() =>
        validateDetectResponse(
          { entities: [{ entity_type: "IN_PAN", start: 0, end: 10, score }] },
          20
        )
      ).toThrow(PiiServiceInvalidResponseError);
    }
  });
});

describe("validateMaskResponse", () => {
  it("rejects unsupported entity types, placeholder mismatches, and count mismatches", () => {
    // Unsupported entity_type
    expect(() =>
      validateMaskResponse(
        {
          masked_text: "<US_SSN>",
          entities: [
            {
              entity_type: "US_SSN",
              start: 0,
              end: 11,
              score: 0.9,
              placeholder: "<US_SSN>",
            },
          ],
          entity_counts: { US_SSN: 1 },
        },
        20
      )
    ).toThrow(PiiServiceInvalidResponseError);

    // Placeholder / entity_type mismatch
    expect(() =>
      validateMaskResponse(
        {
          masked_text: "<PERSON>",
          entities: [
            {
              entity_type: "IN_PAN",
              start: 0,
              end: 10,
              score: 0.8,
              placeholder: "<PERSON>",
            },
          ],
          entity_counts: { IN_PAN: 1 },
        },
        20
      )
    ).toThrow(PiiServiceInvalidResponseError);

    // entity_counts mismatch
    expect(() =>
      validateMaskResponse(
        {
          masked_text: "<IN_PAN>",
          entities: [
            {
              entity_type: "IN_PAN",
              start: 0,
              end: 10,
              score: 0.8,
              placeholder: "<IN_PAN>",
            },
          ],
          entity_counts: { IN_PAN: 2 },
        },
        20
      )
    ).toThrow(PiiServiceInvalidResponseError);

    // Negative, fractional, and unsupported entity_counts
    for (const badCounts of [
      { IN_PAN: -1 },
      { IN_PAN: 1.5 },
      { US_SSN: 1 },
    ]) {
      expect(() =>
        validateMaskResponse(
          {
            masked_text: "hello",
            entities: [],
            entity_counts: badCounts,
          },
          20
        )
      ).toThrow(PiiServiceInvalidResponseError);
    }

    // Negative, inverted, and out-of-range span offsets
    for (const [start, end] of [
      [-1, 5],
      [10, 5],
      [0, 21],
    ]) {
      expect(() =>
        validateMaskResponse(
          {
            masked_text: "<IN_PAN>",
            entities: [
              {
                entity_type: "IN_PAN",
                start,
                end,
                score: 0.8,
                placeholder: "<IN_PAN>",
              },
            ],
            entity_counts: { IN_PAN: 1 },
          },
          20
        )
      ).toThrow(PiiServiceInvalidResponseError);
    }

    // Invalid scores: NaN, Infinity, < 0, > 1
    for (const badScore of [Number.NaN, Number.POSITIVE_INFINITY, -0.1, 1.1]) {
      expect(() =>
        validateMaskResponse(
          {
            masked_text: "<IN_PAN>",
            entities: [
              {
                entity_type: "IN_PAN",
                start: 0,
                end: 10,
                score: badScore,
                placeholder: "<IN_PAN>",
              },
            ],
            entity_counts: { IN_PAN: 1 },
          },
          20
        )
      ).toThrow(PiiServiceInvalidResponseError);
    }
  });
});
