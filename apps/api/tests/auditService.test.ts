import { describe, expect, it } from "vitest";
import {
  AuditLogInput,
  PgAuditLogger,
  Queryable,
} from "../src/services/auditService";

describe("PgAuditLogger", () => {
  it("records valid success audit metadata with parameterized SQL and null subject_id", async () => {
    const calls: Array<{ sql: string; params: unknown[] }> = [];
    const db: Queryable = {
      query: async (sql, params = []) => {
        calls.push({ sql, params });
        return { rows: [] };
      },
    };

    const logger = new PgAuditLogger(db);
    await logger.record({
      requestId: "req-123",
      eventType: "pii.mask",
      outcome: "success",
      httpStatus: 200,
      durationMs: 42,
      entityCounts: { IN_PAN: 1, EMAIL_ADDRESS: 2 },
    });

    expect(calls).toHaveLength(1);
    const { sql, params } = calls[0];
    expect(sql).toContain("INSERT INTO audit_logs");
    expect(params).toHaveLength(10);
    expect(typeof params[0]).toBe("string");
    expect(params[0]).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
    );
    expect(params[1]).toBe("req-123");
    expect(params[2]).toBe("pii.mask");
    expect(Number.isNaN(Date.parse(String(params[3])))).toBe(false);
    expect(params[4]).toBe("success");
    expect(params[5]).toBe(200);
    expect(params[6]).toBe(42);
    expect(params[7]).toBe(JSON.stringify({ IN_PAN: 1, EMAIL_ADDRESS: 2 }));
    expect(params[8]).toBeNull();
    expect(params[9]).toBeNull();
  });

  it("records valid failure audit metadata with allowlisted errorCategory", async () => {
    const calls: Array<{ sql: string; params: unknown[] }> = [];
    const db: Queryable = {
      query: async (sql, params = []) => {
        calls.push({ sql, params });
        return { rows: [] };
      },
    };

    const logger = new PgAuditLogger(db);
    await logger.record({
      requestId: "req-456",
      eventType: "pii.mask",
      outcome: "failure",
      httpStatus: 504,
      durationMs: 5001,
      errorCategory: "pii_service_timeout",
    });

    expect(calls).toHaveLength(1);
    const { params } = calls[0];
    expect(params[4]).toBe("failure");
    expect(params[5]).toBe(504);
    expect(params[6]).toBe(5001);
    expect(params[7]).toBe("{}");
    expect(params[8]).toBe("pii_service_timeout");
    expect(params[9]).toBeNull();
  });

  it("accepts policy_blocked on failure and rejects it on success", async () => {
    const calls: Array<{ params: unknown[] }> = [];
    const db: Queryable = {
      query: async (_sql, params = []) => {
        calls.push({ params });
        return { rows: [] };
      },
    };
    const logger = new PgAuditLogger(db);

    await logger.record({
      requestId: "req-policy-1",
      eventType: "pii.mask",
      outcome: "failure",
      httpStatus: 422,
      durationMs: 12,
      errorCategory: "policy_blocked",
    });

    expect(calls).toHaveLength(1);
    expect(calls[0].params[8]).toBe("policy_blocked");

    await expect(
      logger.record({
        requestId: "req-policy-2",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 12,
        errorCategory: "policy_blocked",
      })
    ).rejects.toThrow();
  });

  it("rejects invalid metadata fields and combinations", async () => {
    const db: Queryable = {
      query: async () => {
        throw new Error("DB should not be called on invalid audit input");
      },
    };
    const logger = new PgAuditLogger(db);

    const invalidCases: Array<AuditLogInput> = [
      {
        requestId: "   ",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
      },
      {
        requestId: "r".repeat(129),
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
      },
      {
        requestId: "req-1",
        eventType: "other.event" as "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 99,
        durationMs: 10,
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 600,
        durationMs: 10,
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: -1,
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 12.5,
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
        entityCounts: { US_SSN: 1 },
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
        entityCounts: { IN_PAN: -1 },
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
        errorCategory: "internal_error",
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "failure",
        httpStatus: 500,
        durationMs: 10,
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "failure",
        httpStatus: 500,
        durationMs: 10,
        errorCategory: "bad_request" as "validation_error",
      },
      {
        requestId: "req-1",
        eventType: "pii.mask",
        outcome: "failure",
        httpStatus: 400,
        durationMs: 10,
        entityCounts: { IN_PAN: 1 },
        errorCategory: "validation_error",
      },
    ];

    for (const invalid of invalidCases) {
      await expect(logger.record(invalid)).rejects.toThrow();
    }
  });

  it("never passes raw PII, extra fields, or untrusted subject_id to SQL", async () => {
    const calls: Array<{ params: unknown[] }> = [];
    const db: Queryable = {
      query: async (_sql, params = []) => {
        calls.push({ params });
        return { rows: [] };
      },
    };
    const logger = new PgAuditLogger(db);

    const sneakyInput = {
      requestId: "req-789",
      eventType: "pii.mask",
      outcome: "success",
      httpStatus: 200,
      durationMs: 15,
      entityCounts: { IN_PAN: 1 },
      text: "My PAN is ABCPE1234F",
      masked_text: "My PAN is <IN_PAN>",
      raw_pii: "ABCPE1234F",
      subject_id: "untrusted-subject-123",
      subjectId: "untrusted-subject-123",
    } as unknown as AuditLogInput;

    await logger.record(sneakyInput);

    expect(calls).toHaveLength(1);
    const serializedParams = JSON.stringify(calls[0].params);
    expect(serializedParams).not.toContain("ABCPE1234F");
    expect(serializedParams).not.toContain("My PAN is");
    expect(serializedParams).not.toContain("untrusted-subject-123");
    expect(calls[0].params[9]).toBeNull();
  });

  it("propagates database errors so caller controls fail-open handling", async () => {
    const db: Queryable = {
      query: async () => {
        throw new Error("connection refused");
      },
    };
    const logger = new PgAuditLogger(db);

    await expect(
      logger.record({
        requestId: "req-999",
        eventType: "pii.mask",
        outcome: "success",
        httpStatus: 200,
        durationMs: 10,
      })
    ).rejects.toThrow("connection refused");
  });
});
