import crypto from "node:crypto";
import { SUPPORTED_ENTITIES } from "./piiClient";

export const AUDIT_ERROR_CATEGORIES = [
  "validation_error",
  "policy_blocked",
  "pii_service_timeout",
  "pii_service_unavailable",
  "pii_service_invalid_response",
  "pii_service_error",
  "internal_error",
] as const;

export type AuditErrorCategory = (typeof AUDIT_ERROR_CATEGORIES)[number];
export type AuditOutcome = "success" | "failure";
export type AuditEventType = "pii.mask";

const SUPPORTED_ENTITY_SET = new Set<string>(SUPPORTED_ENTITIES);
const ERROR_CATEGORY_SET = new Set<string>(AUDIT_ERROR_CATEGORIES);

export interface AuditLogInput {
  requestId: string;
  eventType: AuditEventType;
  outcome: AuditOutcome;
  httpStatus: number;
  durationMs: number;
  entityCounts?: Record<string, number>;
  errorCategory?: AuditErrorCategory | null;
}

export interface AuditLogger {
  record(entry: AuditLogInput): Promise<void>;
}

export interface Queryable {
  query(sql: string, params?: unknown[]): Promise<unknown>;
}

interface ValidatedAuditEntry {
  requestId: string;
  eventType: AuditEventType;
  outcome: AuditOutcome;
  httpStatus: number;
  durationMs: number;
  entityCounts: Record<string, number>;
  errorCategory: AuditErrorCategory | null;
}

function validateAuditEntry(entry: AuditLogInput): ValidatedAuditEntry {
  if (
    typeof entry.requestId !== "string" ||
    entry.requestId.trim().length === 0 ||
    entry.requestId.length > 128
  ) {
    throw new Error("Invalid audit requestId.");
  }

  if (entry.eventType !== "pii.mask") {
    throw new Error("Unsupported audit eventType.");
  }

  if (entry.outcome !== "success" && entry.outcome !== "failure") {
    throw new Error("Invalid audit outcome.");
  }

  if (
    !Number.isInteger(entry.httpStatus) ||
    entry.httpStatus < 100 ||
    entry.httpStatus > 599
  ) {
    throw new Error("Invalid audit httpStatus.");
  }

  if (
    typeof entry.durationMs !== "number" ||
    !Number.isInteger(entry.durationMs) ||
    entry.durationMs < 0
  ) {
    throw new Error("Invalid audit durationMs.");
  }

  const sanitizedCounts: Record<string, number> = {};
  if (entry.entityCounts !== undefined) {
    if (
      typeof entry.entityCounts !== "object" ||
      entry.entityCounts === null ||
      Array.isArray(entry.entityCounts)
    ) {
      throw new Error("Invalid audit entityCounts.");
    }

    for (const [key, value] of Object.entries(entry.entityCounts)) {
      if (!SUPPORTED_ENTITY_SET.has(key)) {
        throw new Error("Unsupported entity type in audit entityCounts.");
      }
      if (
        typeof value !== "number" ||
        !Number.isInteger(value) ||
        value < 0
      ) {
        throw new Error("Invalid count in audit entityCounts.");
      }
      sanitizedCounts[key] = value;
    }
  }

  if (entry.outcome === "failure" && Object.keys(sanitizedCounts).length > 0) {
    throw new Error("Failure audit events must not include entityCounts.");
  }

  let errorCategory: AuditErrorCategory | null = null;
  if (entry.outcome === "success") {
    if (entry.errorCategory !== undefined && entry.errorCategory !== null) {
      throw new Error("Success audit events must not include errorCategory.");
    }
  } else {
    if (
      typeof entry.errorCategory !== "string" ||
      !ERROR_CATEGORY_SET.has(entry.errorCategory)
    ) {
      throw new Error("Failure audit events require a valid errorCategory.");
    }
    errorCategory = entry.errorCategory;
  }

  return {
    requestId: entry.requestId.trim(),
    eventType: entry.eventType,
    outcome: entry.outcome,
    httpStatus: entry.httpStatus,
    durationMs: entry.durationMs,
    entityCounts: sanitizedCounts,
    errorCategory,
  };
}

const INSERT_AUDIT_LOG_SQL = `
  INSERT INTO audit_logs (
    id,
    request_id,
    event_type,
    occurred_at,
    outcome,
    http_status,
    duration_ms,
    entity_counts,
    error_category,
    subject_id
  )
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10);
`;

/**
 * PostgreSQL-backed metadata-only audit logger.
 */
export class PgAuditLogger implements AuditLogger {
  private readonly db: Queryable;

  constructor(db: Queryable) {
    this.db = db;
  }

  async record(entry: AuditLogInput): Promise<void> {
    const validated = validateAuditEntry(entry);
    const id = crypto.randomUUID();
    const occurredAt = new Date().toISOString();

    await this.db.query(INSERT_AUDIT_LOG_SQL, [
      id,
      validated.requestId,
      validated.eventType,
      occurredAt,
      validated.outcome,
      validated.httpStatus,
      validated.durationMs,
      JSON.stringify(validated.entityCounts),
      validated.errorCategory,
      null,
    ]);
  }
}
