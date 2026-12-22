import crypto from "node:crypto";
import Fastify, { FastifyError, FastifyInstance } from "fastify";
import {
  getMaskAuditState,
  initMaskAuditState,
  registerMaskRoutes,
  setMaskAuditError,
} from "./routes/mask";
import { AuditLogger } from "./services/auditService";
import { HttpPiiClient, PiiClient } from "./services/piiClient";
import { DEFAULT_PRIVACY_POLICY, PrivacyPolicy } from "./services/policyEngine";

export interface HealthResponse {
  status: "ok";
  service: string;
  timestamp: string;
}

export interface BuildAppOptions {
  piiClient?: PiiClient;
  piiServiceUrl?: string;
  piiServiceTimeoutMs?: number;
  auditLogger?: AuditLogger;
  privacyPolicy?: PrivacyPolicy;
}

const NOOP_AUDIT_LOGGER: AuditLogger = {
  record: async () => {},
};

/**
 * Build and configure the Fastify application instance.
 */
export function buildApp(options: BuildAppOptions = {}): FastifyInstance {
  const auditLogger = options.auditLogger ?? NOOP_AUDIT_LOGGER;

  const app = Fastify({
    genReqId: () => crypto.randomUUID(),
    logger: {
      redact: {
        paths: ["req.headers.authorization", "req.headers.cookie"],
        censor: "[REDACTED]",
      },
    },
    ajv: {
      customOptions: {
        removeAdditional: false,
        coerceTypes: false,
      },
    },
  });

  app.addHook("onRequest", async (request) => {
    if (request.routeOptions.url === "/v1/mask") {
      initMaskAuditState(request);
    }
  });

  app.addHook("onSend", async (request, reply, payload) => {
    const state = getMaskAuditState(request);
    if (!state || state.recorded) {
      return payload;
    }

    state.recorded = true;
    const durationMs = Math.max(0, Math.round(performance.now() - state.startMs));
    const httpStatus = reply.statusCode;
    const isSuccess = httpStatus >= 200 && httpStatus < 300;
    const outcome = isSuccess ? "success" : "failure";

    try {
      await auditLogger.record({
        requestId: request.id,
        eventType: "pii.mask",
        outcome,
        httpStatus,
        durationMs,
        entityCounts: isSuccess ? state.entityCounts : {},
        errorCategory: isSuccess
          ? null
          : state.errorCategory ??
            (httpStatus >= 400 && httpStatus < 500
              ? "validation_error"
              : "internal_error"),
      });
    } catch {
      request.log.warn(
        {
          requestId: request.id,
          eventType: "pii.mask",
          outcome,
        },
        "Failed to persist audit event"
      );
    }

    return payload;
  });

  app.setErrorHandler((error: FastifyError, request, reply) => {
    if (error.validation) {
      setMaskAuditError(request, "validation_error");
      return reply.status(400).send({
        error: "validation_error",
        message: "Invalid request payload.",
      });
    }

    if (error.statusCode && error.statusCode >= 400 && error.statusCode < 500) {
      setMaskAuditError(request, "validation_error");
      return reply.status(error.statusCode).send({
        error: "bad_request",
        message: "Invalid request.",
      });
    }

    setMaskAuditError(request, "internal_error");
    request.log.error("Unhandled request error");
    return reply.status(500).send({
      error: "internal_error",
      message: "An unexpected error occurred.",
    });
  });

  app.get("/health", async (): Promise<HealthResponse> => {
    return {
      status: "ok",
      service: "dpdp-shield-api",
      timestamp: new Date().toISOString(),
    };
  });

  const piiClient =
    options.piiClient ??
    new HttpPiiClient({
      baseUrl: options.piiServiceUrl ?? "http://localhost:8000",
      timeoutMs: options.piiServiceTimeoutMs ?? 5000,
    });

  const privacyPolicy = options.privacyPolicy ?? DEFAULT_PRIVACY_POLICY;

  registerMaskRoutes(app, piiClient, privacyPolicy);

  return app;
}
