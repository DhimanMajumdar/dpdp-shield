import Fastify, { FastifyError, FastifyInstance } from "fastify";
import { registerMaskRoutes } from "./routes/mask";
import { HttpPiiClient, PiiClient } from "./services/piiClient";

export interface HealthResponse {
  status: "ok";
  service: string;
  timestamp: string;
}

export interface BuildAppOptions {
  piiClient?: PiiClient;
  piiServiceUrl?: string;
  piiServiceTimeoutMs?: number;
}

/**
 * Build and configure the Fastify application instance.
 */
export function buildApp(options: BuildAppOptions = {}): FastifyInstance {
  const app = Fastify({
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

  app.setErrorHandler((error: FastifyError, request, reply) => {
    if (error.validation) {
      return reply.status(400).send({
        error: "validation_error",
        message: "Invalid request payload.",
      });
    }

    if (error.statusCode && error.statusCode >= 400 && error.statusCode < 500) {
      return reply.status(error.statusCode).send({
        error: "bad_request",
        message: "Invalid request.",
      });
    }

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

  registerMaskRoutes(app, piiClient);

  return app;
}
