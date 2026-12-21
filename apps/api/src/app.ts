import Fastify, { FastifyInstance } from "fastify";

export interface HealthResponse {
  status: "ok";
  service: string;
  timestamp: string;
}

/**
 * Build and configure the Fastify application instance.
 */
export function buildApp(): FastifyInstance {
  const app = Fastify({
    logger: true,
  });

  app.get("/health", async (): Promise<HealthResponse> => {
    return {
      status: "ok",
      service: "dpdp-shield-api",
      timestamp: new Date().toISOString(),
    };
  });

  return app;
}
