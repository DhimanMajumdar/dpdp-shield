import { buildApp } from "./app";
import { loadEnv } from "./config/env";

async function start(): Promise<void> {
  const env = loadEnv();
  const app = buildApp({
    piiServiceUrl: env.piiServiceUrl,
    piiServiceTimeoutMs: env.piiServiceTimeoutMs,
  });

  try {
    await app.listen({ host: env.host, port: env.port });
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
}

void start();
