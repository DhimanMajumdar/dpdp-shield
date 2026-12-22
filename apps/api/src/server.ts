import { buildApp } from "./app";
import { loadEnv } from "./config/env";
import { createPool } from "./db/pool";
import { PgAuditLogger } from "./services/auditService";

async function start(): Promise<void> {
  const env = loadEnv();
  const pool = createPool(env.databaseUrl);
  const auditLogger = new PgAuditLogger(pool);

  const app = buildApp({
    piiServiceUrl: env.piiServiceUrl,
    piiServiceTimeoutMs: env.piiServiceTimeoutMs,
    auditLogger,
    privacyPolicy: env.privacyPolicy,
  });

  app.addHook("onClose", async () => {
    await pool.end();
  });

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    void app.close().then(
      () => process.exit(0),
      () => process.exit(1)
    );
  };

  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);

  try {
    await app.listen({ host: env.host, port: env.port });
  } catch (err) {
    app.log.error(err);
    await app.close();
    process.exit(1);
  }
}

void start();
