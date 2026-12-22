import fs from "node:fs";
import path from "node:path";
import { loadEnv } from "../config/env";
import { createPool } from "./pool";

export interface MigrationQueryResult {
  rows: Array<Record<string, unknown>>;
}

export interface MigrationClient {
  query(sql: string, params?: unknown[]): Promise<MigrationQueryResult>;
}

// Stable 32-bit advisory lock key dedicated to DPDP Shield schema migrations.
export const MIGRATION_ADVISORY_LOCK_ID = 741852963;

// Supported runtime workflow is `npm run migrate` (`tsx src/db/migrate.ts`);
// `tsc` builds do not copy `.sql` files into `dist/`.
const DEFAULT_MIGRATIONS_DIR = path.resolve(__dirname, "migrations");

/**
 * Apply pending .sql migrations in lexical order and track them in schema_migrations.
 */
export async function runMigrations(
  client: MigrationClient,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR
): Promise<string[]> {
  await client.query("SELECT pg_advisory_lock($1);", [
    MIGRATION_ADVISORY_LOCK_ID,
  ]);

  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const appliedResult = await client.query(
      "SELECT filename FROM schema_migrations ORDER BY filename ASC;"
    );
    const applied = new Set(
      appliedResult.rows.map((row) => String(row.filename))
    );

    const files = fs
      .readdirSync(migrationsDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith(".sql"))
      .map((entry) => entry.name)
      .sort();

    const newlyApplied: string[] = [];

    for (const filename of files) {
      if (applied.has(filename)) {
        continue;
      }

      const sql = fs.readFileSync(path.join(migrationsDir, filename), "utf8");

      await client.query("BEGIN;");
      try {
        await client.query(sql);
        await client.query(
          "INSERT INTO schema_migrations (filename) VALUES ($1);",
          [filename]
        );
        await client.query("COMMIT;");
        newlyApplied.push(filename);
      } catch (err) {
        try {
          await client.query("ROLLBACK;");
        } catch {
          // Preserve the original migration error if rollback also fails.
        }
        throw err;
      }
    }

    return newlyApplied;
  } finally {
    try {
      await client.query("SELECT pg_advisory_unlock($1);", [
        MIGRATION_ADVISORY_LOCK_ID,
      ]);
    } catch {
      // Avoid masking an earlier migration error during lock cleanup.
    }
  }
}

async function main(): Promise<void> {
  const env = loadEnv();
  const pool = createPool(env.databaseUrl);
  const client = await pool.connect();

  try {
    const applied = await runMigrations(client);
    if (applied.length === 0) {
      console.log("No pending migrations.");
    } else {
      console.log(`Applied migrations: ${applied.join(", ")}`);
    }
  } finally {
    client.release();
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((err) => {
    const message = err instanceof Error ? err.message : "Migration failed.";
    console.error(message);
    process.exit(1);
  });
}
