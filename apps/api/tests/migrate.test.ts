import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  MIGRATION_ADVISORY_LOCK_ID,
  MigrationClient,
  runMigrations,
} from "../src/db/migrate";

describe("runMigrations", () => {
  it("acquires advisory lock, applies pending .sql files in order, ignores directories, and releases lock", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpdp-migrate-"));
    fs.writeFileSync(path.join(tempDir, "001_first.sql"), "CREATE TABLE t1 ();");
    fs.writeFileSync(path.join(tempDir, "002_second.sql"), "CREATE TABLE t2 ();");
    fs.writeFileSync(path.join(tempDir, "README.txt"), "ignore me");
    fs.mkdirSync(path.join(tempDir, "003_ignored_dir.sql"));

    const queries: Array<{ sql: string; params?: unknown[] }> = [];
    const client: MigrationClient = {
      query: async (sql, params) => {
        queries.push({ sql, params });
        if (sql.startsWith("SELECT filename FROM schema_migrations")) {
          return { rows: [{ filename: "001_first.sql" }] };
        }
        return { rows: [] };
      },
    };

    const applied = await runMigrations(client, tempDir);
    fs.rmSync(tempDir, { recursive: true, force: true });

    expect(applied).toEqual(["002_second.sql"]);
    expect(queries.map((q) => q.sql.trim())).toEqual([
      "SELECT pg_advisory_lock($1);",
      expect.stringContaining("CREATE TABLE IF NOT EXISTS schema_migrations"),
      "SELECT filename FROM schema_migrations ORDER BY filename ASC;",
      "BEGIN;",
      "CREATE TABLE t2 ();",
      "INSERT INTO schema_migrations (filename) VALUES ($1);",
      "COMMIT;",
      "SELECT pg_advisory_unlock($1);",
    ]);
    expect(queries[0].params).toEqual([MIGRATION_ADVISORY_LOCK_ID]);
    expect(queries[5].params).toEqual(["002_second.sql"]);
    expect(queries[7].params).toEqual([MIGRATION_ADVISORY_LOCK_ID]);
  });

  it("returns empty array with no transactions when all migrations are already applied", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpdp-migrate-noop-"));
    fs.writeFileSync(path.join(tempDir, "001_first.sql"), "CREATE TABLE t1 ();");

    const queries: string[] = [];
    const client: MigrationClient = {
      query: async (sql) => {
        queries.push(sql.trim());
        if (sql.startsWith("SELECT filename FROM schema_migrations")) {
          return { rows: [{ filename: "001_first.sql" }] };
        }
        return { rows: [] };
      },
    };

    const applied = await runMigrations(client, tempDir);
    fs.rmSync(tempDir, { recursive: true, force: true });

    expect(applied).toEqual([]);
    expect(queries).toContain("SELECT pg_advisory_lock($1);");
    expect(queries).toContain("SELECT pg_advisory_unlock($1);");
    expect(queries).not.toContain("BEGIN;");
    expect(queries).not.toContain("COMMIT;");
  });

  it("rolls back and releases advisory lock when migration SQL fails", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpdp-migrate-fail-"));
    fs.writeFileSync(path.join(tempDir, "001_bad.sql"), "INVALID SQL;");

    const queries: string[] = [];
    const client: MigrationClient = {
      query: async (sql) => {
        queries.push(sql.trim());
        if (sql.startsWith("SELECT filename FROM schema_migrations")) {
          return { rows: [] };
        }
        if (sql === "INVALID SQL;") {
          throw new Error("syntax error");
        }
        return { rows: [] };
      },
    };

    await expect(runMigrations(client, tempDir)).rejects.toThrow("syntax error");
    fs.rmSync(tempDir, { recursive: true, force: true });

    expect(queries).toContain("SELECT pg_advisory_lock($1);");
    expect(queries).toContain("BEGIN;");
    expect(queries).toContain("ROLLBACK;");
    expect(queries).not.toContain("COMMIT;");
    expect(queries).toContain("SELECT pg_advisory_unlock($1);");
  });

  it("rolls back and releases advisory lock when tracking INSERT fails", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpdp-migrate-ins-"));
    fs.writeFileSync(path.join(tempDir, "001_ok.sql"), "CREATE TABLE t1 ();");

    const queries: string[] = [];
    const client: MigrationClient = {
      query: async (sql) => {
        queries.push(sql.trim());
        if (sql.startsWith("SELECT filename FROM schema_migrations")) {
          return { rows: [] };
        }
        if (sql.startsWith("INSERT INTO schema_migrations")) {
          throw new Error("insert failed");
        }
        return { rows: [] };
      },
    };

    await expect(runMigrations(client, tempDir)).rejects.toThrow("insert failed");
    fs.rmSync(tempDir, { recursive: true, force: true });

    expect(queries).toContain("BEGIN;");
    expect(queries).toContain("ROLLBACK;");
    expect(queries).not.toContain("COMMIT;");
    expect(queries).toContain("SELECT pg_advisory_unlock($1);");
  });

  it("preserves original error if rollback also fails and still releases lock", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "dpdp-migrate-rb-"));
    fs.writeFileSync(path.join(tempDir, "001_bad.sql"), "INVALID SQL;");

    const queries: string[] = [];
    const client: MigrationClient = {
      query: async (sql) => {
        queries.push(sql.trim());
        if (sql.startsWith("SELECT filename FROM schema_migrations")) {
          return { rows: [] };
        }
        if (sql === "INVALID SQL;") {
          throw new Error("original sql error");
        }
        if (sql === "ROLLBACK;") {
          throw new Error("rollback connection lost");
        }
        return { rows: [] };
      },
    };

    await expect(runMigrations(client, tempDir)).rejects.toThrow(
      "original sql error"
    );
    fs.rmSync(tempDir, { recursive: true, force: true });

    expect(queries).toContain("SELECT pg_advisory_unlock($1);");
  });

  it("includes 001_create_audit_logs.sql with expected table and indexes", () => {
    const migrationPath = path.resolve(
      __dirname,
      "../src/db/migrations/001_create_audit_logs.sql"
    );
    const sql = fs.readFileSync(migrationPath, "utf8");

    expect(sql).toContain("CREATE TABLE IF NOT EXISTS audit_logs");
    expect(sql).toContain("idx_audit_logs_occurred_at");
    expect(sql).toContain("idx_audit_logs_subject_id");
    expect(sql).toContain("WHERE subject_id IS NOT NULL");
  });
});
