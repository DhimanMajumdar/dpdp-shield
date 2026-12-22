import { Pool } from "pg";

/**
 * Create a PostgreSQL connection pool with conservative timeouts for middleware use.
 */
export function createPool(databaseUrl: string): Pool {
  return new Pool({
    connectionString: databaseUrl,
    max: 10,
    connectionTimeoutMillis: 2000,
    statement_timeout: 2000,
    idleTimeoutMillis: 30000,
  });
}
