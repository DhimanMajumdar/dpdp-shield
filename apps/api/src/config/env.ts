import path from "node:path";
import dotenv from "dotenv";
import { loadPrivacyPolicy, PrivacyPolicy } from "../services/policyEngine";

dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

export interface EnvConfig {
  nodeEnv: string;
  host: string;
  port: number;
  piiServiceUrl: string;
  piiServiceTimeoutMs: number;
  databaseUrl: string;
  privacyPolicy: PrivacyPolicy;
}

function parsePiiServiceUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("Invalid PII_SERVICE_URL format.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Invalid PII_SERVICE_URL protocol; expected http or https.");
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("PII_SERVICE_URL must not contain credentials.");
  }

  if (
    parsed.search !== "" ||
    parsed.hash !== "" ||
    raw.includes("?") ||
    raw.includes("#")
  ) {
    throw new Error("PII_SERVICE_URL must not contain query strings or fragments.");
  }

  return parsed.toString().replace(/\/+$/, "");
}

function parseTimeoutMs(raw: string): number {
  const timeoutMs = Number(raw);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60000) {
    throw new Error(`Invalid PII_SERVICE_TIMEOUT_MS value: "${raw}"`);
  }
  return timeoutMs;
}

function parseDatabaseUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("Invalid DATABASE_URL format.");
  }

  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new Error(
      "Invalid DATABASE_URL protocol; expected postgres or postgresql."
    );
  }

  if (!parsed.hostname) {
    throw new Error("DATABASE_URL must include a hostname.");
  }

  if (!parsed.pathname || parsed.pathname === "/") {
    throw new Error("DATABASE_URL must include a database name.");
  }

  return raw;
}

/**
 * Load and validate environment configuration for the Fastify API.
 */
export function loadEnv(): EnvConfig {
  const portRaw = process.env.API_PORT ?? "3000";
  const port = Number(portRaw);

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid API_PORT value: "${portRaw}"`);
  }

  const piiServiceUrlRaw = process.env.PII_SERVICE_URL ?? "http://localhost:8000";
  const piiTimeoutRaw = process.env.PII_SERVICE_TIMEOUT_MS ?? "5000";
  const databaseUrlRaw =
    process.env.DATABASE_URL ??
    "postgresql://dpdp:dpdp_local_dev@localhost:55432/dpdp_shield";

  return {
    nodeEnv: process.env.NODE_ENV ?? "development",
    host: process.env.API_HOST ?? "0.0.0.0",
    port,
    piiServiceUrl: parsePiiServiceUrl(piiServiceUrlRaw),
    piiServiceTimeoutMs: parseTimeoutMs(piiTimeoutRaw),
    databaseUrl: parseDatabaseUrl(databaseUrlRaw),
    privacyPolicy: loadPrivacyPolicy(process.env.PRIVACY_POLICY_JSON),
  };
}
