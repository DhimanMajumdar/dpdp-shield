import path from "node:path";
import dotenv from "dotenv";

dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

export interface EnvConfig {
  nodeEnv: string;
  host: string;
  port: number;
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

  return {
    nodeEnv: process.env.NODE_ENV ?? "development",
    host: process.env.API_HOST ?? "0.0.0.0",
    port,
  };
}
