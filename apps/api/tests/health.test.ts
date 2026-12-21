import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app";

describe("GET /health", () => {
  it("returns 200 with service health metadata", async () => {
    const app = buildApp();

    const response = await app.inject({
      method: "GET",
      url: "/health",
    });

    expect(response.statusCode).toBe(200);

    const body = response.json() as {
      status: string;
      service: string;
      timestamp: string;
    };

    expect(body.status).toBe("ok");
    expect(body.service).toBe("dpdp-shield-api");
    expect(Number.isNaN(Date.parse(body.timestamp))).toBe(false);

    await app.close();
  });

  it("returns 404 for unknown routes", async () => {
    const app = buildApp();

    const response = await app.inject({
      method: "GET",
      url: "/non-existent",
    });

    expect(response.statusCode).toBe(404);

    await app.close();
  });
});
