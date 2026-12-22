export const SUPPORTED_ENTITIES = [
  "IN_PAN",
  "IN_AADHAAR",
  "IN_PHONE",
  "IN_ADDRESS",
  "EMAIL_ADDRESS",
  "PERSON",
] as const;

export type SupportedEntity = (typeof SUPPORTED_ENTITIES)[number];

const SUPPORTED_ENTITY_SET = new Set<string>(SUPPORTED_ENTITIES);

export interface MaskRequestPayload {
  text: string;
  score_threshold?: number;
  entities?: SupportedEntity[];
}

export interface DetectRequestPayload {
  text: string;
  score_threshold?: number;
  entities?: SupportedEntity[];
}

export interface DetectedEntity {
  entity_type: SupportedEntity;
  start: number;
  end: number;
  score: number;
}

export interface DetectResponsePayload {
  entities: DetectedEntity[];
}

export interface MaskedEntity {
  entity_type: SupportedEntity;
  start: number;
  end: number;
  score: number;
  placeholder: string;
}

export interface MaskResponsePayload {
  masked_text: string;
  entities: MaskedEntity[];
  entity_counts: Record<string, number>;
}

export interface PiiClient {
  detect(payload: DetectRequestPayload): Promise<DetectResponsePayload>;
  mask(payload: MaskRequestPayload): Promise<MaskResponsePayload>;
}

export class PiiServiceTimeoutError extends Error {
  constructor() {
    super("PII detection service timed out.");
    this.name = "PiiServiceTimeoutError";
  }
}

export class PiiServiceUnavailableError extends Error {
  constructor() {
    super("PII detection service is unavailable.");
    this.name = "PiiServiceUnavailableError";
  }
}

export class PiiServiceUpstreamError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number) {
    super(`PII detection service returned status ${statusCode}.`);
    this.name = "PiiServiceUpstreamError";
    this.statusCode = statusCode;
  }
}

export class PiiServiceInvalidResponseError extends Error {
  constructor(reason: string) {
    super(`Invalid response from PII detection service: ${reason}`);
    this.name = "PiiServiceInvalidResponseError";
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateDetectedSpan(
  item: unknown,
  inputTextLength: number
): DetectedEntity {
  if (!isPlainObject(item)) {
    throw new PiiServiceInvalidResponseError("entity item must be an object");
  }

  if (
    typeof item.entity_type !== "string" ||
    !SUPPORTED_ENTITY_SET.has(item.entity_type)
  ) {
    throw new PiiServiceInvalidResponseError("unsupported entity_type");
  }

  if (
    typeof item.start !== "number" ||
    !Number.isInteger(item.start) ||
    item.start < 0 ||
    typeof item.end !== "number" ||
    !Number.isInteger(item.end) ||
    item.end <= item.start ||
    item.end > inputTextLength
  ) {
    throw new PiiServiceInvalidResponseError("invalid span offsets");
  }

  if (
    typeof item.score !== "number" ||
    !Number.isFinite(item.score) ||
    item.score < 0 ||
    item.score > 1
  ) {
    throw new PiiServiceInvalidResponseError("invalid entity score");
  }

  return {
    entity_type: item.entity_type as SupportedEntity,
    start: item.start,
    end: item.end,
    score: item.score,
  };
}

/**
 * Strictly validate the response returned by the Python /detect service.
 */
export function validateDetectResponse(
  data: unknown,
  inputTextLength: number
): DetectResponsePayload {
  if (!isPlainObject(data)) {
    throw new PiiServiceInvalidResponseError("root must be an object");
  }

  if (!Array.isArray(data.entities)) {
    throw new PiiServiceInvalidResponseError("entities must be an array");
  }

  const entities = data.entities.map((item) =>
    validateDetectedSpan(item, inputTextLength)
  );

  return { entities };
}

/**
 * Strictly validate the response returned by the Python /mask service.
 */
export function validateMaskResponse(
  data: unknown,
  inputTextLength: number
): MaskResponsePayload {
  if (!isPlainObject(data)) {
    throw new PiiServiceInvalidResponseError("root must be an object");
  }

  if (typeof data.masked_text !== "string") {
    throw new PiiServiceInvalidResponseError("masked_text must be a string");
  }

  if (!Array.isArray(data.entities)) {
    throw new PiiServiceInvalidResponseError("entities must be an array");
  }

  const computedCounts: Record<string, number> = {};
  const entities: MaskedEntity[] = [];

  for (const item of data.entities) {
    const base = validateDetectedSpan(item, inputTextLength);
    const placeholder = (item as Record<string, unknown>).placeholder;
    const expectedPlaceholder = `<${base.entity_type}>`;
    if (placeholder !== expectedPlaceholder) {
      throw new PiiServiceInvalidResponseError(
        "placeholder does not match entity_type"
      );
    }

    computedCounts[base.entity_type] =
      (computedCounts[base.entity_type] ?? 0) + 1;
    entities.push({
      ...base,
      placeholder,
    });
  }

  if (!isPlainObject(data.entity_counts)) {
    throw new PiiServiceInvalidResponseError("entity_counts must be an object");
  }

  const countEntries = Object.entries(data.entity_counts);
  if (countEntries.length !== Object.keys(computedCounts).length) {
    throw new PiiServiceInvalidResponseError(
      "entity_counts keys do not match entities"
    );
  }

  const entityCounts: Record<string, number> = {};
  for (const [key, count] of countEntries) {
    if (!SUPPORTED_ENTITY_SET.has(key)) {
      throw new PiiServiceInvalidResponseError(
        "unsupported entity_counts key"
      );
    }
    if (
      typeof count !== "number" ||
      !Number.isInteger(count) ||
      count < 0 ||
      count !== computedCounts[key]
    ) {
      throw new PiiServiceInvalidResponseError(
        "entity_counts values do not match entities"
      );
    }
    entityCounts[key] = count;
  }

  return {
    masked_text: data.masked_text,
    entities,
    entity_counts: entityCounts,
  };
}

export interface HttpPiiClientOptions {
  baseUrl: string;
  timeoutMs: number;
  fetchFn?: typeof fetch;
}

/**
 * HTTP client for the Python PII Detector /mask endpoint.
 */
export class HttpPiiClient implements PiiClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: HttpPiiClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async detect(payload: DetectRequestPayload): Promise<DetectResponsePayload> {
    const json = await this.postJson("/detect", payload);
    return validateDetectResponse(json, [...payload.text].length);
  }

  async mask(payload: MaskRequestPayload): Promise<MaskResponsePayload> {
    const json = await this.postJson("/mask", payload);
    return validateMaskResponse(json, [...payload.text].length);
  }

  private async postJson(
    endpoint: "/detect" | "/mask",
    payload: DetectRequestPayload | MaskRequestPayload
  ): Promise<unknown> {
    let response: Response;
    try {
      response = await this.fetchFn(`${this.baseUrl}${endpoint}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      if (
        err instanceof Error &&
        (err.name === "TimeoutError" || err.name === "AbortError")
      ) {
        throw new PiiServiceTimeoutError();
      }
      throw new PiiServiceUnavailableError();
    }

    if (!response.ok) {
      throw new PiiServiceUpstreamError(response.status);
    }

    try {
      return await response.json();
    } catch {
      throw new PiiServiceInvalidResponseError("malformed JSON");
    }
  }
}
