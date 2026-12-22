import { SUPPORTED_ENTITIES, SupportedEntity } from "./piiClient";

export const POLICY_ACTIONS = ["allow", "mask", "block"] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

const SUPPORTED_ENTITY_SET = new Set<string>(SUPPORTED_ENTITIES);
const POLICY_ACTION_SET = new Set<string>(POLICY_ACTIONS);
const ALLOWED_TOP_LEVEL_KEYS = new Set(["version", "defaultAction", "entities"]);

export interface PrivacyPolicy {
  readonly version: "1.0";
  readonly defaultAction: PolicyAction;
  readonly entities: Readonly<Partial<Record<SupportedEntity, PolicyAction>>>;
}

export interface DetectedSpan {
  readonly entity_type: string;
  readonly start: number;
  readonly end: number;
  readonly score: number;
}

export interface PolicyEvaluationResult {
  readonly decision: PolicyAction;
  readonly blockedEntities: readonly SupportedEntity[];
  readonly entitiesToMask: readonly SupportedEntity[];
  readonly allowedEntities: readonly SupportedEntity[];
}

export const DEFAULT_PRIVACY_POLICY: PrivacyPolicy = Object.freeze({
  version: "1.0",
  defaultAction: "mask",
  entities: Object.freeze({}),
});

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Strictly validate an untrusted privacy policy object.
 */
export function validatePrivacyPolicy(input: unknown): PrivacyPolicy {
  if (!isPlainObject(input)) {
    throw new Error("Privacy policy must be a JSON object.");
  }

  for (const key of Object.keys(input)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      throw new Error(`Unsupported privacy policy property: "${key}".`);
    }
  }

  if (input.version !== "1.0") {
    throw new Error('Privacy policy version must be "1.0".');
  }

  if (
    typeof input.defaultAction !== "string" ||
    !POLICY_ACTION_SET.has(input.defaultAction)
  ) {
    throw new Error(
      'Privacy policy defaultAction must be "allow", "mask", or "block".'
    );
  }

  if (!isPlainObject(input.entities)) {
    throw new Error("Privacy policy entities must be a JSON object.");
  }

  const sanitizedEntities: Partial<Record<SupportedEntity, PolicyAction>> = {};
  for (const [entityKey, action] of Object.entries(input.entities)) {
    if (!SUPPORTED_ENTITY_SET.has(entityKey)) {
      throw new Error(`Unsupported entity type in privacy policy: "${entityKey}".`);
    }
    if (typeof action !== "string" || !POLICY_ACTION_SET.has(action)) {
      throw new Error(
        `Invalid action for entity "${entityKey}"; expected "allow", "mask", or "block".`
      );
    }
    sanitizedEntities[entityKey as SupportedEntity] = action as PolicyAction;
  }

  return Object.freeze({
    version: "1.0",
    defaultAction: input.defaultAction as PolicyAction,
    entities: Object.freeze(sanitizedEntities),
  });
}

/**
 * Load and validate a privacy policy from a JSON string, or return the default policy.
 */
export function loadPrivacyPolicy(rawJson?: string): PrivacyPolicy {
  if (rawJson === undefined || rawJson.trim().length === 0) {
    return DEFAULT_PRIVACY_POLICY;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error("Invalid PRIVACY_POLICY_JSON: malformed JSON.");
  }

  try {
    return validatePrivacyPolicy(parsed);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Invalid privacy policy.";
    throw new Error(`Invalid PRIVACY_POLICY_JSON: ${message}`);
  }
}

/**
 * Evaluate detected PII entities against a privacy policy without side effects.
 * Precedence: block > mask > allow.
 */
export function evaluatePolicy(
  policy: PrivacyPolicy,
  detectedEntities: readonly DetectedSpan[]
): PolicyEvaluationResult {
  const blockedSet = new Set<SupportedEntity>();
  const maskSet = new Set<SupportedEntity>();
  const allowSet = new Set<SupportedEntity>();

  for (const span of detectedEntities) {
    if (!SUPPORTED_ENTITY_SET.has(span.entity_type)) {
      throw new Error("Unsupported detected entity type.");
    }

    const entityType = span.entity_type as SupportedEntity;
    const action = policy.entities[entityType] ?? policy.defaultAction;

    if (action === "block") {
      blockedSet.add(entityType);
    } else if (action === "mask") {
      maskSet.add(entityType);
    } else {
      allowSet.add(entityType);
    }
  }

  if (blockedSet.size > 0) {
    return {
      decision: "block",
      blockedEntities: [...blockedSet].sort(),
      entitiesToMask: [],
      allowedEntities: [],
    };
  }

  if (maskSet.size > 0) {
    return {
      decision: "mask",
      blockedEntities: [],
      entitiesToMask: [...maskSet].sort(),
      allowedEntities: [...allowSet].sort(),
    };
  }

  return {
    decision: "allow",
    blockedEntities: [],
    entitiesToMask: [],
    allowedEntities: [...allowSet].sort(),
  };
}
