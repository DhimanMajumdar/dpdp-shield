import { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { AuditErrorCategory } from "../services/auditService";
import {
  DetectRequestPayload,
  MaskRequestPayload,
  MaskResponsePayload,
  PiiClient,
  PiiServiceInvalidResponseError,
  PiiServiceTimeoutError,
  PiiServiceUnavailableError,
  PiiServiceUpstreamError,
  SUPPORTED_ENTITIES,
} from "../services/piiClient";
import {
  DEFAULT_PRIVACY_POLICY,
  evaluatePolicy,
  PrivacyPolicy,
} from "../services/policyEngine";

export interface MaskAuditState {
  startMs: number;
  entityCounts: Record<string, number>;
  errorCategory: AuditErrorCategory | null;
  recorded: boolean;
}

const maskAuditStates = new WeakMap<FastifyRequest, MaskAuditState>();

export function initMaskAuditState(request: FastifyRequest): void {
  maskAuditStates.set(request, {
    startMs: performance.now(),
    entityCounts: {},
    errorCategory: null,
    recorded: false,
  });
}

export function getMaskAuditState(
  request: FastifyRequest
): MaskAuditState | undefined {
  return maskAuditStates.get(request);
}

export function setMaskAuditError(
  request: FastifyRequest,
  category: AuditErrorCategory
): void {
  const state = maskAuditStates.get(request);
  if (state) {
    state.errorCategory = category;
    state.entityCounts = {};
  }
}

export function setMaskAuditSuccess(
  request: FastifyRequest,
  entityCounts: Record<string, number>
): void {
  const state = maskAuditStates.get(request);
  if (state) {
    state.entityCounts = entityCounts;
    state.errorCategory = null;
  }
}

const maskBodySchema = {
  type: "object",
  additionalProperties: false,
  required: ["text"],
  properties: {
    text: {
      type: "string",
      minLength: 1,
      maxLength: 50000,
    },
    score_threshold: {
      type: "number",
      minimum: 0,
      maximum: 1,
    },
    entities: {
      type: "array",
      items: {
        type: "string",
        enum: [...SUPPORTED_ENTITIES],
      },
    },
  },
} as const;

/**
 * Register the POST /v1/mask route on the Fastify instance.
 */
export function registerMaskRoutes(
  app: FastifyInstance,
  piiClient: PiiClient,
  privacyPolicy: PrivacyPolicy = DEFAULT_PRIVACY_POLICY
): void {
  app.post<{ Body: MaskRequestPayload }>(
    "/v1/mask",
    {
      schema: {
        body: maskBodySchema,
      },
    },
    async (
      request: FastifyRequest<{ Body: MaskRequestPayload }>,
      reply: FastifyReply
    ) => {
      const { text, score_threshold } = request.body;

      if (text.trim().length === 0) {
        setMaskAuditError(request, "validation_error");
        return reply.status(400).send({
          error: "validation_error",
          message: "text must not be empty or whitespace-only.",
        });
      }

      if (
        score_threshold !== undefined &&
        !Number.isFinite(score_threshold)
      ) {
        setMaskAuditError(request, "validation_error");
        return reply.status(400).send({
          error: "validation_error",
          message: "score_threshold must be a finite number.",
        });
      }

      const detectPayload: DetectRequestPayload = {
        text,
        entities: [...SUPPORTED_ENTITIES],
      };
      if (score_threshold !== undefined) {
        detectPayload.score_threshold = score_threshold;
      }

      try {
        const detectResult = await piiClient.detect(detectPayload);
        const evaluation = evaluatePolicy(privacyPolicy, detectResult.entities);

        if (evaluation.decision === "block") {
          setMaskAuditError(request, "policy_blocked");
          request.log.info(
            { blockedEntities: evaluation.blockedEntities },
            "Request blocked by privacy policy"
          );
          return reply.status(422).send({
            error: "policy_blocked",
            message: "Request blocked by privacy policy.",
            blocked_entities: [...evaluation.blockedEntities],
          });
        }

        if (evaluation.entitiesToMask.length === 0) {
          const allowResult: MaskResponsePayload = {
            masked_text: text,
            entities: [],
            entity_counts: {},
          };
          setMaskAuditSuccess(request, allowResult.entity_counts);
          return reply.status(200).send(allowResult);
        }

        const maskPayload: MaskRequestPayload = {
          text,
          entities: [...evaluation.entitiesToMask],
        };
        if (score_threshold !== undefined) {
          maskPayload.score_threshold = score_threshold;
        }

        const result = await piiClient.mask(maskPayload);
        setMaskAuditSuccess(request, result.entity_counts);
        return reply.status(200).send(result);
      } catch (err) {
        if (err instanceof PiiServiceTimeoutError) {
          setMaskAuditError(request, "pii_service_timeout");
          request.log.warn("PII detector request timed out");
          return reply.status(504).send({
            error: "pii_service_timeout",
            message: "PII detection service timed out.",
          });
        }

        if (err instanceof PiiServiceUnavailableError) {
          setMaskAuditError(request, "pii_service_unavailable");
          request.log.warn("PII detector service unavailable");
          return reply.status(503).send({
            error: "pii_service_unavailable",
            message: "PII detection service is unavailable.",
          });
        }

        if (err instanceof PiiServiceInvalidResponseError) {
          setMaskAuditError(request, "pii_service_invalid_response");
          request.log.warn("PII detector returned invalid response");
          return reply.status(502).send({
            error: "pii_service_invalid_response",
            message: "PII detection service returned an invalid response.",
          });
        }

        if (err instanceof PiiServiceUpstreamError) {
          setMaskAuditError(request, "pii_service_error");
          request.log.warn(
            { upstreamStatus: err.statusCode },
            "PII detector returned upstream error"
          );
          return reply.status(502).send({
            error: "pii_service_error",
            message: "PII detection service returned an error.",
          });
        }

        setMaskAuditError(request, "internal_error");
        request.log.error("Unexpected error while masking text");
        return reply.status(500).send({
          error: "internal_error",
          message: "An unexpected error occurred.",
        });
      }
    }
  );
}
