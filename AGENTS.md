## 1. Project Overview

**Project:** DPDP Shield

DPDP Shield is a developer-first privacy middleware for AI applications.

Its purpose is to help applications protect sensitive personal information before sending data to external LLM providers.

It aims to provide:
- Indian PII detection and masking.
- Policy-based data handling.
- Privacy-related audit trails.
- Subject-level data deletion across connected storage systems.

**Important:** DPDP Shield aims to support DPDP-aligned engineering practices. It does not claim or guarantee legal compliance.

## 2. Initial MVP Scope

Build only these capabilities initially:

1. Detect common Indian PII.
2. Mask sensitive information before LLM requests.
3. Forward sanitized prompts to an LLM provider.
4. Record privacy-related audit metadata.
5. Delete subject-related records from PostgreSQL and Qdrant.

Do not build additional features without explicit approval.

## 3. Technology Stack

Initial technology choices:

- API: Node.js, TypeScript, Fastify.
- PII detection: Python, FastAPI, Microsoft Presidio.
- Database: PostgreSQL.
- Vector database: Qdrant.
- Background jobs: Redis and BullMQ.
- Dashboard: Next.js and Tailwind CSS.
- Local development: Docker Compose.

Do not introduce additional frameworks, libraries or infrastructure without explaining why and receiving approval.

## 4. Engineering Principles

- Prefer simple, readable and maintainable code.
- Avoid premature abstraction and overengineering.
- Keep modules focused on clear responsibilities.
- Validate external inputs.
- Handle errors explicitly.
- Never expose sensitive personal information in logs.
- Use environment variables for secrets.
- Never commit credentials or sensitive data.
- Use synthetic data for development and testing.

## 5. AI Development Workflow

Follow this workflow for every task:

### Brief
Every task must define:
- Goal
- Context
- Limit
- Done when

### Plan
- Inspect the existing code before proposing changes.
- Explain the implementation approach.
- Identify affected files.
- Identify tests.
- Wait for explicit approval before writing code.

### Slice
- Implement one small, independently verifiable feature.
- Avoid unrelated changes.
- Keep each slice focused on one user-visible or system capability.

### Run
- Write or update tests before implementing the feature.
- Run relevant tests.
- Report failures honestly.
- Never claim something works without verification.

### Save
- Summarize changed files and decisions.
- Explain important implementation details.
- Suggest a meaningful Git commit message.
- Never commit or push without explicit approval.

## 6. Testing Rules

- Write tests before feature implementation wherever practical.
- Test normal, invalid and boundary inputs.
- Prefer simple, deterministic tests.
- Use synthetic Indian PII data.
- Never use real customer information in tests.
- Do not skip or weaken tests just to make a build pass.

## 7. Security Rules

- Never log raw prompts containing unmasked PII.
- Never store API keys in source code.
- Validate and sanitize external inputs.
- Treat tenant boundaries as security boundaries.
- Make deletion operations traceable and verifiable.
- Never claim successful deletion without confirmation from the relevant storage system.

## 8. Restrictions

Unless explicitly approved:

- Do not expand the MVP scope.
- Do not introduce microservices unnecessarily.
- Do not add Kubernetes or complex cloud infrastructure.
- Do not build the dashboard before core backend functionality works.
- Do not rewrite working code unnecessarily.
- Do not modify unrelated files.
- Do not make architectural decisions silently.

## 9. Communication Expectations

For every task:

1. Explain the proposed approach briefly.
2. Wait for approval before implementation.
3. State which files were changed.
4. Explain important decisions and trade-offs.
5. Show test results.
6. Mention limitations and unfinished work.

The developer owns all architectural decisions and must understand the important code changes before accepting them.

## 10. Current Development Status

**Stage:** Project initialization.

**Completed:**
- GitHub repository created.
- Initial local repository setup.
- Project onboarding document created.

**Current task:** Establish project documentation and approve the initial architecture.

**No application code has been implemented yet.**