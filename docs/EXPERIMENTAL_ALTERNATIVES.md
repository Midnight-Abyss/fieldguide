# Cloud experiment map

## P0 — Portability and provenance
- Easy: storage interface around content-addressed artifacts and signed bundle manifests.
- Easy: provider contract tests with temporary local directories.
- Medium: optional S3/R2 artifact backend; preserve signature verification and offline import.
- Hard: multi-publisher trust roots, revocation and portable restore.

## P1 — Search and AI
- Easy: benchmark local SQLite/FTS and current retrieval.
- Medium: compare Bedrock embeddings/Knowledge Bases with local sentence-transformers and Chroma.
- Hard: relevance evaluation, citation fidelity, model drift and reproducible index rebuilds.

## P2 — Automation
Lambda + EventBridge for scheduled refresh; Cloudflare Workers/Queues for low-cost triggers; Temporal/Inngest only if durable orchestration is needed.

## Non-absolute path
Local offline mode remains the reference. S3/R2 storage is independent of hosted inference. Add AI only after a labeled relevance benchmark. Offline bundle verification must not require cloud availability.

## Acceptance
Content hashes, signature verification, offline restore, provenance, deterministic rebuild and bounded fetch policy.