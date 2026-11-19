package io.actchain.common.audit;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * GDPR-safe, PII-free audit event envelope emitted asynchronously by {@code actchain-pdp}
 * and hash-chained by {@code provenance-vault}.
 *
 * <p>Never store raw PII, prompts, or document bodies in {@code attributes}; store only
 * opaque principal IDs, value reference IDs, SHA-256 digests, provenance tags, and verdicts.
 */
public record AuditEvent(
        String tenantId,
        String txnId,
        String eventType,
        Instant occurredAt,
        Map<String, Object> attributes
) {
    public AuditEvent {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(txnId, "txnId must not be null");
        Objects.requireNonNull(eventType, "eventType must not be null");
        Objects.requireNonNull(occurredAt, "occurredAt must not be null");
        Objects.requireNonNull(attributes, "attributes must not be null");
        attributes = Map.copyOf(attributes);
    }
}
