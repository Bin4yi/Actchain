package io.actchain.common.audit;

import java.util.function.Consumer;

/**
 * Transport-agnostic SPI for consuming PII-free audit events in {@code provenance-vault}.
 */
public interface AuditEventConsumer {
    void start(Consumer<AuditEvent> handler);
}
