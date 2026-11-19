package io.actchain.common.audit;

/**
 * Transport-agnostic SPI for async audit delivery.
 * Implemented by Redis Streams in v0.1 and swappable for Kafka in v0.2.
 */
public interface AuditEventPublisher {
    void publish(AuditEvent event);
}
