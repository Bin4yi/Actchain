package io.actchain.pdp.revocation.dto;

import java.time.Instant;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;

@NullMarked
public record RevokeResponse(UUID txnId, String tenantId, String reason, Instant revokedAt) {}