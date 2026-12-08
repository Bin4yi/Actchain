package io.actchain.pdp.revocation.dto;

import org.jspecify.annotations.NullMarked;

@NullMarked
public record RevokeRequest(String reason, String revokedBy) {}