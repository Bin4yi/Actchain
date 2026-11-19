package io.actchain.common.provenance;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * PACT L3 non-expansive discharge certificate.
 *
 * <p>Scoped strictly to {@code allowedRoles} and capped at {@code maxTrust}, so a human
 * confirmation for an email {@code TARGET} can never be replayed for a {@code COMMAND} argument.
 */
public record DischargeCertificate(
        String certId,
        String dischargedPredicate,
        String trustedProcedure,
        Set<ArgRole> allowedRoles,
        TrustLevel maxTrust,
        Instant expiresAt
) {
    public DischargeCertificate {
        Objects.requireNonNull(certId, "certId must not be null");
        Objects.requireNonNull(dischargedPredicate, "dischargedPredicate must not be null");
        Objects.requireNonNull(trustedProcedure, "trustedProcedure must not be null");
        Objects.requireNonNull(allowedRoles, "allowedRoles must not be null");
        Objects.requireNonNull(maxTrust, "maxTrust must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        if (certId.isBlank() || dischargedPredicate.isBlank() || trustedProcedure.isBlank()) {
            throw new IllegalArgumentException("certId, dischargedPredicate, and trustedProcedure must be non-blank");
        }
        if (allowedRoles.isEmpty()) {
            throw new IllegalArgumentException("allowedRoles must not be empty");
        }
        allowedRoles = Set.copyOf(allowedRoles);
    }

    public boolean isExpiredAt(Instant now) {
        Objects.requireNonNull(now, "now must not be null");
        return !now.isBefore(expiresAt);
    }

    public boolean permitsRole(ArgRole role) {
        Objects.requireNonNull(role, "role must not be null");
        return allowedRoles.contains(role);
    }
}
