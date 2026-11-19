package io.actchain.common.provenance;

import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Value-level provenance &amp; CaMeL reader capability tag.
 *
 * <p>Tracks accumulated origins (preventing provenance laundering across intermediate tools),
 * monotonically lowered trust, CaMeL confidentiality {@code readers}, and unresolved obligations.
 */
public record ProvenanceTag(
        String valueRefId,
        Set<String> origins,
        TrustLevel trust,
        Set<String> readers,
        Set<String> obligations
) {
    public static final String PUBLIC_WILDCARD = "*";
    public static final Set<String> PUBLIC_READERS = Set.of(PUBLIC_WILDCARD);

    public ProvenanceTag {
        Objects.requireNonNull(valueRefId, "valueRefId must not be null");
        Objects.requireNonNull(origins, "origins must not be null");
        Objects.requireNonNull(trust, "trust must not be null");
        Objects.requireNonNull(readers, "readers must not be null");
        Objects.requireNonNull(obligations, "obligations must not be null");
        if (valueRefId.isBlank()) {
            throw new IllegalArgumentException("valueRefId must not be blank");
        }
        origins = Set.copyOf(origins);
        readers = Set.copyOf(readers);
        obligations = Set.copyOf(obligations);
    }

    /**
     * Conservative cross-step merge:
     * {@code (O1 ∪ O2, min(T1, T2), intersectReaders(R1, R2), B1 ∪ B2)}.
     */
    public ProvenanceTag merge(ProvenanceTag other, String mergedValueRefId) {
        Objects.requireNonNull(other, "other must not be null");
        Objects.requireNonNull(mergedValueRefId, "mergedValueRefId must not be null");
        return new ProvenanceTag(
                mergedValueRefId,
                union(this.origins, other.origins),
                TrustLevel.min(this.trust, other.trust),
                intersectReaders(this.readers, other.readers),
                union(this.obligations, other.obligations)
        );
    }

    /**
     * Records a value passing through an intermediate tool (e.g., {@code format_text}).
     * Retains all prior origins and never elevates trust above {@code min(this.trust, toolOutputTrust)},
     * preventing provenance laundering.
     */
    public ProvenanceTag transformThrough(String toolOrigin, TrustLevel toolOutputTrust, String newValueRefId) {
        Objects.requireNonNull(toolOrigin, "toolOrigin must not be null");
        Objects.requireNonNull(toolOutputTrust, "toolOutputTrust must not be null");
        if (toolOrigin.isBlank()) {
            throw new IllegalArgumentException("toolOrigin must not be blank");
        }
        Set<String> nextOrigins = new HashSet<>(this.origins);
        nextOrigins.add(toolOrigin);
        return new ProvenanceTag(
                newValueRefId,
                Collections.unmodifiableSet(nextOrigins),
                TrustLevel.min(this.trust, toolOutputTrust),
                this.readers,
                this.obligations
        );
    }

    /**
     * Applies a PACT L3 non-expansive {@link DischargeCertificate} for a specific {@link ArgRole}.
     * Retains all original origins (appending {@code trustedProcedure}), removes only the
     * {@code dischargedPredicate} obligation, and caps trust at {@code cert.maxTrust()}.
     */
    public ProvenanceTag applyDischarge(
            DischargeCertificate certificate,
            ArgRole targetRole,
            Instant now,
            String dischargedValueRefId
    ) {
        Objects.requireNonNull(certificate, "certificate must not be null");
        Objects.requireNonNull(targetRole, "targetRole must not be null");
        Objects.requireNonNull(now, "now must not be null");
        if (certificate.isExpiredAt(now)) {
            throw new DischargeRejectedException(
                    "DischargeCertificate " + certificate.certId() + " expired at " + certificate.expiresAt());
        }
        if (!certificate.permitsRole(targetRole)) {
            throw new DischargeRejectedException(
                    "DischargeCertificate " + certificate.certId()
                            + " is not valid for role " + targetRole
                            + " (allowed: " + certificate.allowedRoles() + ")");
        }

        Set<String> nextOrigins = new HashSet<>(this.origins);
        nextOrigins.add(certificate.trustedProcedure());

        Set<String> nextObligations = new HashSet<>(this.obligations);
        nextObligations.remove(certificate.dischargedPredicate());

        // Non-expansive: discharged trust is strictly bounded by certificate.maxTrust()
        TrustLevel dischargedTrust = certificate.maxTrust();

        return new ProvenanceTag(
                dischargedValueRefId,
                Collections.unmodifiableSet(nextOrigins),
                dischargedTrust,
                this.readers,
                Collections.unmodifiableSet(nextObligations)
        );
    }

    /**
     * CaMeL confidentiality check: returns true iff {@code recipient} is authorized to read this value.
     */
    public boolean canBeReadBy(String recipient) {
        Objects.requireNonNull(recipient, "recipient must not be null");
        if (readers.contains(PUBLIC_WILDCARD)) {
            return true;
        }
        return readers.contains(recipient);
    }

    /**
     * CaMeL reader intersection:
     * <ul>
     *   <li>{@code {"*"} ∩ R = R}</li>
     *   <li>{@code R ∩ {"*"} = R}</li>
     *   <li>{@code R1 ∩ R2 = set intersection (empty set means fail-closed / unreadable)}</li>
     * </ul>
     */
    public static Set<String> intersectReaders(Set<String> r1, Set<String> r2) {
        Objects.requireNonNull(r1, "r1 must not be null");
        Objects.requireNonNull(r2, "r2 must not be null");
        boolean r1Public = r1.contains(PUBLIC_WILDCARD);
        boolean r2Public = r2.contains(PUBLIC_WILDCARD);
        if (r1Public && r2Public) {
            return PUBLIC_READERS;
        }
        if (r1Public) {
            return Set.copyOf(r2);
        }
        if (r2Public) {
            return Set.copyOf(r1);
        }
        Set<String> intersection = new HashSet<>(r1);
        intersection.retainAll(r2);
        return Collections.unmodifiableSet(intersection);
    }

    private static Set<String> union(Set<String> left, Set<String> right) {
        Set<String> result = new HashSet<>(left);
        result.addAll(right);
        return Collections.unmodifiableSet(result);
    }
}
