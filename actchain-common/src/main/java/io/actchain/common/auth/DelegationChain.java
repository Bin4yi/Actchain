package io.actchain.common.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Parsed, cryptographically verified ThunderID RFC 8693 delegation chain.
 *
 * <p>{@code subject} is the initiating principal ({@code sub}, e.g. {@code user:alice}),
 * and {@code actors} lists nested {@code act.sub} hops in outer-to-inner order
 * (e.g. {@code [agent:sql_subagent, agent:planner]}).
 */
public record DelegationChain(
        String subject,
        List<String> actors,
        Set<String> scopes,
        @Nullable String tenantId,
        String issuer,
        Instant expiresAt
) {
    public DelegationChain {
        Objects.requireNonNull(subject, "subject must not be null");
        Objects.requireNonNull(actors, "actors must not be null");
        Objects.requireNonNull(scopes, "scopes must not be null");
        Objects.requireNonNull(issuer, "issuer must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        if (subject.isBlank()) {
            throw new IllegalArgumentException("subject must not be blank");
        }
        actors = List.copyOf(actors);
        scopes = Set.copyOf(scopes);
    }

    /**
     * Returns all principals in the chain starting with {@code subject} followed by every actor hop,
     * used for parallel ReBAC graph intersection and revocation checks.
     */
    public List<String> allPrincipals() {
        List<String> all = new ArrayList<>(1 + actors.size());
        all.add(subject);
        all.addAll(actors);
        return Collections.unmodifiableList(all);
    }
}
