package io.actchain.common.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;

/**
 * Local, zero-network-hop ThunderID JWT verifier and RFC 8693 nested {@code act}-claim parser.
 *
 * <p>Uses a locally cached {@link JWKSet} (fetched asynchronously from ThunderID's
 * {@code /.well-known/jwks.json}) so hot-path {@code CheckChain} calls never block on the IdP.
 */
public final class ThunderIdTokenParser {

    public static final int DEFAULT_MAX_ACT_DEPTH = 16;
    private static final Set<JWSAlgorithm> ALLOWED_ALGORITHMS = Set.of(
            JWSAlgorithm.RS256,
            JWSAlgorithm.ES256,
            JWSAlgorithm.EdDSA
    );

    private final ConfigurableJWTProcessor<SecurityContext> jwtProcessor;
    private final String expectedIssuer;
    private final int maxActDepth;
    private final Clock clock;

    public ThunderIdTokenParser(JWKSet cachedJwkSet, String expectedIssuer) {
        this(cachedJwkSet, expectedIssuer, DEFAULT_MAX_ACT_DEPTH, Clock.systemUTC());
    }

    public ThunderIdTokenParser(JWKSet cachedJwkSet, String expectedIssuer, int maxActDepth, Clock clock) {
        Objects.requireNonNull(cachedJwkSet, "cachedJwkSet must not be null");
        Objects.requireNonNull(expectedIssuer, "expectedIssuer must not be null");
        Objects.requireNonNull(clock, "clock must not be null");
        if (maxActDepth < 1) {
            throw new IllegalArgumentException("maxActDepth must be >= 1");
        }

        this.expectedIssuer = expectedIssuer;
        this.maxActDepth = maxActDepth;
        this.clock = clock;

        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(
                new JWSVerificationKeySelector<>(ALLOWED_ALGORITHMS, new ImmutableJWKSet<>(cachedJwkSet)));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                new JWTClaimsSet.Builder().issuer(expectedIssuer).build(),
                new HashSet<>(Set.of("sub", "iss", "exp"))
        ));
        this.jwtProcessor = processor;
    }

    /**
     * Verifies signature, issuer, and expiration locally and extracts the RFC 8693 {@code act} chain.
     */
    public DelegationChain parseAndVerify(String rawJwt) {
        Objects.requireNonNull(rawJwt, "rawJwt must not be null");
        if (rawJwt.isBlank()) {
            throw new InvalidDelegationTokenException("JWT must not be blank");
        }

        final JWTClaimsSet claims;
        try {
            claims = jwtProcessor.process(rawJwt, null);
        } catch (ParseException | BadJOSEException | JOSEException e) {
            throw new InvalidDelegationTokenException("ThunderID JWT verification failed: " + e.getMessage(), e);
        }

        Date exp = claims.getExpirationTime();
        Instant now = clock.instant();
        if (exp == null || !exp.toInstant().isAfter(now)) {
            throw new InvalidDelegationTokenException("ThunderID JWT is expired");
        }

        String subject = claims.getSubject();
        if (subject == null || subject.isBlank()) {
            throw new InvalidDelegationTokenException("ThunderID JWT is missing 'sub' claim");
        }

        List<String> actors = extractActChain(claims.getClaim("act"));
        Set<String> scopes = parseScopes(claims.getClaim("scope"));
        String tenantId = extractTenantId(claims);

        return new DelegationChain(
                subject,
                actors,
                scopes,
                tenantId,
                expectedIssuer,
                exp.toInstant()
        );
    }

    @SuppressWarnings("unchecked")
    private List<String> extractActChain(@Nullable Object actClaim) {
        if (actClaim == null) {
            return List.of();
        }
        List<String> actors = new ArrayList<>();
        Object current = actClaim;
        int depth = 0;

        while (current != null) {
            if (++depth > maxActDepth) {
                throw new InvalidDelegationTokenException(
                        "RFC 8693 'act' claim exceeded maximum allowed depth of " + maxActDepth);
            }
            if (!(current instanceof Map<?, ?> map)) {
                throw new InvalidDelegationTokenException("Malformed RFC 8693 'act' claim: expected JSON object");
            }
            Object subObj = map.get("sub");
            if (!(subObj instanceof String actorSub) || actorSub.isBlank()) {
                throw new InvalidDelegationTokenException("Malformed RFC 8693 'act' claim: missing non-blank 'sub'");
            }
            actors.add(actorSub);
            current = map.get("act");
        }
        return Collections.unmodifiableList(actors);
    }

    private static Set<String> parseScopes(@Nullable Object scopeClaim) {
        if (scopeClaim == null) {
            return Set.of();
        }
        if (scopeClaim instanceof String scopeStr) {
            return Arrays.stream(scopeStr.trim().split("\\s+"))
                    .filter(s -> !s.isEmpty())
                    .collect(Collectors.toUnmodifiableSet());
        }
        if (scopeClaim instanceof List<?> scopeList) {
            return scopeList.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .filter(s -> !s.isBlank())
                    .collect(Collectors.toUnmodifiableSet());
        }
        return Set.of();
    }

    private static @Nullable String extractTenantId(JWTClaimsSet claims) {
        Object tenant = claims.getClaim("tenant_id");
        if (tenant instanceof String s && !s.isBlank()) {
            return s;
        }
        Object ou = claims.getClaim("ou");
        if (ou instanceof String s && !s.isBlank()) {
            return s;
        }
        return null;
    }
}
