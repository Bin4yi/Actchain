package io.actchain.common.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class ThunderIdTokenParserTest {

    private static final String ISSUER = "https://localhost:8090";
    private static final Instant FIXED_NOW = Instant.now();
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);

    private static RSAKey signingKey;
    private static ThunderIdTokenParser parser;

    @BeforeAll
    static void setUpKeys() throws Exception {
        signingKey = new RSAKeyGenerator(2048).keyID("thunderid-test-kid-1").generate();
        JWKSet publicJwks = new JWKSet(signingKey.toPublicJWK());
        parser = new ThunderIdTokenParser(publicJwks, ISSUER, 16, FIXED_CLOCK);
    }

    @Test
    void parsesNestedRfc8693ActChainAndScopes() throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject("user:alice")
                .claim("tenant_id", "tenant-acme")
                .claim("scope", "mcp:tools:read mcp:mail:send")
                .claim("act", Map.of(
                        "sub", "agent:sql_subagent",
                        "act", Map.of("sub", "agent:planner")
                ))
                .expirationTime(Date.from(FIXED_NOW.plusSeconds(300)))
                .build();

        String jwt = sign(claims, signingKey);
        DelegationChain chain = parser.parseAndVerify(jwt);

        assertThat(chain.subject()).isEqualTo("user:alice");
        assertThat(chain.actors()).containsExactly("agent:sql_subagent", "agent:planner");
        assertThat(chain.allPrincipals()).containsExactly("user:alice", "agent:sql_subagent", "agent:planner");
        assertThat(chain.scopes()).containsExactlyInAnyOrder("mcp:tools:read", "mcp:mail:send");
        assertThat(chain.tenantId()).isEqualTo("tenant-acme");
    }

    @Test
    void rejectsExpiredToken() throws Exception {
        JWTClaimsSet expired = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject("user:alice")
                .expirationTime(Date.from(FIXED_NOW.minusSeconds(10)))
                .build();

        String jwt = sign(expired, signingKey);

        assertThatThrownBy(() -> parser.parseAndVerify(jwt))
                .isInstanceOf(InvalidDelegationTokenException.class);
    }

    @Test
    void rejectsTokenSignedByUnknownKey() throws Exception {
        RSAKey rogueKey = new RSAKeyGenerator(2048).keyID("rogue-kid").generate();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject("user:alice")
                .expirationTime(Date.from(FIXED_NOW.plusSeconds(300)))
                .build();

        String jwt = sign(claims, rogueKey);

        assertThatThrownBy(() -> parser.parseAndVerify(jwt))
                .isInstanceOf(InvalidDelegationTokenException.class);
    }

    private static String sign(JWTClaimsSet claims, RSAKey key) throws Exception {
        SignedJWT signedJWT = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                claims
        );
        signedJWT.sign(new RSASSASigner(key));
        return signedJWT.serialize();
    }
}
