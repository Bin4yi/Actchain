package io.actchain.pdp.security;

import com.nimbusds.jose.jwk.JWKSet;
import io.actchain.common.auth.DelegationChain;
import io.actchain.common.auth.InvalidDelegationTokenException;
import io.actchain.common.auth.ThunderIdTokenParser;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwksTokenVerifierService {

    private static final Logger log = LoggerFactory.getLogger(JwksTokenVerifierService.class);

    private final String jwksUri;
    private final String expectedIssuer;
    private final HttpClient httpClient;
    private final AtomicReference<ThunderIdTokenParser> cachedParser = new AtomicReference<>();

    public JwksTokenVerifierService(
            @Value("${actchain.thunderid.jwks-uri:https://localhost:8090/oauth2/jwks}") String jwksUri,
            @Value("${actchain.thunderid.issuer:https://localhost:8090}") String expectedIssuer
    ) {
        this.jwksUri = jwksUri;
        this.expectedIssuer = expectedIssuer;
        this.httpClient = buildLocalDevHttpClient();
        refreshJwks();
    }

    public final void refreshJwks() {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(jwksUri))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                JWKSet jwkSet = JWKSet.parse(resp.body());
                cachedParser.set(new ThunderIdTokenParser(jwkSet, expectedIssuer));
                log.info("Loaded {} public signing keys from ThunderID JWKS ({})",
                        jwkSet.getKeys().size(), jwksUri);
            } else {
                log.warn("ThunderID JWKS returned HTTP {} from {}", resp.statusCode(), jwksUri);
            }
        } catch (Exception e) {
            log.warn("Could not load ThunderID JWKS from {} (will retry on demand): {}", jwksUri, e.getMessage());
        }
    }

    public DelegationChain verifyBearerToken(String rawJwt) {
        ThunderIdTokenParser parser = cachedParser.get();
        if (parser == null) {
            refreshJwks();
            parser = cachedParser.get();
        }
        if (parser == null) {
            throw new InvalidDelegationTokenException("ThunderID JWKS keys are unavailable");
        }
        return parser.parseAndVerify(rawJwt);
    }

    public int loadedKeyCount() {
        return cachedParser.get() != null ? 1 : 0;
    }

    private static HttpClient buildLocalDevHttpClient() {
        try {
            // Local dev only: ThunderID Docker uses a self-signed localhost TLS certificate
            TrustManager[] trustAll = new TrustManager[]{new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
            }};
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, trustAll, new SecureRandom());
            return HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(3)).build();
        } catch (Exception e) {
            return HttpClient.newHttpClient();
        }
    }
}