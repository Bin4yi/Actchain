package io.actchain.pdp.revocation;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.actchain.pdp.db.TenantTransactionTemplate;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;
import org.springframework.stereotype.Service;

@NullMarked
@Service
public class RevocationService {

    public static final String REVOCATION_CHANNEL = "actchain:revocations";

    private final TenantTransactionTemplate tenantTx;
    private final StringRedisTemplate redis;
    private final Cache<String, Boolean> revokedTxnCache = Caffeine.newBuilder()
            .maximumSize(100_000)
            .expireAfterWrite(Duration.ofHours(24))
            .build();

    public RevocationService(TenantTransactionTemplate tenantTx, StringRedisTemplate redis) {
        this.tenantTx = tenantTx;
        this.redis = redis;
    }

    /** Subscribes this pod to Redis Pub/Sub so revocations propagate in <10ms across all pods. */
    @Bean
    RedisMessageListenerContainer revocationListenerContainer(RedisConnectionFactory factory) {
        RedisMessageListenerContainer container = new RedisMessageListenerContainer();
        container.setConnectionFactory(factory);
        container.addMessageListener(
                (message, pattern) -> {
                    String key = new String(message.getBody(), StandardCharsets.UTF_8);
                    revokedTxnCache.put(key, Boolean.TRUE);
                },
                new ChannelTopic(REVOCATION_CHANNEL)
        );
        return container;
    }

    public Instant revokeTransaction(String tenantId, UUID txnId, String reason, String revokedBy) {
        Instant now = Instant.now();

        // 1. Persist durably in PostgreSQL 18 (RLS-locked, idempotent)
        tenantTx.executeForTenant(tenantId, jdbc -> jdbc.update(
                """
                INSERT INTO revoked_transactions (tenant_id, txn_id, reason, revoked_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (tenant_id, txn_id) DO NOTHING
                """,
                tenantId, txnId, reason, revokedBy
        ));

        // 2. Update local cache + broadcast to all pods via Redis Pub/Sub
        String key = cacheKey(tenantId, txnId);
        revokedTxnCache.put(key, Boolean.TRUE);
        redis.convertAndSend(REVOCATION_CHANNEL, key);

        return now;
    }

    public boolean isTransactionRevoked(String tenantId, UUID txnId) {
        String key = cacheKey(tenantId, txnId);
        if (Boolean.TRUE.equals(revokedTxnCache.getIfPresent(key))) {
            return true; // Fast path: <1ms in-memory hit
        }
        // Cold-pod fallback: check PostgreSQL 18 under RLS
        Integer count = tenantTx.executeForTenant(tenantId, jdbc -> jdbc.queryForObject(
                "SELECT count(*) FROM revoked_transactions WHERE txn_id = ?",
                Integer.class,
                txnId
        ));
        boolean revoked = count != null && count > 0;
        if (revoked) {
            revokedTxnCache.put(key, Boolean.TRUE);
        }
        return revoked;
    }

    private static String cacheKey(String tenantId, UUID txnId) {
        return tenantId + ":" + txnId;
    }
}