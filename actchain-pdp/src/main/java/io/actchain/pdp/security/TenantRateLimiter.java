package io.actchain.pdp.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.NullMarked;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@NullMarked
@Service
public class TenantRateLimiter {

    private final int maxRequestsPerSecond;
    private final Cache<String, AtomicInteger> windowCounters = Caffeine.newBuilder()
            .maximumSize(50_000)
            .expireAfterWrite(Duration.ofSeconds(2))
            .build();

    public TenantRateLimiter(
            @Value("${actchain.rate-limit.requests-per-second:100}") int maxRequestsPerSecond
    ) {
        this.maxRequestsPerSecond = maxRequestsPerSecond;
    }

    /**
     * Fixed 1-second window counter per tenant in local RAM (~0.0001 ms).
     * Returns true if allowed, false if tenant exceeded its per-second quota.
     */
    public boolean tryAcquire(String tenantId) {
        long currentSecond = Instant.now().getEpochSecond();
        String key = tenantId + ":" + currentSecond;
        AtomicInteger counter = windowCounters.get(key, k -> new AtomicInteger(0));
        return counter != null && counter.incrementAndGet() <= maxRequestsPerSecond;
    }
}