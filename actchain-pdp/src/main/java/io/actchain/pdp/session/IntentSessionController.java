package io.actchain.pdp.session;

import io.actchain.common.scope.ScopeWideningException;
import java.util.List;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.server.ResponseStatusException;

import io.actchain.common.scope.AuthorizationScope;
import io.actchain.pdp.db.TenantTransactionTemplate;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.ObjectMapper;

@NullMarked
@RestController
@RequestMapping("/v1/sessions")
public class IntentSessionController {

    private final TenantTransactionTemplate tenantTx;
    private final ObjectMapper objectMapper;
    private final StringRedisTemplate redis;

    public IntentSessionController(
            TenantTransactionTemplate tenantTx,
            ObjectMapper objectMapper,
            StringRedisTemplate redis
    ) {
        this.tenantTx = tenantTx;
        this.objectMapper = objectMapper;
        this.redis = redis;
    }

    public record CreateIntentRequest(
            String initiatingSub,
            Map<String, Object> tctx,
            AuthorizationScope rootScope,
            long ttlSeconds
    ) {}

    public record CreateIntentResponse(
            UUID txnId,
            String tenantId,
            String initiatingSub,
            int maxToolCalls,
            Instant expiresAt
    ) {}

    @PostMapping("/intent")
    @ResponseStatus(HttpStatus.CREATED)
    public CreateIntentResponse createIntent(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @RequestBody CreateIntentRequest request
    ) {
        long ttl = Math.max(60, request.ttlSeconds());
        Instant expiresAt = Instant.now().plusSeconds(ttl);
        String tctxJson = objectMapper.writeValueAsString(request.tctx());
        String scopeJson = objectMapper.writeValueAsString(request.rootScope());

        // 1. Save permanent RLS-locked session in PostgreSQL 18
        UUID txnId = tenantTx.executeForTenant(tenantId, jdbc ->
                jdbc.queryForObject(
                        """
                        INSERT INTO intent_sessions
                            (tenant_id, initiating_sub, tctx_json, root_scope_json, max_tool_calls, expires_at)
                        VALUES (?, ?, ?::jsonb, ?::jsonb, ?, ?)
                        RETURNING txn_id
                        """,
                        UUID.class,
                        tenantId,
                        request.initiatingSub(),
                        tctxJson,
                        scopeJson,
                        request.rootScope().maxToolCalls(),
                        Timestamp.from(expiresAt)
                )
        );

        // 2. Seed fast atomic call-budget counter in Redis with matching TTL
        String budgetKey = "actchain:budget:" + tenantId + ":" + txnId;
        redis.opsForValue().set(
                budgetKey,
                String.valueOf(request.rootScope().maxToolCalls()),
                Duration.ofSeconds(ttl)
        );

        return new CreateIntentResponse(
                txnId, tenantId, request.initiatingSub(), request.rootScope().maxToolCalls(), expiresAt
        );
    }
    public record AttenuateRequest(AuthorizationScope requestedScope) {}

    public record AttenuateResponse(UUID txnId, AuthorizationScope effectiveScope) {}

    @PostMapping("/{txnId}/attenuate")
    public AttenuateResponse attenuate(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @PathVariable UUID txnId,
            @RequestBody AttenuateRequest request
    ) {
        // 1. Load parent scope inside RLS-locked transaction (other tenants get 404!)
        AuthorizationScope effective = tenantTx.executeForTenant(tenantId, jdbc -> {
            List<String> rows = jdbc.queryForList(
                    "SELECT root_scope_json::text FROM intent_sessions WHERE txn_id = ?",
                    String.class,
                    txnId
            );
            if (rows.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Session not found: " + txnId);
            }

            AuthorizationScope parentScope = objectMapper.readValue(rows.getFirst(), AuthorizationScope.class);

            // 2. Throws ScopeWideningException (403) if child widens R/A/D, budget, or drops X!
            AuthorizationScope narrowed = parentScope.attenuateStrict(request.requestedScope());

            // 3. Persist narrowed scope in PostgreSQL 18
            String narrowedJson = objectMapper.writeValueAsString(narrowed);
            jdbc.update(
                    "UPDATE intent_sessions SET root_scope_json = ?::jsonb, max_tool_calls = ? WHERE txn_id = ?",
                    narrowedJson,
                    narrowed.maxToolCalls(),
                    txnId
            );
            return narrowed;
        });

        // 4. Shrink Redis budget to match (keeping existing TTL)
        String budgetKey = "actchain:budget:" + tenantId + ":" + txnId;
        Long remainingTtl = redis.getExpire(budgetKey);
        if (remainingTtl != null && remainingTtl > 0) {
            redis.opsForValue().set(budgetKey, String.valueOf(effective.maxToolCalls()), Duration.ofSeconds(remainingTtl));
        }

        return new AttenuateResponse(txnId, effective);
    }

    @ExceptionHandler(ScopeWideningException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public Map<String, String> handleScopeWidening(ScopeWideningException ex) {
        return Map.of("error", "SCOPE_WIDENING_REJECTED", "message", ex.getMessage());
    }
}