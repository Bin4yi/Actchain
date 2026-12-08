package io.actchain.pdp.engine;

import io.actchain.common.scope.ActionPair;
import io.actchain.common.scope.AuthorizationScope;
import io.actchain.pdp.authzen.dto.AuthZenRequest;
import io.actchain.pdp.authzen.dto.AuthZenResponse;
import io.actchain.pdp.contract.ToolContractService;
import io.actchain.pdp.db.TenantTransactionTemplate;
import io.actchain.pdp.provenance.ProvenanceService;
import io.actchain.pdp.revocation.RevocationService;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;
import io.actchain.pdp.rebac.RebacService;

@NullMarked
@Service
public class PolicyDecisionEngine {

    private final TenantTransactionTemplate tenantTx;
    private final RevocationService revocationService;
    private final StringRedisTemplate redis;
    private final ObjectMapper objectMapper;
    private final RebacService rebacService;
    private final ProvenanceService provenanceService;
    private final ToolContractService toolContractService;

    public PolicyDecisionEngine(
            TenantTransactionTemplate tenantTx,
            RevocationService revocationService,
            StringRedisTemplate redis,
            ObjectMapper objectMapper,
            RebacService rebacService,
            ProvenanceService provenanceService,
            ToolContractService toolContractService
    ) {
        this.tenantTx = tenantTx;
        this.revocationService = revocationService;
        this.redis = redis;
        this.objectMapper = objectMapper;
        this.rebacService = rebacService;
        this.provenanceService = provenanceService;
        this.toolContractService = toolContractService;
    }

    public AuthZenResponse evaluate(String tenantId, AuthZenRequest request) {
        Map<String, Object> ctx = request.context();
        if (ctx == null || ctx.get("txn_id") == null) {
            return AuthZenResponse.deny("MISSING_TXN_ID", "context.txn_id is required");
        }

        UUID txnId;
        try {
            txnId = UUID.fromString(ctx.get("txn_id").toString());
        } catch (IllegalArgumentException e) {
            return AuthZenResponse.deny("INVALID_TXN_ID", "context.txn_id must be a valid UUID");
        }

        // CHECK 1a: Instant Cascade Kill-Switch (Caffeine L1 RAM -> Postgres fallback)
        if (revocationService.isTransactionRevoked(tenantId, txnId)) {
            return AuthZenResponse.deny("REVOKED_TRANSACTION", "Transaction was revoked: " + txnId);
        }

        // Load effective AuthorizationScope from PostgreSQL 18 under RLS
        List<String> rows = tenantTx.executeForTenant(tenantId, jdbc -> jdbc.queryForList(
                "SELECT root_scope_json::text FROM intent_sessions WHERE txn_id = ?",
                String.class,
                txnId
        ));

        // Load effective AuthorizationScope + tctx from PostgreSQL 18 under RLS (1 single query)
        var sessionRows = tenantTx.executeForTenant(tenantId, jdbc ->
                jdbc.queryForList(
                        "SELECT root_scope_json::text AS scope_json, tctx_json::text AS tctx_json "
                                + "FROM intent_sessions WHERE txn_id = ?",
                        txnId
                ));
        if (sessionRows.isEmpty()) {
            return AuthZenResponse.deny("SESSION_NOT_FOUND", "No active session for txn_id: " + txnId);
        }
        String scopeJson = (String) sessionRows.getFirst().get("scope_json");
        String tctxJson = (String) sessionRows.getFirst().get("tctx_json");
        AuthorizationScope scope = objectMapper.readValue(scopeJson, AuthorizationScope.class);

        if (rows.isEmpty()) {
            return AuthZenResponse.deny("SESSION_NOT_FOUND", "No active session for txn_id: " + txnId);
        }

        String requestedAction = request.action().name();
        String requestedResource = request.resource().id();

        // Scope check: action & resource must be allowed
        if (!scope.actions().contains(requestedAction)) {
            return AuthZenResponse.deny("ACTION_NOT_IN_SCOPE", "Action not permitted: " + requestedAction);
        }
        if (!scope.resources().contains(requestedResource)) {
            return AuthZenResponse.deny("RESOURCE_NOT_IN_SCOPE", "Resource not permitted: " + requestedResource);
        }

        // CHECK 2: Parallel Multi-Hop ReBAC Graph Intersection (Java 25 Virtual Threads)
        java.util.List<String> principals = new java.util.ArrayList<>();
        principals.add(request.subject().id());
        if (ctx.get("act_chain") instanceof java.util.List<?> actors) {
            for (Object actor : actors) {
                principals.add(actor.toString());
            }
        }
        var unauthorized = rebacService.findUnauthorizedPrincipal(
                tenantId,
                principals,
                request.resource().type(),
                requestedResource,
                requestedAction
        );
        if (unauthorized.isPresent()) {
            return AuthZenResponse.deny(
                    "REBAC_DENIED",
                    "Principal lacks permission in delegation chain: " + unauthorized.get()
            );
        }

        // CHECK 3: Forbidden Action-Sequence Closure (Bounded Agents set X)
        String historyKey = "actchain:history:" + tenantId + ":" + txnId;
        List<String> priorActions = redis.opsForList().range(historyKey, 0, -1);
        if (priorActions != null) {
            for (String prev : priorActions) {
                ActionPair candidate = new ActionPair(prev, requestedAction);
                if (scope.prohibitedSequences().contains(candidate)) {
                    return AuthZenResponse.deny(
                            "PROHIBITED_SEQUENCE_VIOLATION",
                            "Forbidden sequence detected: " + prev + " -> " + requestedAction
                    );
                }
            }
        }

        // CHECK 4: Task Context (tctx) Numeric Bounds (e.g., maxAmount)
        @SuppressWarnings("unchecked")
        Map<String, Object> tctx = objectMapper.readValue(tctxJson, Map.class);
        @SuppressWarnings("unchecked")
        Map<String, Object> args = ctx.get("args") instanceof Map<?, ?> m
                ? (Map<String, Object>) m : Map.of();

        if (tctx.get("maxAmount") instanceof Number maxAmt
                && args.get("amount") instanceof Number reqAmt
                && reqAmt.doubleValue() > maxAmt.doubleValue()) {
            return AuthZenResponse.deny(
                    "TCTX_BOUND_EXCEEDED",
                    "Requested amount " + reqAmt + " exceeds session maxAmount " + maxAmt
            );
        }

        // CHECK 5 (PACT L2/L3) & CHECK 6 (CaMeL Confidentiality)
        var maybeContract = toolContractService.findContract(tenantId, requestedAction);
        if (maybeContract.isPresent()) {
            var contract = maybeContract.get();
            @SuppressWarnings("unchecked")
            Map<String, Object> argRefs = ctx.get("arg_refs") instanceof Map<?, ?> m
                    ? (Map<String, Object>) m : Map.of();

            String egressRecipient = (contract.egressTool() && contract.recipientArgName() != null
                    && args.get(contract.recipientArgName()) != null)
                    ? args.get(contract.recipientArgName()).toString()
                    : null;

            for (var entry : contract.argRoles().entrySet()) {
                String argName = entry.getKey();
                var role = entry.getValue();
                Object refObj = argRefs.get(argName);
                if (refObj == null) {
                    continue;
                }
                String valueRefId = refObj.toString();

                // Fail-closed: if a referenced provenance tag is missing or expired, DENY
                var maybeTag = provenanceService.getTag(tenantId, txnId, valueRefId);
                if (maybeTag.isEmpty()) {
                    return AuthZenResponse.deny(
                            "PROVENANCE_MISSING",
                            "Missing or expired provenance tag for argument '" + argName + "': " + valueRefId
                    );
                }
                var tag = maybeTag.get();

                // CHECK 5: Authority-bearing arguments (TARGET, COMMAND, etc.) must meet minTrust & have no unresolved obligations
                if (role.isAuthorityBearing()) {
                    if (!tag.trust().atLeast(contract.minAuthorityTrust())) {
                        return AuthZenResponse.deny(
                                "PACT_UNTRUSTED_AUTHORITY_ARG",
                                "Argument '" + argName + "' (" + role + ") has trust " + tag.trust()
                                        + " below required " + contract.minAuthorityTrust()
                        );
                    }
                    if (!tag.obligations().isEmpty()) {
                        return AuthZenResponse.deny(
                                "PACT_UNRESOLVED_OBLIGATION",
                                "Argument '" + argName + "' has unresolved obligations: " + tag.obligations()
                        );
                    }
                }

                // CHECK 6 (CaMeL): On egress tools, every tagged value's readers set must permit the recipient
                if (egressRecipient != null && !tag.canBeReadBy(egressRecipient)) {
                    return AuthZenResponse.deny(
                            "CAMEL_CONFIDENTIALITY_VIOLATION",
                            "Recipient '" + egressRecipient + "' is not in allowed readers "
                                    + tag.readers() + " for argument '" + argName + "'"
                    );
                }
            }
        }

        // CHECK 1b: Atomic Redis Call-Budget Decrement (10 -> 9 -> ... -> 0)
        String budgetKey = "actchain:budget:" + tenantId + ":" + txnId;
        Long remaining = redis.opsForValue().decrement(budgetKey);
        if (remaining == null || remaining < 0) {
            return AuthZenResponse.deny("CALL_BUDGET_EXCEEDED", "Tool call budget exhausted for txn: " + txnId);
        }

        // Record this approved action in Redis history for future sequence checks
        redis.opsForList().rightPush(historyKey, requestedAction);
        redis.expire(historyKey, Duration.ofHours(1));

        return AuthZenResponse.allow(Map.of(
                "reason", "ALLOW",
                "txn_id", txnId.toString(),
                "remaining_budget", remaining
        ));
    }
}