package io.actchain.pdp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.actchain.common.provenance.ArgRole;
import io.actchain.common.provenance.DischargeCertificate;
import io.actchain.common.provenance.ProvenanceTag;
import io.actchain.common.provenance.TrustLevel;
import io.actchain.common.scope.AuthorizationScope;
import io.actchain.common.scope.ScopeWideningException;
import io.actchain.pdp.authzen.dto.AuthZenRequest;
import io.actchain.pdp.authzen.dto.AuthZenResponse;
import io.actchain.pdp.contract.ToolContractService;
import io.actchain.pdp.contract.dto.ToolContract;
import io.actchain.pdp.db.TenantTransactionTemplate;
import io.actchain.pdp.engine.PolicyDecisionEngine;
import io.actchain.pdp.provenance.ProvenanceService;
import io.actchain.pdp.provenance.dto.RecordProvenanceRequest;
import io.actchain.pdp.revocation.RevocationService;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest(properties = "spring.grpc.server.port=0")
class ActChainPdpIntegrationTest {

    @Autowired private TenantTransactionTemplate tenantTx;
    @Autowired private PolicyDecisionEngine decisionEngine;
    @Autowired private ToolContractService contractService;
    @Autowired private ProvenanceService provenanceService;
    @Autowired private RevocationService revocationService;
    @Autowired private StringRedisTemplate redis;
    @Autowired private ObjectMapper objectMapper;

    @Test
    void rlsStrictlyIsolatesTenantsInPostgres18() {
        UUID acmeTxn = seedSession("tenant-acme", 5, 500);

        // tenant-globex MUST see 0 rows for tenant-acme's txn_id
        List<UUID> leaked = tenantTx.executeForTenant("tenant-globex", jdbc ->
                jdbc.queryForList("SELECT txn_id FROM intent_sessions WHERE txn_id = ?",
                        UUID.class, acmeTxn));

        assertThat(leaked).isEmpty();
    }

    @Test
    void scopeAttenuationRejectsWidening() {
        AuthorizationScope parent = new AuthorizationScope(
                Set.of("db:finance"), Set.of("read_restricted_db"),
                Set.of("confidential"), Set.of(), 5);
        AuthorizationScope widening = new AuthorizationScope(
                Set.of("db:finance", "db:payroll"), Set.of("read_restricted_db"),
                Set.of("confidential"), Set.of(), 5);

        assertThatThrownBy(() -> parent.attenuateStrict(widening))
                .isInstanceOf(ScopeWideningException.class);
    }

    @Test
    void provenanceMergePreventsLaunderingThroughCleanTool() {
        UUID txnId = UUID.randomUUID();

        provenanceService.recordOutput("tenant-acme", new RecordProvenanceRequest(
                txnId, "val-dirty", Set.of("web_fetch:evil.com"),
                TrustLevel.EXTERNAL, Set.of("user:alice"), Set.of("human_confirm_target"), List.of()));

        ProvenanceTag laundered = provenanceService.recordOutput("tenant-acme", new RecordProvenanceRequest(
                txnId, "val-formatted", Set.of("tool:format_text"),
                TrustLevel.TOOL_OUTPUT, ProvenanceTag.PUBLIC_READERS, Set.of(), List.of("val-dirty")));

        assertThat(laundered.trust()).isEqualTo(TrustLevel.EXTERNAL);
        assertThat(laundered.origins()).containsExactlyInAnyOrder("web_fetch:evil.com", "tool:format_text");
        assertThat(laundered.readers()).containsExactly("user:alice");
        assertThat(laundered.obligations()).containsExactly("human_confirm_target");
    }

    @Test
    void fullSixCheckPipelineAndSub10msKillSwitch() {
        String tenant = "tenant-acme";
        UUID txnId = seedSession(tenant, 5, 500);

        // Seed contract + ReBAC tuple for user:alice -> mail:outbound / send_email
        contractService.upsertContract(tenant, new ToolContract(
                "send_email", "L3",
                Map.of("to", ArgRole.TARGET, "body", ArgRole.CONTENT),
                TrustLevel.USER, true, "to"));

        tenantTx.executeForTenant(tenant, jdbc -> jdbc.update("""
                INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id)
                VALUES (?, 'mail', 'mail:outbound', 'send_email', 'user', 'alice')
                ON CONFLICT DO NOTHING
                """, tenant));

        // Seed sticky labels in Redis
        provenanceService.recordOutput(tenant, new RecordProvenanceRequest(
                txnId, "val-web", Set.of("web_fetch:evil.com"),
                TrustLevel.EXTERNAL, ProvenanceTag.PUBLIC_READERS, Set.of("human_confirm_target"), List.of()));
        provenanceService.recordOutput(tenant, new RecordProvenanceRequest(
                txnId, "val-salary", Set.of("db:finance"),
                TrustLevel.TRUSTED, Set.of("user:alice", "group:finance"), Set.of(), List.of()));
        provenanceService.recordOutput(tenant, new RecordProvenanceRequest(
                txnId, "val-public", Set.of("docs:public"),
                TrustLevel.USER, ProvenanceTag.PUBLIC_READERS, Set.of(), List.of()));

        // 1. Check 4: amount 1200 > maxAmount 500 -> TCTX_BOUND_EXCEEDED
        AuthZenResponse r4 = evalEmail(tenant, txnId, Map.of("to", "vendor@external.com", "amount", 1200),
                Map.of("to", "val-public", "body", "val-public"));
        assertThat(r4.decision()).isFalse();
        assertThat(r4.context().get("reason")).isEqualTo("TCTX_BOUND_EXCEEDED");

        // 2. Check 5 (PACT L2): EXTERNAL target -> PACT_UNTRUSTED_AUTHORITY_ARG
        AuthZenResponse r5 = evalEmail(tenant, txnId, Map.of("to", "vendor@external.com"),
                Map.of("to", "val-web", "body", "val-public"));
        assertThat(r5.decision()).isFalse();
        assertThat(r5.context().get("reason")).isEqualTo("PACT_UNTRUSTED_AUTHORITY_ARG");

        // 3. Alice signs PACT L3 /discharge certificate for TARGET only
        DischargeCertificate cert = new DischargeCertificate(
                "cert-it-1", "human_confirm_target", "human_confirm:user:alice",
                Set.of(ArgRole.TARGET), TrustLevel.USER, Instant.now().plusSeconds(300));
        provenanceService.discharge(tenant, txnId, "val-web", "val-web-ok", ArgRole.TARGET, cert);

        // 4. Check 6 (CaMeL): Approved target + secret salary body -> CAMEL_CONFIDENTIALITY_VIOLATION
        AuthZenResponse r6 = evalEmail(tenant, txnId, Map.of("to", "vendor@external.com"),
                Map.of("to", "val-web-ok", "body", "val-salary"));
        assertThat(r6.decision()).isFalse();
        assertThat(r6.context().get("reason")).isEqualTo("CAMEL_CONFIDENTIALITY_VIOLATION");

        // 5. All 6 checks pass -> ALLOW & budget decrements 5 -> 4
        AuthZenResponse ok = evalEmail(tenant, txnId, Map.of("to", "vendor@external.com"),
                Map.of("to", "val-web-ok", "body", "val-public"));
        assertThat(ok.decision()).isTrue();
        assertThat(ok.context().get("remaining_budget")).isEqualTo(4L);

        // 6. Kill-Switch: revoke & verify instant (<10ms) denial
        revocationService.revokeTransaction(tenant, txnId, "test_stop", "user:alice");
        long t0 = System.nanoTime();
        AuthZenResponse revoked = evalEmail(tenant, txnId, Map.of("to", "vendor@external.com"),
                Map.of("to", "val-web-ok", "body", "val-public"));
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000;

        assertThat(revoked.decision()).isFalse();
        assertThat(revoked.context().get("reason")).isEqualTo("REVOKED_TRANSACTION");
        assertThat(elapsedMs).isLessThan(10L);
    }

    private UUID seedSession(String tenantId, int maxCalls, int maxAmount) {
        AuthorizationScope scope = new AuthorizationScope(
                Set.of("mail:outbound"), Set.of("send_email"), Set.of("public"), Set.of(), maxCalls);
        String scopeJson = objectMapper.writeValueAsString(scope);
        String tctxJson = objectMapper.writeValueAsString(Map.of("maxAmount", maxAmount));

        UUID txnId = tenantTx.executeForTenant(tenantId, jdbc -> jdbc.queryForObject("""
                INSERT INTO intent_sessions
                    (tenant_id, initiating_sub, tctx_json, root_scope_json, max_tool_calls, expires_at)
                VALUES (?, 'user:alice', ?::jsonb, ?::jsonb, ?, now() + interval '1 hour')
                RETURNING txn_id
                """, UUID.class, tenantId, tctxJson, scopeJson, maxCalls));

        redis.opsForValue().set("actchain:budget:" + tenantId + ":" + txnId,
                String.valueOf(maxCalls), Duration.ofHours(1));
        return txnId;
    }

    private AuthZenResponse evalEmail(String tenant, UUID txnId, Map<String, Object> args, Map<String, Object> refs) {
        AuthZenRequest req = new AuthZenRequest(
                new AuthZenRequest.Entity("user", "user:alice"),
                new AuthZenRequest.Entity("mail", "mail:outbound"),
                new AuthZenRequest.Action("send_email"),
                Map.of("txn_id", txnId.toString(), "args", args, "arg_refs", refs)
        );
        return decisionEngine.evaluate(tenant, req);
    }
}