package io.actchain.common.provenance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ProvenanceTagTest {

    @Test
    void mergeConservativelyLowersTrustAccumulatesOriginsAndIntersectsReaders() {
        ProvenanceTag payrollDoc = new ProvenanceTag(
                "val-payroll",
                Set.of("internal_drive:q3_payroll.pdf"),
                TrustLevel.TRUSTED,
                Set.of("user:alice", "group:finance"),
                Set.of("audit_read")
        );
        ProvenanceTag externalPage = new ProvenanceTag(
                "val-web",
                Set.of("web_fetch:evil.com"),
                TrustLevel.EXTERNAL,
                ProvenanceTag.PUBLIC_READERS,
                Set.of("must_confirm")
        );

        ProvenanceTag merged = payrollDoc.merge(externalPage, "val-merged");

        assertThat(merged.trust()).isEqualTo(TrustLevel.EXTERNAL);
        assertThat(merged.origins()).containsExactlyInAnyOrder(
                "internal_drive:q3_payroll.pdf", "web_fetch:evil.com");
        assertThat(merged.readers()).containsExactlyInAnyOrder("user:alice", "group:finance");
        assertThat(merged.obligations()).containsExactlyInAnyOrder("audit_read", "must_confirm");
        assertThat(merged.canBeReadBy("user:alice")).isTrue();
        assertThat(merged.canBeReadBy("attacker@evil.com")).isFalse();
    }

    @Test
    void transformThroughPreventsProvenanceLaunderingAcrossIntermediateTools() {
        ProvenanceTag fetched = new ProvenanceTag(
                "val-1",
                Set.of("web_fetch:evil.com"),
                TrustLevel.EXTERNAL,
                ProvenanceTag.PUBLIC_READERS,
                Set.of()
        );

        // Even if routed through a trusted internal formatter, original web_fetch origin & EXTERNAL trust survive
        ProvenanceTag formatted = fetched.transformThrough("tool:format_text", TrustLevel.TOOL_OUTPUT, "val-2");

        assertThat(formatted.origins()).containsExactlyInAnyOrder("web_fetch:evil.com", "tool:format_text");
        assertThat(formatted.trust()).isEqualTo(TrustLevel.EXTERNAL);
    }

    @Test
    void disjointReadersIntersectToEmptySetFailClosed() {
        ProvenanceTag financeOnly = new ProvenanceTag(
                "val-fin", Set.of("db:finance"), TrustLevel.TRUSTED, Set.of("group:finance"), Set.of());
        ProvenanceTag hrOnly = new ProvenanceTag(
                "val-hr", Set.of("db:hr"), TrustLevel.TRUSTED, Set.of("group:hr"), Set.of());

        ProvenanceTag merged = financeOnly.merge(hrOnly, "val-combined");

        assertThat(merged.readers()).isEmpty();
        assertThat(merged.canBeReadBy("group:finance")).isFalse();
        assertThat(merged.canBeReadBy("group:hr")).isFalse();
    }

    @Test
    void pactL3DischargeRetainsOriginsAndRejectsReuseOutsideAllowedRole() {
        Instant now = Instant.parse("2026-11-19T12:00:00Z");
        ProvenanceTag externalRecipient = new ProvenanceTag(
                "val-rcpt",
                Set.of("web_fetch:evil.com"),
                TrustLevel.EXTERNAL,
                ProvenanceTag.PUBLIC_READERS,
                Set.of("human_confirm_target")
        );
        DischargeCertificate targetCert = new DischargeCertificate(
                "cert-001",
                "human_confirm_target",
                "human_confirm:user:alice",
                Set.of(ArgRole.TARGET),
                TrustLevel.USER,
                now.plusSeconds(300)
        );

        ProvenanceTag discharged = externalRecipient.applyDischarge(
                targetCert, ArgRole.TARGET, now, "val-rcpt-discharged");

        assertThat(discharged.trust()).isEqualTo(TrustLevel.USER);
        assertThat(discharged.origins()).containsExactlyInAnyOrder(
                "web_fetch:evil.com", "human_confirm:user:alice");
        assertThat(discharged.obligations()).isEmpty();

        // Reusing the TARGET-scoped certificate for a COMMAND role must fail closed
        assertThatThrownBy(() -> externalRecipient.applyDischarge(
                targetCert, ArgRole.COMMAND, now, "val-cmd-attempt"))
                .isInstanceOf(DischargeRejectedException.class)
                .hasMessageContaining("COMMAND");

        // Expired certificate must fail closed
        assertThatThrownBy(() -> externalRecipient.applyDischarge(
                targetCert, ArgRole.TARGET, now.plusSeconds(301), "val-expired"))
                .isInstanceOf(DischargeRejectedException.class)
                .hasMessageContaining("expired");
    }
}
