package io.actchain.common.scope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Set;
import org.junit.jupiter.api.Test;

class AuthorizationScopeTest {

    private static final ActionPair EXFIL_PAIR = new ActionPair("read_restricted_db", "external_http_post");
    private static final ActionPair EXPORT_PAIR = new ActionPair("read_payroll", "send_email");

    @Test
    void meetMonotonicallyNarrowsPermissionsAndGrowsProhibitedSequences() {
        AuthorizationScope parent = new AuthorizationScope(
                Set.of("db:finance", "db:public"),
                Set.of("read_restricted_db", "summarize", "send_email"),
                Set.of("CONFIDENTIAL", "PUBLIC"),
                Set.of(EXFIL_PAIR),
                10
        );
        AuthorizationScope requested = new AuthorizationScope(
                Set.of("db:public", "db:admin"),
                Set.of("summarize", "delete_table"),
                Set.of("PUBLIC", "SECRET"),
                Set.of(EXPORT_PAIR),
                4
        );

        AuthorizationScope attenuated = parent.meet(requested);

        assertThat(attenuated.resources()).containsExactly("db:public");
        assertThat(attenuated.actions()).containsExactly("summarize");
        assertThat(attenuated.dataClassifications()).containsExactly("PUBLIC");
        assertThat(attenuated.prohibitedSequences()).containsExactlyInAnyOrder(EXFIL_PAIR, EXPORT_PAIR);
        assertThat(attenuated.maxToolCalls()).isEqualTo(4);
        assertThat(attenuated.isNarrowerOrEqualTo(parent)).isTrue();
    }

    @Test
    void attenuateStrictRejectsResourceWidening() {
        AuthorizationScope parent = new AuthorizationScope(
                Set.of("db:public"), Set.of("read"), Set.of("PUBLIC"), Set.of(EXFIL_PAIR), 5);
        AuthorizationScope wideningAttempt = new AuthorizationScope(
                Set.of("db:public", "db:payroll"), Set.of("read"), Set.of("PUBLIC"), Set.of(EXFIL_PAIR), 3);

        assertThatThrownBy(() -> parent.attenuateStrict(wideningAttempt))
                .isInstanceOf(ScopeWideningException.class)
                .hasMessageContaining("db:payroll");
    }

    @Test
    void attenuateStrictRejectsDroppingProhibitedSequence() {
        AuthorizationScope parent = new AuthorizationScope(
                Set.of("db:public"), Set.of("read"), Set.of("PUBLIC"), Set.of(EXFIL_PAIR), 5);
        AuthorizationScope dropPairAttempt = new AuthorizationScope(
                Set.of("db:public"), Set.of("read"), Set.of("PUBLIC"), Set.of(), 3);

        assertThatThrownBy(() -> parent.attenuateStrict(dropPairAttempt))
                .isInstanceOf(ScopeWideningException.class)
                .hasMessageContaining("prohibited sequences");
    }

    @Test
    void attenuateStrictRejectsBudgetInflation() {
        AuthorizationScope parent = new AuthorizationScope(
                Set.of("db:public"), Set.of("read"), Set.of("PUBLIC"), Set.of(EXFIL_PAIR), 5);
        AuthorizationScope budgetInflation = new AuthorizationScope(
                Set.of("db:public"), Set.of("read"), Set.of("PUBLIC"), Set.of(EXFIL_PAIR), 6);

        assertThatThrownBy(() -> parent.attenuateStrict(budgetInflation))
                .isInstanceOf(ScopeWideningException.class)
                .hasMessageContaining("maxToolCalls");
    }
}
