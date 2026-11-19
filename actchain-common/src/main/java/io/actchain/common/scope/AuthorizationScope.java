package io.actchain.common.scope;

import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Algebraic authorization scope inspired by Bounded Agents (arXiv:2608.15888).
 *
 * <p>Across every delegation hop, the meet operator guarantees monotone narrowing:
 * <ul>
 *   <li>Permitted resources (R) shrink via set intersection.</li>
 *   <li>Permitted actions (A) shrink via set intersection.</li>
 *   <li>Permitted data classifications (D) shrink via set intersection.</li>
 *   <li>Prohibited ordered action pairs (X) grow monotonically via set union.</li>
 *   <li>Call budget shrinks via {@code Math.min}.</li>
 * </ul>
 */
public record AuthorizationScope(
        Set<String> resources,
        Set<String> actions,
        Set<String> dataClassifications,
        Set<ActionPair> prohibitedSequences,
        int maxToolCalls
) {
    public AuthorizationScope {
        Objects.requireNonNull(resources, "resources must not be null");
        Objects.requireNonNull(actions, "actions must not be null");
        Objects.requireNonNull(dataClassifications, "dataClassifications must not be null");
        Objects.requireNonNull(prohibitedSequences, "prohibitedSequences must not be null");
        if (maxToolCalls < 0) {
            throw new IllegalArgumentException("maxToolCalls must be >= 0, got " + maxToolCalls);
        }
        resources = Set.copyOf(resources);
        actions = Set.copyOf(actions);
        dataClassifications = Set.copyOf(dataClassifications);
        prohibitedSequences = Set.copyOf(prohibitedSequences);
    }

    /**
     * Lattice meet (greatest lower bound) between this parent scope and a requested child scope.
     * Always produces a scope that is strictly equal to or narrower than both operands.
     */
    public AuthorizationScope meet(AuthorizationScope requested) {
        Objects.requireNonNull(requested, "requested scope must not be null");
        return new AuthorizationScope(
                intersect(this.resources, requested.resources),
                intersect(this.actions, requested.actions),
                intersect(this.dataClassifications, requested.dataClassifications),
                union(this.prohibitedSequences, requested.prohibitedSequences),
                Math.min(this.maxToolCalls, requested.maxToolCalls)
        );
    }

    /**
     * Strict fail-closed attenuation used by {@code POST /v1/sessions/{txnId}/attenuate}.
     * Rejects any attempt to request resources, actions, data classifications, or tool-call budget
     * outside this parent scope, or to drop any prohibited sequence from {@code X}.
     */
    public AuthorizationScope attenuateStrict(AuthorizationScope requested) {
        Objects.requireNonNull(requested, "requested scope must not be null");
        if (!this.resources.containsAll(requested.resources)) {
            throw new ScopeWideningException(
                    "Requested resources widen parent scope: " + difference(requested.resources, this.resources));
        }
        if (!this.actions.containsAll(requested.actions)) {
            throw new ScopeWideningException(
                    "Requested actions widen parent scope: " + difference(requested.actions, this.actions));
        }
        if (!this.dataClassifications.containsAll(requested.dataClassifications)) {
            throw new ScopeWideningException(
                    "Requested dataClassifications widen parent scope: "
                            + difference(requested.dataClassifications, this.dataClassifications));
        }
        if (!requested.prohibitedSequences.containsAll(this.prohibitedSequences)) {
            throw new ScopeWideningException(
                    "Child scope attempted to remove prohibited sequences: "
                            + difference(this.prohibitedSequences, requested.prohibitedSequences));
        }
        if (requested.maxToolCalls > this.maxToolCalls) {
            throw new ScopeWideningException(
                    "Requested maxToolCalls (" + requested.maxToolCalls
                            + ") exceeds parent budget (" + this.maxToolCalls + ")");
        }
        return meet(requested);
    }

    /**
     * Returns true iff this scope is narrower than or equal to {@code parent}.
     */
    public boolean isNarrowerOrEqualTo(AuthorizationScope parent) {
        Objects.requireNonNull(parent, "parent scope must not be null");
        return parent.resources.containsAll(this.resources)
                && parent.actions.containsAll(this.actions)
                && parent.dataClassifications.containsAll(this.dataClassifications)
                && this.prohibitedSequences.containsAll(parent.prohibitedSequences)
                && this.maxToolCalls <= parent.maxToolCalls;
    }

    private static <T> Set<T> intersect(Set<T> left, Set<T> right) {
        Set<T> result = new HashSet<>(left);
        result.retainAll(right);
        return Collections.unmodifiableSet(result);
    }

    private static <T> Set<T> union(Set<T> left, Set<T> right) {
        Set<T> result = new HashSet<>(left);
        result.addAll(right);
        return Collections.unmodifiableSet(result);
    }

    private static <T> Set<T> difference(Set<T> minuend, Set<T> subtrahend) {
        Set<T> diff = new HashSet<>(minuend);
        diff.removeAll(subtrahend);
        return Collections.unmodifiableSet(diff);
    }
}
