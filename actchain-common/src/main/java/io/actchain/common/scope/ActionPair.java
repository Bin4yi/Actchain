package io.actchain.common.scope;

import java.util.Objects;

/**
 * Ordered prohibited action pair (firstAction -> secondAction) belonging to set X
 * in the Bounded Agents authorization algebra.
 */
public record ActionPair(String firstAction, String secondAction) {
    public ActionPair {
        Objects.requireNonNull(firstAction, "firstAction must not be null");
        Objects.requireNonNull(secondAction, "secondAction must not be null");
        firstAction = firstAction.trim();
        secondAction = secondAction.trim();
        if (firstAction.isEmpty() || secondAction.isEmpty()) {
            throw new IllegalArgumentException("Action names in ActionPair must be non-blank");
        }
    }
}
