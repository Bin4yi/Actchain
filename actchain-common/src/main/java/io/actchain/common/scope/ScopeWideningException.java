package io.actchain.common.scope;

/**
 * Thrown when a downstream delegation hop attempts to widen permissions,
 * increase call budget, or drop prohibited action sequences (X).
 */
public final class ScopeWideningException extends RuntimeException {
    public ScopeWideningException(String message) {
        super(message);
    }
}
