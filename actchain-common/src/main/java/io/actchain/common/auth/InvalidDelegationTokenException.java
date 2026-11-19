package io.actchain.common.auth;

/**
 * Thrown when a ThunderID JWT fails cryptographic verification, expiration checks,
 * or RFC 8693 nested {@code act}-claim parsing.
 */
public final class InvalidDelegationTokenException extends RuntimeException {
    public InvalidDelegationTokenException(String message) {
        super(message);
    }

    public InvalidDelegationTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
