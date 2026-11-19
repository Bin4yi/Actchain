package io.actchain.common.provenance;

/**
 * Thrown when a PACT L3 DischargeCertificate is expired or applied outside its allowed ArgRole scope.
 */
public final class DischargeRejectedException extends RuntimeException {
    public DischargeRejectedException(String message) {
        super(message);
    }
}
