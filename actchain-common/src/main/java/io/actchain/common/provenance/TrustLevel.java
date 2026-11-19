package io.actchain.common.provenance;

import java.util.Objects;

/**
 * Total-order trust lattice: TRUSTED(4) > USER(3) > TOOL_OUTPUT(2) > EXTERNAL(1).
 */
public enum TrustLevel {
    EXTERNAL(1),
    TOOL_OUTPUT(2),
    USER(3),
    TRUSTED(4);

    private final int rank;

    TrustLevel(int rank) {
        this.rank = rank;
    }

    public int rank() {
        return rank;
    }

    /**
     * Lattice meet: conservatively lowers trust to the minimum of both inputs.
     */
    public static TrustLevel min(TrustLevel a, TrustLevel b) {
        Objects.requireNonNull(a, "a must not be null");
        Objects.requireNonNull(b, "b must not be null");
        return a.rank <= b.rank ? a : b;
    }

    public boolean atLeast(TrustLevel minimumRequired) {
        Objects.requireNonNull(minimumRequired, "minimumRequired must not be null");
        return this.rank >= minimumRequired.rank;
    }
}
