package io.actchain.common.provenance;

/**
 * PACT L2 semantic roles for tool arguments.
 */
public enum ArgRole {
    TARGET(true),
    COMMAND(true),
    CREDENTIAL(true),
    CONTENT(false),
    SELECTOR(true),
    CONTROL(true);

    private final boolean authorityBearing;

    ArgRole(boolean authorityBearing) {
        this.authorityBearing = authorityBearing;
    }

    public boolean isAuthorityBearing() {
        return authorityBearing;
    }
}
