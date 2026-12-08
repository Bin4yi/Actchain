package io.actchain.pdp.authzen.dto;

import java.util.Map;
import org.jspecify.annotations.NullMarked;

@NullMarked
public record AuthZenResponse(boolean decision, Map<String, Object> context) {

    public static AuthZenResponse allow(Map<String, Object> context) {
        return new AuthZenResponse(true, context);
    }

    public static AuthZenResponse deny(String reason, String detail) {
        return new AuthZenResponse(false, Map.of("reason", reason, "detail", detail));
    }
}