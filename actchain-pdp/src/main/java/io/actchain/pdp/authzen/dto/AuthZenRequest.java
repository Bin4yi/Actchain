package io.actchain.pdp.authzen.dto;

import java.util.Map;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

@NullMarked
public record AuthZenRequest(
        Entity subject,
        Entity resource,
        Action action,
        @Nullable Map<String, Object> context
) {
    public record Entity(String type, String id) {}
    public record Action(String name) {}
}