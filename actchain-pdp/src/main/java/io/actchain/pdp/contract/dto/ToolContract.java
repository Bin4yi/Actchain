package io.actchain.pdp.contract.dto;

import io.actchain.common.provenance.ArgRole;
import io.actchain.common.provenance.TrustLevel;
import java.util.Map;

public record ToolContract(
        String toolName,
        String pactLevel,
        Map<String, ArgRole> argRoles,
        TrustLevel minAuthorityTrust,
        boolean egressTool,
        String recipientArgName
) {}