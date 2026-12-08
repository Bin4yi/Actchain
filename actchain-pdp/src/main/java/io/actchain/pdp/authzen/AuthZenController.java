package io.actchain.pdp.authzen;

import io.actchain.pdp.authzen.dto.AuthZenRequest;
import io.actchain.pdp.authzen.dto.AuthZenResponse;
import io.actchain.pdp.engine.PolicyDecisionEngine;
import org.jspecify.annotations.NullMarked;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@NullMarked
@RestController
@RequestMapping("/access/v1")
public class AuthZenController {

    private final PolicyDecisionEngine engine;

    public AuthZenController(PolicyDecisionEngine engine) {
        this.engine = engine;
    }

    @PostMapping("/evaluation")
    public AuthZenResponse evaluate(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @RequestBody AuthZenRequest request
    ) {
        return engine.evaluate(tenantId, request);
    }
}