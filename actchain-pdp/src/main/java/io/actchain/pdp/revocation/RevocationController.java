package io.actchain.pdp.revocation;

import io.actchain.pdp.revocation.dto.RevokeRequest;
import io.actchain.pdp.revocation.dto.RevokeResponse;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@NullMarked
@RestController
@RequestMapping("/v1/transactions")
public class RevocationController {

    private final RevocationService revocationService;

    public RevocationController(RevocationService revocationService) {
        this.revocationService = revocationService;
    }

    @PostMapping("/{txnId}/revoke")
    public RevokeResponse revoke(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @PathVariable UUID txnId,
            @RequestBody RevokeRequest request
    ) {
        Instant revokedAt = revocationService.revokeTransaction(
                tenantId, txnId, request.reason(), request.revokedBy()
        );
        return new RevokeResponse(txnId, tenantId, request.reason(), revokedAt);
    }

    @GetMapping("/{txnId}/revoked")
    public Map<String, Object> status(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @PathVariable UUID txnId
    ) {
        return Map.of(
                "txnId", txnId,
                "revoked", revocationService.isTransactionRevoked(tenantId, txnId)
        );
    }
}