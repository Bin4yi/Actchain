package io.actchain.pdp.provenance;

import io.actchain.common.provenance.DischargeRejectedException;
import io.actchain.common.provenance.ProvenanceTag;
import io.actchain.pdp.provenance.dto.DischargeRequest;
import io.actchain.pdp.provenance.dto.RecordProvenanceRequest;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@NullMarked
@RestController
public class ProvenanceController {

    private final ProvenanceService provenanceService;

    public ProvenanceController(ProvenanceService provenanceService) {
        this.provenanceService = provenanceService;
    }

    @PostMapping("/v1/provenance/record")
    @ResponseStatus(HttpStatus.CREATED)
    public ProvenanceTag record(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @RequestBody RecordProvenanceRequest request
    ) {
        return provenanceService.recordOutput(tenantId, request);
    }

    @PostMapping("/v1/transactions/{txnId}/discharge")
    public ProvenanceTag discharge(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @PathVariable UUID txnId,
            @RequestBody DischargeRequest request
    ) {
        return provenanceService.discharge(
                tenantId,
                txnId,
                request.sourceValueRefId(),
                request.dischargedValueRefId(),
                request.targetRole(),
                request.certificate()
        );
    }

    @ExceptionHandler(DischargeRejectedException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public Map<String, String> handleDischargeRejected(DischargeRejectedException ex) {
        return Map.of(
                "error", "DISCHARGE_REJECTED",
                "message", ex.getMessage() != null ? ex.getMessage() : "Discharge certificate rejected"
        );
    }
}