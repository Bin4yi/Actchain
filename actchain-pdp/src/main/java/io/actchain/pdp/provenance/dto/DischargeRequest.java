package io.actchain.pdp.provenance.dto;

import io.actchain.common.provenance.ArgRole;
import io.actchain.common.provenance.DischargeCertificate;

public record DischargeRequest(
        String sourceValueRefId,
        String dischargedValueRefId,
        ArgRole targetRole,
        DischargeCertificate certificate
) {}