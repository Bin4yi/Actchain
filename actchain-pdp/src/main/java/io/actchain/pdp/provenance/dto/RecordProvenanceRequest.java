package io.actchain.pdp.provenance.dto;

import io.actchain.common.provenance.TrustLevel;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public record RecordProvenanceRequest(
        UUID txnId,
        String valueRefId,
        Set<String> origins,
        TrustLevel trust,
        Set<String> readers,
        Set<String> obligations,
        List<String> derivedFromRefIds
) {}