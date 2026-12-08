package io.actchain.pdp.provenance;

import io.actchain.common.provenance.ArgRole;
import io.actchain.common.provenance.DischargeCertificate;
import io.actchain.common.provenance.ProvenanceTag;
import io.actchain.pdp.provenance.dto.RecordProvenanceRequest;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.jspecify.annotations.NullMarked;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

@NullMarked
@Service
public class ProvenanceService {

    private static final Duration PROVENANCE_TTL = Duration.ofHours(1);

    private final StringRedisTemplate redis;
    private final ObjectMapper objectMapper;

    public ProvenanceService(StringRedisTemplate redis, ObjectMapper objectMapper) {
        this.redis = redis;
        this.objectMapper = objectMapper;
    }

    /**
     * Records a tool output's ProvenanceTag in Redis.
     * If derivedFromRefIds are supplied, conservatively merges every parent tag
     * so untrusted origins/trust can NEVER be laundered through an intermediate tool.
     */
    public ProvenanceTag recordOutput(String tenantId, RecordProvenanceRequest req) {
        ProvenanceTag tag = new ProvenanceTag(
                req.valueRefId(),
                req.origins() != null ? req.origins() : Set.of(),
                req.trust(),
                req.readers() != null ? req.readers() : ProvenanceTag.PUBLIC_READERS,
                req.obligations() != null ? req.obligations() : Set.of()
        );

        // Anti-laundering: merge any parent values this output was derived from
        if (req.derivedFromRefIds() != null) {
            for (String parentRefId : req.derivedFromRefIds()) {
                ProvenanceTag parent = getTag(tenantId, req.txnId(), parentRefId)
                        .orElseThrow(() -> new ResponseStatusException(
                                HttpStatus.NOT_FOUND,
                                "Parent provenance ref not found: " + parentRefId));
                tag = parent.merge(tag, req.valueRefId());
            }
        }

        saveTag(tenantId, req.txnId(), tag);
        return tag;
    }

    /**
     * PACT L3: Applies a human/verifier DischargeCertificate for ONE specific ArgRole
     * (e.g., TARGET) and stores the newly discharged ProvenanceTag in Redis.
     */
    public ProvenanceTag discharge(
            String tenantId,
            UUID txnId,
            String sourceValueRefId,
            String dischargedValueRefId,
            ArgRole targetRole,
            DischargeCertificate certificate
    ) {
        ProvenanceTag source = getTag(tenantId, txnId, sourceValueRefId)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Source provenance ref not found: " + sourceValueRefId));

        ProvenanceTag discharged = source.applyDischarge(
                certificate, targetRole, Instant.now(), dischargedValueRefId);

        saveTag(tenantId, txnId, discharged);
        return discharged;
    }

    public Optional<ProvenanceTag> getTag(String tenantId, UUID txnId, String valueRefId) {
        String json = redis.opsForValue().get(redisKey(tenantId, txnId, valueRefId));
        if (json == null || json.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(objectMapper.readValue(json, ProvenanceTag.class));
    }

    private void saveTag(String tenantId, UUID txnId, ProvenanceTag tag) {
        String json = objectMapper.writeValueAsString(tag);
        redis.opsForValue().set(redisKey(tenantId, txnId, tag.valueRefId()), json, PROVENANCE_TTL);
    }

    private static String redisKey(String tenantId, UUID txnId, String valueRefId) {
        return "actchain:prov:" + tenantId + ":" + txnId + ":" + valueRefId;
    }
}