package io.actchain.pdp.grpc;

import io.actchain.common.provenance.ProvenanceTag;
import io.actchain.common.provenance.TrustLevel;
import io.actchain.pdp.authzen.dto.AuthZenRequest;
import io.actchain.pdp.authzen.dto.AuthZenResponse;
import io.actchain.pdp.engine.PolicyDecisionEngine;
import io.actchain.pdp.provenance.ProvenanceService;
import io.actchain.pdp.provenance.dto.RecordProvenanceRequest;
import io.actchain.proto.pdp.v1.ActChainPdpServiceGrpc;
import io.actchain.proto.pdp.v1.CheckChainRequest;
import io.actchain.proto.pdp.v1.CheckChainResponse;
import io.actchain.proto.pdp.v1.RecordToolOutputRequest;
import io.actchain.proto.pdp.v1.RecordToolOutputResponse;
import io.grpc.stub.StreamObserver;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.grpc.server.service.GrpcService;

@GrpcService
public class ActChainGrpcService extends ActChainPdpServiceGrpc.ActChainPdpServiceImplBase {

    private final PolicyDecisionEngine decisionEngine;
    private final ProvenanceService provenanceService;

    public ActChainGrpcService(
            PolicyDecisionEngine decisionEngine,
            ProvenanceService provenanceService
    ) {
        this.decisionEngine = decisionEngine;
        this.provenanceService = provenanceService;
    }

    @Override
    public void checkChain(CheckChainRequest req, StreamObserver<CheckChainResponse> responseObserver) {
        Map<String, Object> ctx = new HashMap<>();
        ctx.put("txn_id", req.getTxnId());
        if (!req.getActChainList().isEmpty()) {
            ctx.put("act_chain", List.copyOf(req.getActChainList()));
        }
        if (!req.getArgsMap().isEmpty()) {
            ctx.put("args", Map.copyOf(req.getArgsMap()));
        }
        if (!req.getArgRefsMap().isEmpty()) {
            ctx.put("arg_refs", Map.copyOf(req.getArgRefsMap()));
        }

        AuthZenRequest authZen = new AuthZenRequest(
                new AuthZenRequest.Entity(req.getSubjectType(), req.getSubjectId()),
                new AuthZenRequest.Entity(req.getResourceType(), req.getResourceId()),
                new AuthZenRequest.Action(req.getActionName()),
                ctx
        );

        AuthZenResponse result = decisionEngine.evaluate(req.getTenantId(), authZen);
        Map<String, Object> resCtx = result.context() != null ? result.context() : Map.of();
        long remaining = resCtx.get("remaining_budget") instanceof Number n ? n.longValue() : -1L;

        CheckChainResponse reply = CheckChainResponse.newBuilder()
                .setDecision(result.decision())
                .setReason(String.valueOf(resCtx.getOrDefault("reason", "")))
                .setDetail(String.valueOf(resCtx.getOrDefault("detail", "")))
                .setRemainingBudget(remaining)
                .build();

        responseObserver.onNext(reply);
        responseObserver.onCompleted();
    }

    @Override
    public void recordToolOutput(
            RecordToolOutputRequest req,
            StreamObserver<RecordToolOutputResponse> responseObserver
    ) {
        RecordProvenanceRequest provReq = new RecordProvenanceRequest(
                UUID.fromString(req.getTxnId()),
                req.getValueRefId(),
                Set.copyOf(req.getOriginsList()),
                TrustLevel.valueOf(req.getTrustLevel()),
                req.getReadersList().isEmpty() ? ProvenanceTag.PUBLIC_READERS : Set.copyOf(req.getReadersList()),
                Set.copyOf(req.getObligationsList()),
                List.copyOf(req.getDerivedFromRefIdsList())
        );

        ProvenanceTag saved = provenanceService.recordOutput(req.getTenantId(), provReq);

        RecordToolOutputResponse reply = RecordToolOutputResponse.newBuilder()
                .setValueRefId(saved.valueRefId())
                .setEffectiveTrust(saved.trust().name())
                .addAllEffectiveOrigins(saved.origins())
                .addAllEffectiveReaders(saved.readers())
                .build();

        responseObserver.onNext(reply);
        responseObserver.onCompleted();
    }
}