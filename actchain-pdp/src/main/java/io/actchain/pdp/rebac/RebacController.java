package io.actchain.pdp.rebac;

import io.actchain.pdp.rebac.dto.RelationTupleRequest;
import java.util.Map;
import org.jspecify.annotations.NullMarked;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@NullMarked
@RestController
@RequestMapping("/v1/rebac")
public class RebacController {

    private final RebacService rebacService;

    public RebacController(RebacService rebacService) {
        this.rebacService = rebacService;
    }

    @PostMapping("/tuples")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, String> addTuple(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @RequestBody RelationTupleRequest request
    ) {
        rebacService.addTuple(tenantId, request);
        return Map.of("status", "CREATED");
    }
}