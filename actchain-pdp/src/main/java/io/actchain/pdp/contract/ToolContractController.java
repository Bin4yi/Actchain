package io.actchain.pdp.contract;

import io.actchain.pdp.contract.dto.ToolContract;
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
@RequestMapping("/v1/contracts")
public class ToolContractController {

    private final ToolContractService contractService;

    public ToolContractController(ToolContractService contractService) {
        this.contractService = contractService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public ToolContract upsert(
            @RequestHeader("X-Tenant-Id") String tenantId,
            @RequestBody ToolContract contract
    ) {
        return contractService.upsertContract(tenantId, contract);
    }
}