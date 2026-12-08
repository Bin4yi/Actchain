package io.actchain.pdp.contract;

import io.actchain.pdp.contract.dto.ToolContract;
import io.actchain.pdp.db.TenantTransactionTemplate;
import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.NullMarked;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

@NullMarked
@Service
public class ToolContractService {

    private final TenantTransactionTemplate tenantTx;
    private final ObjectMapper objectMapper;

    public ToolContractService(TenantTransactionTemplate tenantTx, ObjectMapper objectMapper) {
        this.tenantTx = tenantTx;
        this.objectMapper = objectMapper;
    }

    public ToolContract upsertContract(String tenantId, ToolContract contract) {
        String json = objectMapper.writeValueAsString(contract);
        tenantTx.executeForTenant(tenantId, jdbc -> jdbc.update("""
                INSERT INTO tool_contracts (tenant_id, tool_name, pact_level, contract_json)
                VALUES (?, ?, ?, ?::jsonb)
                ON CONFLICT (tenant_id, tool_name)
                DO UPDATE SET pact_level = EXCLUDED.pact_level,
                              contract_json = EXCLUDED.contract_json,
                              version = tool_contracts.version + 1,
                              updated_at = now()
                """,
                tenantId,
                contract.toolName(),
                contract.pactLevel(),
                json
        ));
        return contract;
    }

    public Optional<ToolContract> findContract(String tenantId, String toolName) {
        return tenantTx.executeForTenant(tenantId, jdbc -> {
            List<String> rows = jdbc.queryForList(
                    "SELECT contract_json::text FROM tool_contracts WHERE tool_name = ?",
                    String.class,
                    toolName
            );
            if (rows.isEmpty()) {
                return Optional.empty();
            }
            return Optional.of(objectMapper.readValue(rows.getFirst(), ToolContract.class));
        });
    }
}