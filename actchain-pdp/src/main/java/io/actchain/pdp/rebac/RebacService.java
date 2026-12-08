package io.actchain.pdp.rebac;

import io.actchain.pdp.db.TenantTransactionTemplate;
import io.actchain.pdp.rebac.dto.RelationTupleRequest;
import jakarta.annotation.PreDestroy;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.jspecify.annotations.NullMarked;
import org.springframework.stereotype.Service;

@NullMarked
@Service
public class RebacService {

    private final TenantTransactionTemplate tenantTx;
    private final ExecutorService virtualThreads = Executors.newVirtualThreadPerTaskExecutor();

    public RebacService(TenantTransactionTemplate tenantTx) {
        this.tenantTx = tenantTx;
    }

    public void addTuple(String tenantId, RelationTupleRequest req) {
        tenantTx.executeForTenant(tenantId, jdbc -> jdbc.update(
                """
                INSERT INTO relation_tuples
                    (tenant_id, object_type, object_id, relation, subject_type, subject_id)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT DO NOTHING
                """,
                tenantId, req.objectType(), req.objectId(), req.relation(), req.subjectType(), req.subjectId()
        ));
    }

    /**
     * Checks EVERY principal in the delegation chain in parallel on Java 25 Virtual Threads.
     * Returns Optional.empty() if ALL hops have permission, or the first unauthorized principal.
     */
    public Optional<String> findUnauthorizedPrincipal(
            String tenantId,
            List<String> principals,
            String objectType,
            String objectId,
            String relation
    ) {
        List<CompletableFuture<Optional<String>>> futures = principals.stream()
                .map(principal -> CompletableFuture.supplyAsync(
                        () -> hasRelation(tenantId, principal, objectType, objectId, relation)
                                ? Optional.<String>empty()
                                : Optional.of(principal),
                        virtualThreads
                ))
                .toList();

        // Wait for all parallel virtual-thread checks and return the first failure (if any)
        return futures.stream()
                .map(CompletableFuture::join)
                .filter(Optional::isPresent)
                .map(Optional::get)
                .findFirst();
    }

    private boolean hasRelation(
            String tenantId,
            String principal,
            String objectType,
            String objectId,
            String relation
    ) {
        String[] parts = principal.split(":", 2);
        if (parts.length != 2) {
            return false;
        }
        Integer count = tenantTx.executeForTenant(tenantId, jdbc -> jdbc.queryForObject(
                """
                SELECT count(*) FROM relation_tuples
                WHERE object_type = ? AND object_id = ? AND relation = ?
                  AND subject_type = ? AND subject_id = ?
                """,
                Integer.class,
                objectType, objectId, relation, parts[0], parts[1]
        ));
        return count != null && count > 0;
    }

    @PreDestroy
    void shutdown() {
        virtualThreads.close();
    }
}