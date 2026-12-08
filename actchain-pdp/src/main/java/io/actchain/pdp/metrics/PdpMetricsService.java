package io.actchain.pdp.metrics;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.NullMarked;
import org.springframework.stereotype.Service;

@NullMarked
@Service
public class PdpMetricsService {

    private final MeterRegistry registry;
    private final Timer evaluationTimer;

    public PdpMetricsService(MeterRegistry registry) {
        this.registry = registry;
        this.evaluationTimer = Timer.builder("actchain.pdp.evaluation.latency")
                .description("ActChain PDP 6-check evaluation latency")
                .publishPercentiles(0.5, 0.95, 0.99)
                .register(registry);
    }

    public void recordEvaluation(boolean allowed, String reason, long durationNanos) {
        evaluationTimer.record(durationNanos, TimeUnit.NANOSECONDS);
        registry.counter(
                "actchain.pdp.evaluations",
                "decision", allowed ? "allow" : "deny",
                "reason", reason
        ).increment();
    }
}