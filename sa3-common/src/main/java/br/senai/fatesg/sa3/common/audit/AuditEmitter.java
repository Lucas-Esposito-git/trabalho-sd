package br.senai.fatesg.sa3.common.audit;

import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.grpc.AuditContext;
import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.EventType;
import br.senai.fatesg.sa3.proto.audit.Outcome;
import io.grpc.Status;

import java.util.Map;
import java.util.UUID;

/**
 * Fabrica e publica eventos de auditoria padronizados. Cada evento recebe um UUID (idempotencia),
 * o carimbo de Lamport do no emissor e o timestamp fisico (epoch ms), alem de quem/o que/de onde.
 */
public final class AuditEmitter {

    private final AuditSink sink;
    private final LamportClock clock;
    private final String serviceName;

    public AuditEmitter(AuditSink sink, LamportClock clock, String serviceName) {
        this.sink = sink;
        this.clock = clock;
        this.serviceName = serviceName;
    }

    public LamportClock clock() {
        return clock;
    }

    /** Evento de tentativa de acesso (gerado ao fechar cada chamada RPC, com sucesso ou falha). */
    public void emitAccess(AuditContext ctx, Status status) {
        AuditEvent event = base(ctx, ctx.eventType())
                .setOutcome(outcomeOf(status))
                .setStatusCode(status.getCode().name())
                .setReason(reasonOf(ctx, status))
                .putDetails("elapsed_ms", Long.toString(ctx.elapsedMillis()))
                .build();
        sink.appendOrSpool(event);
    }

    /**
     * Evento de negocio obrigatorio (alteracao de preco/status). Executado antes do commit da transacao:
     * se a auditoria falhar, a alteracao e desfeita (fail-closed).
     */
    public void emitDomainChange(AuditContext ctx, EventType type, String resource, Map<String, String> details)
            throws AuditUnavailableException {
        AuditEvent event = base(ctx, type)
                .setOutcome(Outcome.SUCCESS)
                .setStatusCode("OK")
                .setResource(resource)
                .setReason(ctx.reason())
                .putAllDetails(details)
                .build();
        sink.appendRequired(event);
    }

    private AuditEvent.Builder base(AuditContext ctx, EventType type) {
        AuthPrincipal p = ctx.principal();
        return AuditEvent.newBuilder()
                .setEventId(UUID.randomUUID().toString())
                .setEventType(type)
                .setLamportTs(clock.tick())
                .setPhysicalTsEpochMs(System.currentTimeMillis())
                .setSubject(p != null ? p.subject() : nz(ctx.subjectHint()))
                .setRole(p != null ? p.role().name() : "")
                .setTenantId(p != null ? p.tenantOrEmpty() : "")
                .setOperation(nz(ctx.method()))
                .setResource(nz(ctx.resource()))
                .setSourceIp(nz(ctx.sourceIp()))
                .setSourceNode(nz(ctx.sourceNode()))
                .setRequestId(nz(ctx.requestId()))
                .setService(serviceName);
    }

    static Outcome outcomeOf(Status status) {
        return switch (status.getCode()) {
            // CANCELLED: o cliente encerrou a chamada (ex.: fim de um stream) apos ter o acesso concedido
            case OK, CANCELLED -> Outcome.SUCCESS;
            case UNAUTHENTICATED, PERMISSION_DENIED -> Outcome.DENIED;
            default -> Outcome.ERROR;
        };
    }

    private static String reasonOf(AuditContext ctx, Status status) {
        if (status.isOk()) {
            return ctx.reason();
        }
        String description = status.getDescription() == null ? "" : status.getDescription();
        if (ctx.reason().isEmpty() || ctx.reason().equals(description)) {
            return description;
        }
        return ctx.reason() + " | " + description;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
