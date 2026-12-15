package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.proto.audit.EventType;

import java.util.UUID;

/**
 * Estado de auditoria de uma unica chamada RPC. Criado pelo interceptor mais externo
 * ({@link AuditInterceptor}) e enriquecido pelos interceptors internos (autenticacao, autorizacao) e pela
 * camada de servico (recurso acessado, motivo da decisao ABAC). Ao final da chamada, o AuditInterceptor
 * transforma este estado em um evento imutavel.
 */
public final class AuditContext {

    private final String method;
    private final String requestId;
    private final String sourceIp;
    private final String sourceNode;
    private final String peerCommonName;
    private final long startNanos = System.nanoTime();

    private volatile AuthPrincipal principal;
    private volatile String subjectHint = "";
    private volatile String resource = "";
    private volatile String reason = "";
    private volatile EventType eventType = EventType.ACCESS_ATTEMPT;

    public AuditContext(String method, String requestId, String sourceIp, String sourceNode, String peerCommonName) {
        this.method = method;
        this.requestId = requestId;
        this.sourceIp = sourceIp;
        this.sourceNode = sourceNode;
        this.peerCommonName = peerCommonName;
    }

    static AuditContext detached() {
        return new AuditContext("", UUID.randomUUID().toString(), "", "", "");
    }

    public String method() {
        return method;
    }

    public String requestId() {
        return requestId;
    }

    public String sourceIp() {
        return sourceIp;
    }

    public String sourceNode() {
        return sourceNode;
    }

    public String peerCommonName() {
        return peerCommonName;
    }

    public long elapsedMillis() {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }

    public AuthPrincipal principal() {
        return principal;
    }

    public void principal(AuthPrincipal principal) {
        this.principal = principal;
    }

    /** Sujeito informado antes da autenticacao (ex.: usuario digitado no Login). */
    public String subjectHint() {
        return subjectHint;
    }

    public void subjectHint(String subjectHint) {
        this.subjectHint = subjectHint == null ? "" : subjectHint;
    }

    public String resource() {
        return resource;
    }

    public void resource(String resource) {
        this.resource = resource == null ? "" : resource;
    }

    public String reason() {
        return reason;
    }

    public void reason(String reason) {
        this.reason = reason == null ? "" : reason;
    }

    public EventType eventType() {
        return eventType;
    }

    public void eventType(EventType eventType) {
        this.eventType = eventType;
    }
}
