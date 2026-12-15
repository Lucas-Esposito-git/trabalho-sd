package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

/**
 * Autorizacao (RBAC) no nivel do transporte: antes de qualquer codigo de negocio, verifica se o papel do
 * principal autenticado pode invocar o metodo. Para metodos servico-a-servico, verifica o CN do certificado
 * cliente apresentado no handshake mTLS. Regras de atributos (ABAC: tenant, atribuicao do pedido, transicao
 * de estado) sao avaliadas depois, na camada de servico, pois dependem dos dados do recurso.
 */
public final class RbacAuthorizationInterceptor implements ServerInterceptor {

    private final RbacPolicy policy;

    public RbacAuthorizationInterceptor(RbacPolicy policy) {
        this.policy = policy;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(ServerCall<ReqT, RespT> call, Metadata headers,
                                                                 ServerCallHandler<ReqT, RespT> next) {
        String method = call.getMethodDescriptor().getFullMethodName();
        AuditContext audit = Sa3Context.audit();

        if (policy.isPublic(method)) {
            audit.reason("RBAC: metodo publico");
            return next.startCall(call, headers);
        }

        if (policy.isCertificateOnly(method)) {
            String cn = audit.peerCommonName();
            audit.subjectHint("cert:" + cn);
            if (!policy.isCertificateAllowed(method, cn)) {
                return deny(call, audit, "mTLS: certificado '" + cn + "' nao autorizado para " + method);
            }
            audit.reason("mTLS: certificado '" + cn + "' autorizado");
            return next.startCall(call, headers);
        }

        AuthPrincipal principal = Sa3Context.PRINCIPAL.get();
        if (principal == null) {
            audit.reason("AUTHN: principal ausente");
            call.close(Status.UNAUTHENTICATED.withDescription("principal ausente"), new Metadata());
            return new ServerCall.Listener<>() {
            };
        }
        if (!policy.isAllowed(method, principal.role())) {
            return deny(call, audit, "RBAC: papel " + principal.role() + " nao autorizado para " + method);
        }
        audit.reason("RBAC: papel " + principal.role() + " autorizado");
        return next.startCall(call, headers);
    }

    private static <ReqT, RespT> ServerCall.Listener<ReqT> deny(ServerCall<ReqT, RespT> call, AuditContext audit,
                                                                String reason) {
        audit.reason(reason);
        call.close(Status.PERMISSION_DENIED.withDescription(reason), new Metadata());
        return new ServerCall.Listener<>() {
        };
    }
}
