package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.common.security.InvalidTokenException;
import br.senai.fatesg.sa3.common.security.JwtVerifier;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

/**
 * Autenticacao: extrai o JWT do header {@code authorization: Bearer <token>}, valida-o localmente com a chave
 * publica do provedor de identidade e publica o {@link AuthPrincipal} no {@link Context} da chamada.
 * Chamadas sem token valido sao encerradas com {@code UNAUTHENTICATED} antes de chegar ao servico.
 */
public final class JwtAuthenticationInterceptor implements ServerInterceptor {

    private static final String BEARER = "Bearer ";

    private final JwtVerifier verifier;
    private final RbacPolicy policy;

    public JwtAuthenticationInterceptor(JwtVerifier verifier, RbacPolicy policy) {
        this.verifier = verifier;
        this.policy = policy;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(ServerCall<ReqT, RespT> call, Metadata headers,
                                                                 ServerCallHandler<ReqT, RespT> next) {
        String method = call.getMethodDescriptor().getFullMethodName();
        AuditContext audit = Sa3Context.audit();

        if (policy.isPublic(method) || policy.isCertificateOnly(method)) {
            return next.startCall(call, headers);
        }

        String header = headers.get(Sa3Context.AUTHORIZATION);
        if (header == null || !header.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            return reject(call, audit, "AUTHN: header authorization Bearer ausente");
        }

        final AuthPrincipal principal;
        try {
            principal = verifier.verify(header.substring(BEARER.length()).trim());
        } catch (InvalidTokenException e) {
            return reject(call, audit, "AUTHN: " + e.getMessage());
        }

        audit.principal(principal);
        Context context = Context.current().withValue(Sa3Context.PRINCIPAL, principal);
        return Contexts.interceptCall(context, call, headers, next);
    }

    private static <ReqT, RespT> ServerCall.Listener<ReqT> reject(ServerCall<ReqT, RespT> call, AuditContext audit,
                                                                  String reason) {
        audit.reason(reason);
        call.close(Status.UNAUTHENTICATED.withDescription(reason), new Metadata());
        return new ServerCall.Listener<>() {
        };
    }
}
