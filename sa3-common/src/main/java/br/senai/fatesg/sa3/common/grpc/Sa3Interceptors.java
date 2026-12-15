package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.security.JwtVerifier;
import io.grpc.BindableService;
import io.grpc.ServerInterceptors;
import io.grpc.ServerServiceDefinition;

import java.util.Set;

/**
 * Monta a cadeia de seguranca SA3 sobre um servico gRPC. Ordem de execucao para cada chamada:
 *
 * <pre>
 *   cliente -> [1] AuditInterceptor -> [2] JwtAuthenticationInterceptor -> [3] RbacAuthorizationInterceptor
 *           -> servico (ABAC + regra de negocio) -> close() -> [1] grava evento de auditoria
 * </pre>
 * Observacao: em {@link ServerInterceptors#intercept} o ULTIMO interceptor da lista e o primeiro executado.
 */
public final class Sa3Interceptors {

    private Sa3Interceptors() {
    }

    public static ServerServiceDefinition secure(BindableService service, AuditEmitter emitter,
                                                 JwtVerifier verifier, RbacPolicy policy) {
        return secure(service, emitter, verifier, policy, Set.of());
    }

    public static ServerServiceDefinition secure(BindableService service, AuditEmitter emitter,
                                                 JwtVerifier verifier, RbacPolicy policy, Set<String> skipAuditOnSuccess) {
        return ServerInterceptors.intercept(service,
                new RbacAuthorizationInterceptor(policy),               // [3] executa por ultimo
                new JwtAuthenticationInterceptor(verifier, policy),     // [2]
                new AuditInterceptor(emitter, skipAuditOnSuccess));     // [1] executa primeiro
    }
}
