package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import io.grpc.Context;
import io.grpc.Metadata;
import io.grpc.Status;

/** Chaves de metadados (headers gRPC) e de contexto compartilhadas pela arquitetura SA3. */
public final class Sa3Context {

    private Sa3Context() {
    }

    /** Header padrao com o token: {@code authorization: Bearer <jwt>}. */
    public static final Metadata.Key<String> AUTHORIZATION =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
    /** Identificador de correlacao ponta a ponta (rastreabilidade). */
    public static final Metadata.Key<String> REQUEST_ID =
            Metadata.Key.of("x-request-id", Metadata.ASCII_STRING_MARSHALLER);
    /** Carimbo do relogio logico de Lamport do emissor. */
    public static final Metadata.Key<String> LAMPORT =
            Metadata.Key.of("x-lamport", Metadata.ASCII_STRING_MARSHALLER);
    /** Identificacao logica do no de origem (ex.: marketplace-cli@host). */
    public static final Metadata.Key<String> NODE_ID =
            Metadata.Key.of("x-node-id", Metadata.ASCII_STRING_MARSHALLER);

    /** Principal autenticado (preenchido pelo JwtAuthenticationInterceptor). */
    public static final Context.Key<AuthPrincipal> PRINCIPAL = Context.key("sa3-principal");
    /** Registro mutavel da chamada para auditoria (preenchido pelo AuditInterceptor). */
    public static final Context.Key<AuditContext> AUDIT = Context.key("sa3-audit");

    /** Principal da chamada corrente; falha com UNAUTHENTICATED se ausente (defesa em profundidade). */
    public static AuthPrincipal requirePrincipal() {
        AuthPrincipal principal = PRINCIPAL.get();
        if (principal == null) {
            throw Status.UNAUTHENTICATED.withDescription("chamada sem principal autenticado").asRuntimeException();
        }
        return principal;
    }

    /** Contexto de auditoria da chamada corrente (nunca nulo dentro de um servico protegido). */
    public static AuditContext audit() {
        AuditContext ctx = AUDIT.get();
        return ctx != null ? ctx : AuditContext.detached();
    }
}
