package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.tls.TlsSupport;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.ForwardingServerCall;
import io.grpc.ForwardingServerCallListener;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

import java.net.SocketAddress;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Primeiro interceptor da cadeia, para que toda tentativa de acesso gere exatamente um evento de
 * auditoria, inclusive as rejeitadas pelos interceptors de autenticacao/autorizacao. Captura timestamp,
 * usuario, operacao, IP/porta de origem, no de origem, CN do certificado (se mTLS) e o status final.
 */
public final class AuditInterceptor implements ServerInterceptor {

    private final AuditEmitter emitter;
    /** Metodos cujo SUCESSO nao gera evento de acesso (ex.: o proprio Append da auditoria, evitando duplicidade). */
    private final Set<String> skipOnSuccess;

    public AuditInterceptor(AuditEmitter emitter) {
        this(emitter, Set.of());
    }

    public AuditInterceptor(AuditEmitter emitter, Set<String> skipOnSuccess) {
        this.emitter = emitter;
        this.skipOnSuccess = skipOnSuccess;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(ServerCall<ReqT, RespT> call, Metadata headers,
                                                                 ServerCallHandler<ReqT, RespT> next) {
        String requestId = headerOr(headers, Sa3Context.REQUEST_ID, UUID.randomUUID().toString());
        String node = headerOr(headers, Sa3Context.NODE_ID, "desconhecido");
        mergeLamport(headers);

        SocketAddress remote = call.getAttributes().get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
        AuditContext ctx = new AuditContext(
                call.getMethodDescriptor().getFullMethodName(),
                requestId,
                remote == null ? "" : remote.toString(),
                node,
                TlsSupport.peerCommonName(call));

        AtomicBoolean recorded = new AtomicBoolean(false);
        ServerCall<ReqT, RespT> auditedCall = new ForwardingServerCall.SimpleForwardingServerCall<>(call) {
            @Override
            public void close(Status status, Metadata trailers) {
                boolean skip = status.isOk() && skipOnSuccess.contains(ctx.method());
                if (recorded.compareAndSet(false, true) && !skip) {
                    emitter.emitAccess(ctx, status);
                }
                trailers.put(Sa3Context.REQUEST_ID, requestId);
                super.close(status, trailers);
            }
        };

        Context context = Context.current().withValue(Sa3Context.AUDIT, ctx);
        ServerCall.Listener<ReqT> delegate = Contexts.interceptCall(context, auditedCall, headers, next);
        return new ForwardingServerCallListener.SimpleForwardingServerCallListener<>(delegate) {
            @Override
            public void onCancel() {
                // Cliente cancelou/desconectou (ex.: fim de um stream) sem close() do servidor.
                if (recorded.compareAndSet(false, true)) {
                    emitter.emitAccess(ctx, Status.CANCELLED.withDescription("chamada cancelada pelo cliente"));
                }
                super.onCancel();
            }
        };
    }

    private void mergeLamport(Metadata headers) {
        String value = headers.get(Sa3Context.LAMPORT);
        if (value != null) {
            try {
                emitter.clock().update(Long.parseLong(value));
            } catch (NumberFormatException ignored) {
                // header invalido e ignorado; o relogio local continua monotonicamente crescente
            }
        }
    }

    private static String headerOr(Metadata headers, Metadata.Key<String> key, String fallback) {
        String value = headers.get(key);
        if (value == null || value.isBlank() || value.length() > 128) {
            return fallback;
        }
        return value;
    }
}
