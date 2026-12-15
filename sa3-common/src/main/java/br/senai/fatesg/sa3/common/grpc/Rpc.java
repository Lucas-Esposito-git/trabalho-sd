package br.senai.fatesg.sa3.common.grpc;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.Callable;

/**
 * Executa um handler unario convertendo excecoes em status gRPC via {@code onError}. Isso garante que o
 * status chegue corretamente ao cliente e passe pelo {@code close()} do AuditInterceptor (lancar a excecao
 * diretamente faria o gRPC responder UNKNOWN sem registrar o motivo real).
 */
public final class Rpc {

    private static final Logger log = LoggerFactory.getLogger(Rpc.class);

    private Rpc() {
    }

    public static <T> void unary(StreamObserver<T> observer, Callable<T> handler) {
        final T result;
        try {
            result = handler.call();
        } catch (StatusRuntimeException e) {
            Sa3Context.audit().reason(e.getStatus().getDescription());
            observer.onError(e);
            return;
        } catch (Exception e) {
            log.error("Erro inesperado no handler", e);
            observer.onError(Status.INTERNAL.withDescription("erro interno").asRuntimeException());
            return;
        }
        observer.onNext(result);
        observer.onCompleted();
    }

    public static StatusRuntimeException denied(String reason) {
        return Status.PERMISSION_DENIED.withDescription(reason).asRuntimeException();
    }

    public static StatusRuntimeException notFound(String reason) {
        return Status.NOT_FOUND.withDescription(reason).asRuntimeException();
    }

    public static StatusRuntimeException invalid(String reason) {
        return Status.INVALID_ARGUMENT.withDescription(reason).asRuntimeException();
    }
}
