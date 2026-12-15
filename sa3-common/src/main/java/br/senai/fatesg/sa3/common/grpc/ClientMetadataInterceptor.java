package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.common.clock.LamportClock;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ForwardingClientCall;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;

import java.util.UUID;
import java.util.function.Supplier;

/**
 * Interceptor do lado CLIENTE: injeta em toda chamada o JWT (se houver), um x-request-id novo, a
 * identificacao do no (x-node-id) e o carimbo de Lamport (x-lamport).
 */
public final class ClientMetadataInterceptor implements ClientInterceptor {

    private final Supplier<String> tokenSupplier;
    private final String nodeId;
    private final LamportClock clock;

    public ClientMetadataInterceptor(Supplier<String> tokenSupplier, String nodeId, LamportClock clock) {
        this.tokenSupplier = tokenSupplier;
        this.nodeId = nodeId;
        this.clock = clock;
    }

    @Override
    public <ReqT, RespT> ClientCall<ReqT, RespT> interceptCall(MethodDescriptor<ReqT, RespT> method,
                                                               CallOptions callOptions, Channel next) {
        return new ForwardingClientCall.SimpleForwardingClientCall<>(next.newCall(method, callOptions)) {
            @Override
            public void start(Listener<RespT> responseListener, Metadata headers) {
                String token = tokenSupplier.get();
                if (token != null && !token.isBlank()) {
                    headers.put(Sa3Context.AUTHORIZATION, "Bearer " + token);
                }
                headers.put(Sa3Context.REQUEST_ID, UUID.randomUUID().toString());
                headers.put(Sa3Context.NODE_ID, nodeId);
                headers.put(Sa3Context.LAMPORT, Long.toString(clock.tick()));
                super.start(responseListener, headers);
            }
        };
    }
}
