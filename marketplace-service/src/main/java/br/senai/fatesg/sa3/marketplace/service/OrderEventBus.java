package br.senai.fatesg.sa3.marketplace.service;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.marketplace.policy.MarketplaceAccessPolicy;
import br.senai.fatesg.sa3.proto.marketplace.OrderEvent;
import io.grpc.Status;
import io.grpc.stub.ServerCallStreamObserver;

import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Barramento em memoria que distribui eventos de mudanca de status aos streams {@code WatchOrders} abertos.
 * Cada assinante recebe apenas os eventos que a politica ABAC permitiria ler (isolamento por tenant/entregador),
 * e o stream e encerrado com UNAUTHENTICATED quando o JWT do assinante expira.
 */
public final class OrderEventBus {

    private record Subscriber(AuthPrincipal principal, ServerCallStreamObserver<OrderEvent> observer) {
    }

    private final CopyOnWriteArrayList<Subscriber> subscribers = new CopyOnWriteArrayList<>();
    private final MarketplaceAccessPolicy policy;

    public OrderEventBus(MarketplaceAccessPolicy policy) {
        this.policy = policy;
    }

    public void subscribe(AuthPrincipal principal, ServerCallStreamObserver<OrderEvent> observer) {
        Subscriber s = new Subscriber(principal, observer);
        observer.setOnCancelHandler(() -> subscribers.remove(s));
        subscribers.add(s);
    }

    public int subscriberCount() {
        return subscribers.size();
    }

    public void publish(OrderEvent event) {
        long nowSeconds = System.currentTimeMillis() / 1000;
        for (Subscriber s : subscribers) {
            if (s.observer().isCancelled()) {
                subscribers.remove(s);
                continue;
            }
            synchronized (s.observer()) {
                if (s.principal().expiresAtEpochSeconds() > 0 && s.principal().expiresAtEpochSeconds() < nowSeconds) {
                    subscribers.remove(s);
                    s.observer().onError(Status.UNAUTHENTICATED
                            .withDescription("AUTHN: token expirou durante o stream").asRuntimeException());
                    continue;
                }
                if (policy.isVisible(s.principal(), event.getOrder())) {
                    s.observer().onNext(event);
                }
            }
        }
    }
}
