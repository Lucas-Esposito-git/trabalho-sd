package br.senai.fatesg.sa3.marketplace.service;

import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.audit.AuditUnavailableException;
import br.senai.fatesg.sa3.common.grpc.AuditContext;
import br.senai.fatesg.sa3.common.grpc.Rpc;
import br.senai.fatesg.sa3.common.grpc.Sa3Context;
import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.marketplace.policy.Decision;
import br.senai.fatesg.sa3.marketplace.policy.MarketplaceAccessPolicy;
import br.senai.fatesg.sa3.marketplace.repository.MarketplaceRepository;
import br.senai.fatesg.sa3.proto.audit.EventType;
import br.senai.fatesg.sa3.proto.marketplace.GetOrderRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListOrdersRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListOrdersResponse;
import br.senai.fatesg.sa3.proto.marketplace.Order;
import br.senai.fatesg.sa3.proto.marketplace.OrderEvent;
import br.senai.fatesg.sa3.proto.marketplace.OrderServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.OrderStatus;
import br.senai.fatesg.sa3.proto.marketplace.UpdateOrderStatusRequest;
import br.senai.fatesg.sa3.proto.marketplace.WatchOrdersRequest;
import io.grpc.Status;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;

import java.util.Map;

/** Pedidos: consulta com isolamento por tenant/entregador e transicoes de status auditadas. */
public final class OrderServiceImpl extends OrderServiceGrpc.OrderServiceImplBase {

    private final MarketplaceRepository repository;
    private final MarketplaceAccessPolicy policy;
    private final AuditEmitter audit;
    private final OrderEventBus bus;

    public OrderServiceImpl(MarketplaceRepository repository, MarketplaceAccessPolicy policy, AuditEmitter audit,
                            OrderEventBus bus) {
        this.repository = repository;
        this.policy = policy;
        this.audit = audit;
        this.bus = bus;
    }

    @Override
    public void listOrders(ListOrdersRequest request, StreamObserver<ListOrdersResponse> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            MarketplaceAccessPolicy.TenantScope scope = policy.tenantScope(p, request.getMerchantId());
            enforce(scope.decision());
            String courier = p.isCourier() ? p.subject() : null;
            OrderStatus status = request.getStatus() == OrderStatus.ORDER_STATUS_UNSPECIFIED ? null : request.getStatus();
            Sa3Context.audit().resource("orders:tenant=" + (scope.tenantId() == null ? "*" : scope.tenantId())
                    + (courier == null ? "" : ",courier=" + courier));
            return ListOrdersResponse.newBuilder()
                    .addAllOrders(repository.listOrders(scope.tenantId(), courier, status))
                    .build();
        });
    }

    @Override
    public void getOrder(GetOrderRequest request, StreamObserver<Order> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            Sa3Context.audit().resource("order:" + request.getOrderId());
            Order order = repository.findOrder(request.getOrderId())
                    .orElseThrow(() -> Rpc.notFound("pedido inexistente: " + request.getOrderId()));
            enforce(policy.canReadOrder(p, order));
            return order;
        });
    }

    @Override
    public void updateOrderStatus(UpdateOrderStatusRequest request, StreamObserver<Order> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            AuditContext ctx = Sa3Context.audit();
            OrderStatus target = request.getNewStatus();
            if (request.getOrderId().isBlank() || target == OrderStatus.ORDER_STATUS_UNSPECIFIED
                    || target == OrderStatus.UNRECOGNIZED) {
                throw Rpc.invalid("order_id e new_status sao obrigatorios");
            }
            ctx.resource("order:" + request.getOrderId());

            OrderEvent event = repository.inTransaction(conn -> {
                Order current = repository.findOrder(conn, request.getOrderId(), true)
                        .orElseThrow(() -> Rpc.notFound("pedido inexistente: " + request.getOrderId()));
                enforce(policy.canTransition(p, current, target));
                Order updated = repository.updateOrderStatus(conn, current, target);
                repository.insertStatusHistory(conn, current.getOrderId(), current.getStatus(), target, p.subject(),
                        request.getReason(), ctx.requestId());
                try {
                    audit.emitDomainChange(ctx, EventType.ORDER_STATUS_CHANGE, "order:" + current.getOrderId(), Map.of(
                            "merchant_id", current.getMerchantId(),
                            "courier_id", current.getCourierId(),
                            "from_status", current.getStatus().name(),
                            "to_status", target.name(),
                            "change_reason", request.getReason()));
                } catch (AuditUnavailableException e) {
                    throw Status.UNAVAILABLE.withDescription("auditoria indisponivel: transicao abortada (fail-closed)")
                            .asRuntimeException();
                }
                return OrderEvent.newBuilder()
                        .setOrder(updated)
                        .setPreviousStatus(current.getStatus())
                        .setChangedBy(p.subject())
                        .setLamportTs(audit.clock().tick())
                        .build();
            });
            bus.publish(event); // somente apos o commit
            return event.getOrder();
        });
    }

    @Override
    public void watchOrders(WatchOrdersRequest request, StreamObserver<OrderEvent> responseObserver) {
        AuthPrincipal p = Sa3Context.requirePrincipal();
        Sa3Context.audit().resource("orders:stream");
        Sa3Context.audit().reason("ABAC: stream filtrado para " + p.role() + " " + (p.isMerchant() ? p.tenantId() : p.subject()));
        bus.subscribe(p, (ServerCallStreamObserver<OrderEvent>) responseObserver);
    }

    private static void enforce(Decision decision) {
        Sa3Context.audit().reason(decision.reason());
        if (!decision.allowed()) {
            throw decision.toException();
        }
    }
}
