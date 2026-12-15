package br.senai.fatesg.sa3.marketplace.service;

import br.senai.fatesg.sa3.common.grpc.Rpc;
import br.senai.fatesg.sa3.common.grpc.Sa3Context;
import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.marketplace.policy.MarketplaceAccessPolicy;
import br.senai.fatesg.sa3.marketplace.repository.MarketplaceRepository;
import br.senai.fatesg.sa3.proto.marketplace.ListPayoutsRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListPayoutsResponse;
import br.senai.fatesg.sa3.proto.marketplace.PayoutServiceGrpc;
import io.grpc.stub.StreamObserver;

/** Repasses financeiros: dados sensiveis, visiveis apenas ao proprio lojista ou ao ADMIN. */
public final class PayoutServiceImpl extends PayoutServiceGrpc.PayoutServiceImplBase {

    private final MarketplaceRepository repository;
    private final MarketplaceAccessPolicy policy;

    public PayoutServiceImpl(MarketplaceRepository repository, MarketplaceAccessPolicy policy) {
        this.repository = repository;
        this.policy = policy;
    }

    @Override
    public void listPayouts(ListPayoutsRequest request, StreamObserver<ListPayoutsResponse> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            // defesa em profundidade: o RBAC ja bloqueia COURIER no interceptor
            if (p.isCourier()) {
                throw Rpc.denied("ABAC: entregador nao acessa repasses financeiros");
            }
            MarketplaceAccessPolicy.TenantScope scope = policy.tenantScope(p, request.getMerchantId());
            Sa3Context.audit().reason(scope.decision().reason());
            if (!scope.decision().allowed()) {
                throw scope.decision().toException();
            }
            Sa3Context.audit().resource("payouts:" + (scope.tenantId() == null ? "*" : scope.tenantId()));
            return ListPayoutsResponse.newBuilder().addAllPayouts(repository.listPayouts(scope.tenantId())).build();
        });
    }
}
