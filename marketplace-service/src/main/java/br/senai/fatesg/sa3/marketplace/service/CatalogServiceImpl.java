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
import br.senai.fatesg.sa3.proto.marketplace.CatalogServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.ListProductsRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListProductsResponse;
import br.senai.fatesg.sa3.proto.marketplace.Product;
import br.senai.fatesg.sa3.proto.marketplace.UpdateProductPriceRequest;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

import java.util.Map;

/** Catalogo de produtos. Alteracoes de preco sao auditadas de forma obrigatoria (fail-closed). */
public final class CatalogServiceImpl extends CatalogServiceGrpc.CatalogServiceImplBase {

    static final long MAX_PRICE_CENTS = 100_000_000L; // R$ 1.000.000,00

    private final MarketplaceRepository repository;
    private final MarketplaceAccessPolicy policy;
    private final AuditEmitter audit;

    public CatalogServiceImpl(MarketplaceRepository repository, MarketplaceAccessPolicy policy, AuditEmitter audit) {
        this.repository = repository;
        this.policy = policy;
        this.audit = audit;
    }

    @Override
    public void listProducts(ListProductsRequest request, StreamObserver<ListProductsResponse> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            MarketplaceAccessPolicy.TenantScope scope = policy.tenantScope(p, request.getMerchantId());
            enforce(scope.decision());
            Sa3Context.audit().resource("products:" + (scope.tenantId() == null ? "*" : scope.tenantId()));
            return ListProductsResponse.newBuilder().addAllProducts(repository.listProducts(scope.tenantId())).build();
        });
    }

    @Override
    public void updateProductPrice(UpdateProductPriceRequest request, StreamObserver<Product> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            AuditContext ctx = Sa3Context.audit();
            if (request.getProductId().isBlank()) {
                throw Rpc.invalid("product_id obrigatorio");
            }
            if (request.getNewPriceCents() <= 0 || request.getNewPriceCents() > MAX_PRICE_CENTS) {
                throw Rpc.invalid("preco fora do intervalo permitido");
            }
            ctx.resource("product:" + request.getProductId());

            return repository.inTransaction(conn -> {
                Product current = repository.findProductForUpdate(conn, request.getProductId())
                        .orElseThrow(() -> Rpc.notFound("produto inexistente: " + request.getProductId()));
                enforce(policy.canEditProduct(p, current, request.getNewPriceCents()));
                if (request.getExpectedVersion() != 0 && request.getExpectedVersion() != current.getVersion()) {
                    throw Status.ABORTED.withDescription("versao desatualizada (atual=" + current.getVersion() + ")")
                            .asRuntimeException();
                }
                Product updated = repository.updatePrice(conn, current, request.getNewPriceCents());
                repository.insertPriceHistory(conn, current.getProductId(), current.getPriceCents(),
                        updated.getPriceCents(), p.subject(), request.getReason(), ctx.requestId());
                try {
                    // gravado antes do commit: sem confirmacao da auditoria a alteracao e desfeita
                    audit.emitDomainChange(ctx, EventType.PRICE_CHANGE, "product:" + current.getProductId(), Map.of(
                            "merchant_id", current.getMerchantId(),
                            "old_price_cents", Long.toString(current.getPriceCents()),
                            "new_price_cents", Long.toString(updated.getPriceCents()),
                            "new_version", Long.toString(updated.getVersion()),
                            "change_reason", request.getReason()));
                } catch (AuditUnavailableException e) {
                    throw Status.UNAVAILABLE.withDescription("auditoria indisponivel: alteracao de preco abortada (fail-closed)")
                            .asRuntimeException();
                }
                return updated;
            });
        });
    }

    private static void enforce(Decision decision) {
        Sa3Context.audit().reason(decision.reason());
        if (!decision.allowed()) {
            throw decision.toException();
        }
    }
}
