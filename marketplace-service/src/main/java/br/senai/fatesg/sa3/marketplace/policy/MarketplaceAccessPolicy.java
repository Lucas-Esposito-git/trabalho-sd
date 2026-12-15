package br.senai.fatesg.sa3.marketplace.policy;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.proto.marketplace.Order;
import br.senai.fatesg.sa3.proto.marketplace.OrderStatus;
import br.senai.fatesg.sa3.proto.marketplace.Product;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Politica ABAC (Attribute-Based Access Control) do marketplace. As decisoes combinam atributos do
 * <b>sujeito</b> (papel, tenant_id, sub), do <b>recurso</b> (merchant_id, courier_id, status atual) e da
 * <b>acao</b> (status de destino, variacao de preco). Regras:
 *
 * <ol>
 *   <li>Isolamento multi-tenant: MERCHANT so enxerga/altera recursos cujo merchant_id == tenant_id do token.</li>
 *   <li>Atribuicao: COURIER so enxerga/altera pedidos cujo courier_id == sub do token.</li>
 *   <li>Transicoes de status permitidas por papel + maquina de estados do pedido.</li>
 *   <li>Lojista nao pode variar o preco em mais de {@value #MAX_MERCHANT_PRICE_VARIATION_PERCENT}% numa
 *       unica operacao (exige ADMIN) - mitigacao de erro/fraude.</li>
 * </ol>
 * ADMIN tem acesso global, mas continua sujeito a maquina de estados.
 */
public final class MarketplaceAccessPolicy {

    public static final int MAX_MERCHANT_PRICE_VARIATION_PERCENT = 50;

    private static final Map<OrderStatus, Set<OrderStatus>> TRANSITIONS = Map.of(
            OrderStatus.CREATED, EnumSet.of(OrderStatus.CONFIRMED, OrderStatus.CANCELED),
            OrderStatus.CONFIRMED, EnumSet.of(OrderStatus.READY_FOR_PICKUP, OrderStatus.CANCELED),
            OrderStatus.READY_FOR_PICKUP, EnumSet.of(OrderStatus.IN_TRANSIT, OrderStatus.CANCELED),
            OrderStatus.IN_TRANSIT, EnumSet.of(OrderStatus.DELIVERED),
            OrderStatus.DELIVERED, EnumSet.noneOf(OrderStatus.class),
            OrderStatus.CANCELED, EnumSet.noneOf(OrderStatus.class));

    private static final Set<OrderStatus> MERCHANT_TARGETS =
            EnumSet.of(OrderStatus.CONFIRMED, OrderStatus.READY_FOR_PICKUP, OrderStatus.CANCELED);
    private static final Set<OrderStatus> COURIER_TARGETS =
            EnumSet.of(OrderStatus.IN_TRANSIT, OrderStatus.DELIVERED);

    public static boolean isValidTransition(OrderStatus from, OrderStatus to) {
        return TRANSITIONS.getOrDefault(from, Set.of()).contains(to);
    }

    /** Resolve o tenant efetivo de uma consulta em lista, impedindo que um lojista consulte outro tenant. */
    public TenantScope tenantScope(AuthPrincipal p, String requestedTenant) {
        String requested = requestedTenant == null ? "" : requestedTenant.trim();
        if (p.isAdmin()) {
            return new TenantScope(requested.isEmpty() ? null : requested,
                    Decision.allow("ABAC: ADMIN com escopo " + (requested.isEmpty() ? "global" : "tenant=" + requested)));
        }
        if (p.isMerchant()) {
            if (!requested.isEmpty() && !requested.equals(p.tenantId())) {
                return new TenantScope(null, Decision.deny(
                        "ABAC: lojista do tenant " + p.tenantId() + " tentou acessar dados do tenant " + requested));
            }
            return new TenantScope(p.tenantId(), Decision.allow("ABAC: escopo restrito ao tenant " + p.tenantId()));
        }
        // COURIER: o filtro de tenant e apenas complementar; o escopo real e o courier_id (ver OrderService)
        return new TenantScope(requested.isEmpty() ? null : requested,
                Decision.allow("ABAC: entregador restrito aos pedidos atribuidos a " + p.subject()));
    }

    public Decision canReadOrder(AuthPrincipal p, Order order) {
        if (p.isAdmin()) {
            return Decision.allow("ABAC: ADMIN acesso global");
        }
        if (p.isMerchant()) {
            return order.getMerchantId().equals(p.tenantId())
                    ? Decision.allow("ABAC: pedido pertence ao tenant " + p.tenantId())
                    : Decision.deny("ABAC: pedido " + order.getOrderId() + " pertence a outro tenant");
        }
        if (p.isCourier()) {
            return order.getCourierId().equals(p.subject())
                    ? Decision.allow("ABAC: pedido atribuido ao entregador " + p.subject())
                    : Decision.deny("ABAC: pedido " + order.getOrderId() + " nao esta atribuido ao entregador " + p.subject());
        }
        return Decision.deny("ABAC: papel sem acesso a pedidos");
    }

    public Decision canTransition(AuthPrincipal p, Order order, OrderStatus target) {
        Decision read = canReadOrder(p, order);
        if (!read.allowed()) {
            return read;
        }
        if (p.isMerchant() && !MERCHANT_TARGETS.contains(target)) {
            return Decision.deny("ABAC: lojista nao pode definir status " + target);
        }
        if (p.isCourier() && !COURIER_TARGETS.contains(target)) {
            return Decision.deny("ABAC: entregador nao pode definir status " + target);
        }
        if (!isValidTransition(order.getStatus(), target)) {
            return Decision.invalidState("transicao invalida " + order.getStatus() + " -> " + target);
        }
        return Decision.allow("ABAC: " + p.role() + " autorizado a transicao " + order.getStatus() + " -> " + target);
    }

    public Decision canEditProduct(AuthPrincipal p, Product product, long newPriceCents) {
        if (p.isAdmin()) {
            return Decision.allow("ABAC: ADMIN pode alterar qualquer preco");
        }
        if (!p.isMerchant()) {
            return Decision.deny("ABAC: apenas lojista ou ADMIN altera precos");
        }
        if (!product.getMerchantId().equals(p.tenantId())) {
            return Decision.deny("ABAC: produto " + product.getProductId() + " pertence a outro tenant");
        }
        long old = product.getPriceCents();
        long variation = old == 0 ? 100 : Math.abs(newPriceCents - old) * 100 / old;
        if (variation > MAX_MERCHANT_PRICE_VARIATION_PERCENT) {
            return Decision.deny("ABAC: variacao de " + variation + "% excede o limite de "
                    + MAX_MERCHANT_PRICE_VARIATION_PERCENT + "% para lojista (requer ADMIN)");
        }
        return Decision.allow("ABAC: lojista dono do produto, variacao de " + variation + "%");
    }

    /** Filtro aplicado a cada evento do stream WatchOrders (mesmas regras de leitura). */
    public boolean isVisible(AuthPrincipal p, Order order) {
        return canReadOrder(p, order).allowed();
    }

    public record TenantScope(String tenantId, Decision decision) {
    }
}
