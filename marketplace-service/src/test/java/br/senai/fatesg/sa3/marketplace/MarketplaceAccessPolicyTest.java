package br.senai.fatesg.sa3.marketplace;

import br.senai.fatesg.sa3.common.grpc.RbacPolicy;
import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.marketplace.policy.MarketplaceAccessPolicy;
import br.senai.fatesg.sa3.proto.common.Role;
import br.senai.fatesg.sa3.proto.marketplace.CatalogServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.Order;
import br.senai.fatesg.sa3.proto.marketplace.OrderStatus;
import br.senai.fatesg.sa3.proto.marketplace.PayoutServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.Product;
import io.grpc.Status;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MarketplaceAccessPolicyTest {

    private final MarketplaceAccessPolicy policy = new MarketplaceAccessPolicy();
    private final AuthPrincipal admin = new AuthPrincipal("u-admin", "admin", Role.ADMIN, null, "j1", 0);
    private final AuthPrincipal alfa = new AuthPrincipal("u-alfa", "a", Role.MERCHANT, "loja-alfa", "j2", 0);
    private final AuthPrincipal joao = new AuthPrincipal("u-joao", "j", Role.COURIER, null, "j3", 0);
    private final AuthPrincipal maria = new AuthPrincipal("u-maria", "m", Role.COURIER, null, "j4", 0);

    private static Order order(String merchant, String courier, OrderStatus status) {
        return Order.newBuilder().setOrderId("ORD-X").setMerchantId(merchant).setCourierId(courier).setStatus(status).build();
    }

    @Test
    void lojistaNaoConsultaOutroTenant() {
        assertFalse(policy.tenantScope(alfa, "loja-beta").decision().allowed());
        assertEquals("loja-alfa", policy.tenantScope(alfa, "").tenantId());
        assertFalse(policy.canReadOrder(alfa, order("loja-beta", "", OrderStatus.CREATED)).allowed());
    }

    @Test
    void adminTemEscopoGlobal() {
        assertNull(policy.tenantScope(admin, "").tenantId());
        assertTrue(policy.canReadOrder(admin, order("loja-beta", "", OrderStatus.CREATED)).allowed());
    }

    @Test
    void entregadorSoAlteraPedidoAtribuido() {
        Order o = order("loja-alfa", "u-joao", OrderStatus.READY_FOR_PICKUP);
        assertTrue(policy.canTransition(joao, o, OrderStatus.IN_TRANSIT).allowed());
        assertFalse(policy.canTransition(maria, o, OrderStatus.IN_TRANSIT).allowed());
        assertFalse(policy.canTransition(joao, o, OrderStatus.CONFIRMED).allowed());
    }

    @Test
    void maquinaDeEstadosValeInclusiveParaAdmin() {
        var d = policy.canTransition(admin, order("loja-alfa", "", OrderStatus.DELIVERED), OrderStatus.CANCELED);
        assertFalse(d.allowed());
        assertEquals(Status.Code.FAILED_PRECONDITION, d.denyCode());
    }

    @Test
    void variacaoDePrecoDoLojistaLimitada() {
        Product p = Product.newBuilder().setProductId("P").setMerchantId("loja-alfa").setPriceCents(10_000).build();
        assertTrue(policy.canEditProduct(alfa, p, 14_000).allowed());
        assertFalse(policy.canEditProduct(alfa, p, 30_000).allowed());
        assertTrue(policy.canEditProduct(admin, p, 30_000).allowed());
        Product outro = p.toBuilder().setMerchantId("loja-beta").build();
        assertFalse(policy.canEditProduct(alfa, outro, 10_500).allowed());
    }

    @Test
    void matrizRbacNegaPorPadrao() {
        RbacPolicy rbac = MarketplaceServer.policy();
        String price = CatalogServiceGrpc.getUpdateProductPriceMethod().getFullMethodName();
        String payouts = PayoutServiceGrpc.getListPayoutsMethod().getFullMethodName();
        assertTrue(rbac.isAllowed(price, Role.MERCHANT));
        assertFalse(rbac.isAllowed(price, Role.COURIER));
        assertFalse(rbac.isAllowed(payouts, Role.COURIER));
        assertFalse(rbac.isAllowed("sa3.marketplace.v1.CatalogService/MetodoNaoMapeado", Role.ADMIN));
    }
}
