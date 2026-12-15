package br.senai.fatesg.sa3.marketplace;

import br.senai.fatesg.sa3.common.ServiceBootstrap;
import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.audit.GrpcAuditPublisher;
import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.config.Env;
import br.senai.fatesg.sa3.common.db.Database;
import br.senai.fatesg.sa3.common.grpc.RbacPolicy;
import br.senai.fatesg.sa3.common.grpc.Sa3Interceptors;
import br.senai.fatesg.sa3.common.security.JwtVerifier;
import br.senai.fatesg.sa3.common.tls.TlsSupport;
import br.senai.fatesg.sa3.marketplace.policy.MarketplaceAccessPolicy;
import br.senai.fatesg.sa3.marketplace.repository.MarketplaceRepository;
import br.senai.fatesg.sa3.marketplace.service.CatalogServiceImpl;
import br.senai.fatesg.sa3.marketplace.service.OrderEventBus;
import br.senai.fatesg.sa3.marketplace.service.OrderServiceImpl;
import br.senai.fatesg.sa3.marketplace.service.PayoutServiceImpl;
import br.senai.fatesg.sa3.proto.common.Role;
import br.senai.fatesg.sa3.proto.marketplace.CatalogServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.OrderServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.PayoutServiceGrpc;
import com.zaxxer.hikari.HikariDataSource;
import io.grpc.Server;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Ponto de entrada do marketplace-service (porta padrao 50052, TLS 1.3). */
public final class MarketplaceServer {

    private static final Logger log = LoggerFactory.getLogger(MarketplaceServer.class);
    static final String SERVICE_NAME = "marketplace-service";

    /** Matriz RBAC do marketplace (negacao por padrao para metodos nao listados). */
    public static RbacPolicy policy() {
        return new RbacPolicy()
                .allow(CatalogServiceGrpc.getListProductsMethod(), Role.ADMIN, Role.MERCHANT)
                .allow(CatalogServiceGrpc.getUpdateProductPriceMethod(), Role.ADMIN, Role.MERCHANT)
                .allow(OrderServiceGrpc.getListOrdersMethod(), Role.ADMIN, Role.MERCHANT, Role.COURIER)
                .allow(OrderServiceGrpc.getGetOrderMethod(), Role.ADMIN, Role.MERCHANT, Role.COURIER)
                .allow(OrderServiceGrpc.getUpdateOrderStatusMethod(), Role.ADMIN, Role.MERCHANT, Role.COURIER)
                .allow(OrderServiceGrpc.getWatchOrdersMethod(), Role.ADMIN, Role.MERCHANT, Role.COURIER)
                .allow(PayoutServiceGrpc.getListPayoutsMethod(), Role.ADMIN, Role.MERCHANT);
    }

    public static void main(String[] args) throws Exception {
        int port = Env.getInt("GRPC_PORT", 50052);

        HikariDataSource ds = Database.create("marketplace-pool",
                Env.get("DB_URL", "jdbc:postgresql://postgres:5432/marketplace_db"),
                Env.get("DB_USER", "marketplace_app"), Env.require("DB_PASSWORD"), 10);
        MarketplaceRepository repository = new MarketplaceRepository(ds);
        MarketplaceAccessPolicy access = new MarketplaceAccessPolicy();
        OrderEventBus bus = new OrderEventBus(access);

        GrpcAuditPublisher publisher = ServiceBootstrap.auditPublisher(SERVICE_NAME);
        AuditEmitter emitter = new AuditEmitter(publisher, new LamportClock(), SERVICE_NAME);
        JwtVerifier verifier = ServiceBootstrap.jwtVerifier();
        RbacPolicy rbac = policy();

        Server server = NettyServerBuilder.forPort(port)
                .sslContext(TlsSupport.serverContext(
                        ServiceBootstrap.certFile("TLS_CERT", SERVICE_NAME + ".crt"),
                        ServiceBootstrap.certFile("TLS_KEY", SERVICE_NAME + ".key"),
                        ServiceBootstrap.certFile("TLS_CA", "ca.crt"),
                        false))
                .addService(Sa3Interceptors.secure(new CatalogServiceImpl(repository, access, emitter), emitter, verifier, rbac))
                .addService(Sa3Interceptors.secure(new OrderServiceImpl(repository, access, emitter, bus), emitter, verifier, rbac))
                .addService(Sa3Interceptors.secure(new PayoutServiceImpl(repository, access), emitter, verifier, rbac))
                .build()
                .start();
        log.info("marketplace-service ouvindo na porta {} (TLS 1.3)", port);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.shutdown();
            publisher.close();
            ds.close();
        }));
        server.awaitTermination();
    }
}
