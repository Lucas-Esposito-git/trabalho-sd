package br.senai.fatesg.sa3.identity;

import br.senai.fatesg.sa3.common.ServiceBootstrap;
import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.audit.GrpcAuditPublisher;
import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.config.Env;
import br.senai.fatesg.sa3.common.db.Database;
import br.senai.fatesg.sa3.common.grpc.RbacPolicy;
import br.senai.fatesg.sa3.common.grpc.Sa3Interceptors;
import br.senai.fatesg.sa3.common.security.JwtIssuer;
import br.senai.fatesg.sa3.common.security.PemUtils;
import br.senai.fatesg.sa3.common.tls.TlsSupport;
import br.senai.fatesg.sa3.proto.common.Role;
import br.senai.fatesg.sa3.proto.identity.IdentityServiceGrpc;
import com.zaxxer.hikari.HikariDataSource;
import io.grpc.Server;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;

/** Ponto de entrada do identity-service (porta padrao 50051, TLS 1.3). */
public final class IdentityServer {

    private static final Logger log = LoggerFactory.getLogger(IdentityServer.class);
    static final String SERVICE_NAME = "identity-service";

    public static RbacPolicy policy() {
        return new RbacPolicy()
                .publicMethod(IdentityServiceGrpc.getLoginMethod())
                .allow(IdentityServiceGrpc.getWhoAmIMethod(), Role.ADMIN, Role.MERCHANT, Role.COURIER);
    }

    public static void main(String[] args) throws Exception {
        int port = Env.getInt("GRPC_PORT", 50051);

        HikariDataSource ds = Database.create("identity-pool",
                Env.get("DB_URL", "jdbc:postgresql://postgres:5432/identity_db"),
                Env.get("DB_USER", "identity_app"), Env.require("DB_PASSWORD"), 5);
        UserRepository users = new UserRepository(ds);
        new UserSeeder(users).seedIfEmpty();

        JwtIssuer issuer = new JwtIssuer(
                PemUtils.readRsaPrivateKey(Env.path("JWT_PRIVATE_KEY", "/signing/jwt-private.pem")),
                Env.get("JWT_KEY_ID", "sa3-key-1"),
                Env.get("JWT_ISSUER", "sa3-identity"),
                Env.get("JWT_AUDIENCE", "sa3-marketplace"),
                Duration.ofMinutes(Env.getLong("JWT_TTL_MINUTES", 15)),
                Clock.systemUTC());
        LoginRateLimiter limiter = new LoginRateLimiter(5, Duration.ofMinutes(5), Duration.ofMinutes(5), Clock.systemUTC());

        GrpcAuditPublisher publisher = ServiceBootstrap.auditPublisher(SERVICE_NAME);
        AuditEmitter emitter = new AuditEmitter(publisher, new LamportClock(), SERVICE_NAME);

        Server server = NettyServerBuilder.forPort(port)
                .sslContext(TlsSupport.serverContext(
                        ServiceBootstrap.certFile("TLS_CERT", SERVICE_NAME + ".crt"),
                        ServiceBootstrap.certFile("TLS_KEY", SERVICE_NAME + ".key"),
                        ServiceBootstrap.certFile("TLS_CA", "ca.crt"),
                        false))
                .addService(Sa3Interceptors.secure(new IdentityServiceImpl(users, issuer, limiter), emitter,
                        ServiceBootstrap.jwtVerifier(), policy()))
                .build()
                .start();
        log.info("identity-service ouvindo na porta {} (TLS 1.3)", port);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.shutdown();
            publisher.close();
            ds.close();
        }));
        server.awaitTermination();
    }
}
