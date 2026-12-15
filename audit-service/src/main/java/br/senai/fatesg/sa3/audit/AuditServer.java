package br.senai.fatesg.sa3.audit;

import br.senai.fatesg.sa3.common.ServiceBootstrap;
import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.config.Env;
import br.senai.fatesg.sa3.common.db.Database;
import br.senai.fatesg.sa3.common.grpc.RbacPolicy;
import br.senai.fatesg.sa3.common.grpc.Sa3Interceptors;
import br.senai.fatesg.sa3.common.tls.TlsSupport;
import br.senai.fatesg.sa3.proto.audit.AuditServiceGrpc;
import br.senai.fatesg.sa3.proto.common.Role;
import com.zaxxer.hikari.HikariDataSource;
import io.grpc.Server;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;

/** Ponto de entrada do audit-service (porta padrao 50053, mTLS obrigatorio). */
public final class AuditServer {

    private static final Logger log = LoggerFactory.getLogger(AuditServer.class);
    static final String SERVICE_NAME = "audit-service";

    /** Escrita: somente servicos com certificado autorizado. Leitura: somente ADMIN com JWT. */
    public static RbacPolicy policy() {
        return new RbacPolicy()
                .allowCertificates(AuditServiceGrpc.getAppendMethod(), "identity-service", "marketplace-service")
                .allowCertificates(AuditServiceGrpc.getAppendBatchMethod(), "identity-service", "marketplace-service")
                .allow(AuditServiceGrpc.getQueryMethod(), Role.ADMIN)
                .allow(AuditServiceGrpc.getVerifyChainMethod(), Role.ADMIN);
    }

    public static void main(String[] args) throws Exception {
        int port = Env.getInt("GRPC_PORT", 50053);

        HikariDataSource ds = Database.create("audit-pool",
                Env.get("DB_URL", "jdbc:postgresql://postgres:5432/audit_db"),
                Env.get("DB_USER", "audit_app"), Env.require("DB_PASSWORD"), 10);
        AuditStore store = new AuditStore(ds);
        LamportClock clock = new LamportClock();
        AuditEmitter selfAudit = new AuditEmitter(new LocalAuditSink(store, clock, SERVICE_NAME), clock, SERVICE_NAME);

        // Append/AppendBatch bem-sucedidos ja SAO o registro; nao geram um evento de acesso extra.
        Set<String> skip = Set.of(AuditServiceGrpc.getAppendMethod().getFullMethodName(),
                AuditServiceGrpc.getAppendBatchMethod().getFullMethodName());

        Server server = NettyServerBuilder.forPort(port)
                .sslContext(TlsSupport.serverContext(
                        ServiceBootstrap.certFile("TLS_CERT", SERVICE_NAME + ".crt"),
                        ServiceBootstrap.certFile("TLS_KEY", SERVICE_NAME + ".key"),
                        ServiceBootstrap.certFile("TLS_CA", "ca.crt"),
                        true)) // mTLS obrigatorio
                .addService(Sa3Interceptors.secure(new AuditServiceImpl(store, clock), selfAudit,
                        ServiceBootstrap.jwtVerifier(), policy(), skip))
                .build()
                .start();
        log.info("audit-service ouvindo na porta {} (mTLS, TLS 1.3)", port);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.shutdown();
            ds.close();
        }));
        server.awaitTermination();
    }
}
