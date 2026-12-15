package br.senai.fatesg.sa3.client;

import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.config.Env;
import br.senai.fatesg.sa3.common.grpc.ClientMetadataInterceptor;
import br.senai.fatesg.sa3.common.tls.TlsSupport;
import br.senai.fatesg.sa3.proto.audit.AuditServiceGrpc;
import br.senai.fatesg.sa3.proto.identity.IdentityServiceGrpc;
import br.senai.fatesg.sa3.proto.identity.LoginRequest;
import br.senai.fatesg.sa3.proto.marketplace.CatalogServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.OrderServiceGrpc;
import br.senai.fatesg.sa3.proto.marketplace.PayoutServiceGrpc;
import io.grpc.ManagedChannel;
import io.grpc.stub.AbstractStub;

import java.io.File;
import java.net.InetAddress;
import java.util.concurrent.TimeUnit;

/** Canais TLS/mTLS do cliente e fabrica de stubs autenticados (JWT injetado por interceptor de cliente). */
public final class Sa3Connections implements AutoCloseable {

    private final ManagedChannel identity;
    private final ManagedChannel marketplace;
    private final ManagedChannel audit;          // mTLS com certificado "marketplace-client"
    private final ManagedChannel auditNoCert;    // TLS SEM certificado cliente (cenario negativo)
    private final LamportClock clock = new LamportClock();
    private final String nodeId;

    public Sa3Connections() throws Exception {
        String certs = Env.get("CERTS_DIR", "/certs");
        File ca = new File(certs, "ca.crt");
        File cert = new File(certs, "marketplace-client.crt");
        File key = new File(certs, "marketplace-client.key");
        this.nodeId = Env.get("NODE_ID", "marketplace-cli@" + InetAddress.getLocalHost().getHostName());

        identity = TlsSupport.channel(Env.get("IDENTITY_HOST", "identity-service"), Env.getInt("IDENTITY_PORT", 50051),
                TlsSupport.clientContext(ca, null, null));
        marketplace = TlsSupport.channel(Env.get("MARKETPLACE_HOST", "marketplace-service"),
                Env.getInt("MARKETPLACE_PORT", 50052), TlsSupport.clientContext(ca, null, null));
        audit = TlsSupport.channel(Env.get("AUDIT_HOST", "audit-service"), Env.getInt("AUDIT_PORT", 50053),
                TlsSupport.clientContext(ca, cert, key));
        auditNoCert = TlsSupport.channel(Env.get("AUDIT_HOST", "audit-service"), Env.getInt("AUDIT_PORT", 50053),
                TlsSupport.clientContext(ca, null, null));
    }

    /** Aplica o interceptor de cliente que envia JWT, x-request-id, x-node-id e x-lamport. */
    public <T extends AbstractStub<T>> T as(T stub, String token) {
        return stub.withInterceptors(new ClientMetadataInterceptor(() -> token, nodeId, clock))
                .withDeadlineAfter(10, TimeUnit.SECONDS);
    }

    public String login(String username, String password) {
        return as(IdentityServiceGrpc.newBlockingStub(identity), null)
                .login(LoginRequest.newBuilder().setUsername(username).setPassword(password).build())
                .getAccessToken();
    }

    public IdentityServiceGrpc.IdentityServiceBlockingStub identity(String token) {
        return as(IdentityServiceGrpc.newBlockingStub(identity), token);
    }

    public CatalogServiceGrpc.CatalogServiceBlockingStub catalog(String token) {
        return as(CatalogServiceGrpc.newBlockingStub(marketplace), token);
    }

    public OrderServiceGrpc.OrderServiceBlockingStub orders(String token) {
        return as(OrderServiceGrpc.newBlockingStub(marketplace), token);
    }

    /** Stub assincrono sem deadline (stream de longa duracao). */
    public OrderServiceGrpc.OrderServiceStub ordersAsync(String token) {
        return OrderServiceGrpc.newStub(marketplace)
                .withInterceptors(new ClientMetadataInterceptor(() -> token, nodeId, clock));
    }

    public PayoutServiceGrpc.PayoutServiceBlockingStub payouts(String token) {
        return as(PayoutServiceGrpc.newBlockingStub(marketplace), token);
    }

    public AuditServiceGrpc.AuditServiceBlockingStub audit(String token) {
        return as(AuditServiceGrpc.newBlockingStub(audit), token);
    }

    public AuditServiceGrpc.AuditServiceBlockingStub auditWithoutClientCertificate(String token) {
        return as(AuditServiceGrpc.newBlockingStub(auditNoCert), token);
    }

    @Override
    public void close() {
        for (ManagedChannel ch : new ManagedChannel[]{identity, marketplace, audit, auditNoCert}) {
            ch.shutdownNow();
        }
    }
}
