package br.senai.fatesg.sa3.common;

import br.senai.fatesg.sa3.common.audit.AuditEmitter;
import br.senai.fatesg.sa3.common.audit.AuditSink;
import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.grpc.ClientMetadataInterceptor;
import br.senai.fatesg.sa3.common.grpc.RbacPolicy;
import br.senai.fatesg.sa3.common.grpc.Rpc;
import br.senai.fatesg.sa3.common.grpc.Sa3Context;
import br.senai.fatesg.sa3.common.grpc.Sa3Interceptors;
import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.common.security.JwtIssuer;
import br.senai.fatesg.sa3.common.security.JwtVerifier;
import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.Outcome;
import br.senai.fatesg.sa3.proto.common.Role;
import br.senai.fatesg.sa3.proto.identity.IdentityServiceGrpc;
import br.senai.fatesg.sa3.proto.identity.LoginRequest;
import br.senai.fatesg.sa3.proto.identity.LoginResponse;
import br.senai.fatesg.sa3.proto.identity.Principal;
import br.senai.fatesg.sa3.proto.identity.WhoAmIRequest;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Testa a cadeia Audit -> AuthN -> AuthZ com servidor gRPC in-process: toda chamada (aceita ou negada)
 * deve gerar exatamente um evento de auditoria com o resultado correto.
 */
class InterceptorChainTest {

    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();
    private Server server;
    private ManagedChannel channel;
    private JwtIssuer issuer;

    /** Servico ficticio: WhoAmI exige ADMIN; Login e publico. */
    static final class FakeService extends IdentityServiceGrpc.IdentityServiceImplBase {
        @Override
        public void login(LoginRequest request, StreamObserver<LoginResponse> obs) {
            Rpc.unary(obs, () -> LoginResponse.newBuilder().setTokenType("Bearer").build());
        }

        @Override
        public void whoAmI(WhoAmIRequest request, StreamObserver<Principal> obs) {
            Rpc.unary(obs, () -> {
                AuthPrincipal p = Sa3Context.requirePrincipal();
                return Principal.newBuilder().setSubject(p.subject()).setRole(p.role()).build();
            });
        }
    }

    @BeforeEach
    void start() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        issuer = new JwtIssuer(kp.getPrivate(), "k", "sa3-identity", "sa3-marketplace", Duration.ofMinutes(5), Clock.systemUTC());
        JwtVerifier verifier = new JwtVerifier(kp.getPublic(), "sa3-identity", "sa3-marketplace", 0);

        AuditSink sink = new AuditSink() {
            @Override
            public void appendRequired(AuditEvent event) {
                events.add(event);
            }

            @Override
            public void appendOrSpool(AuditEvent event) {
                events.add(event);
            }
        };
        RbacPolicy policy = new RbacPolicy()
                .publicMethod(IdentityServiceGrpc.getLoginMethod())
                .allow(IdentityServiceGrpc.getWhoAmIMethod(), Role.ADMIN);

        String name = InProcessServerBuilder.generateName();
        server = InProcessServerBuilder.forName(name).directExecutor()
                .addService(Sa3Interceptors.secure(new FakeService(),
                        new AuditEmitter(sink, new LamportClock(), "teste"), verifier, policy))
                .build().start();
        channel = InProcessChannelBuilder.forName(name).directExecutor().build();
    }

    @AfterEach
    void stop() {
        channel.shutdownNow();
        server.shutdownNow();
    }

    private IdentityServiceGrpc.IdentityServiceBlockingStub stub(String token) {
        return IdentityServiceGrpc.newBlockingStub(channel)
                .withInterceptors(new ClientMetadataInterceptor(() -> token, "no-teste", new LamportClock()));
    }

    @Test
    void semTokenRetornaUnauthenticatedEAudita() {
        StatusRuntimeException e = assertThrows(StatusRuntimeException.class,
                () -> stub(null).whoAmI(WhoAmIRequest.getDefaultInstance()));
        assertEquals(Status.Code.UNAUTHENTICATED, e.getStatus().getCode());
        assertEquals(1, events.size());
        assertEquals(Outcome.DENIED, events.get(0).getOutcome());
        assertEquals("no-teste", events.get(0).getSourceNode());
    }

    @Test
    void papelSemPermissaoRetornaPermissionDeniedEAudita() {
        String token = issuer.issue("u-joao", "joao", Role.COURIER, null).token();
        StatusRuntimeException e = assertThrows(StatusRuntimeException.class,
                () -> stub(token).whoAmI(WhoAmIRequest.getDefaultInstance()));
        assertEquals(Status.Code.PERMISSION_DENIED, e.getStatus().getCode());
        assertEquals(1, events.size());
        AuditEvent ev = events.get(0);
        assertEquals("u-joao", ev.getSubject());
        assertEquals("COURIER", ev.getRole());
        assertEquals(Outcome.DENIED, ev.getOutcome());
        assertEquals("PERMISSION_DENIED", ev.getStatusCode());
    }

    @Test
    void papelAutorizadoChegaAoServicoEAuditaSucesso() {
        String token = issuer.issue("u-admin", "admin", Role.ADMIN, null).token();
        Principal p = stub(token).whoAmI(WhoAmIRequest.getDefaultInstance());
        assertEquals("u-admin", p.getSubject());
        assertEquals(1, events.size());
        assertEquals(Outcome.SUCCESS, events.get(0).getOutcome());
        assertEquals("sa3.identity.v1.IdentityService/WhoAmI", events.get(0).getOperation());
    }

    @Test
    void metodoPublicoDispensaToken() {
        assertEquals("Bearer", stub(null).login(LoginRequest.getDefaultInstance()).getTokenType());
        assertEquals(Outcome.SUCCESS, events.get(0).getOutcome());
    }
}
