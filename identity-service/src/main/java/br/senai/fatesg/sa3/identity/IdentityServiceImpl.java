package br.senai.fatesg.sa3.identity;

import br.senai.fatesg.sa3.common.grpc.AuditContext;
import br.senai.fatesg.sa3.common.grpc.Rpc;
import br.senai.fatesg.sa3.common.grpc.Sa3Context;
import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.common.security.JwtIssuer;
import br.senai.fatesg.sa3.proto.audit.EventType;
import br.senai.fatesg.sa3.proto.identity.IdentityServiceGrpc;
import br.senai.fatesg.sa3.proto.identity.LoginRequest;
import br.senai.fatesg.sa3.proto.identity.LoginResponse;
import br.senai.fatesg.sa3.proto.identity.Principal;
import br.senai.fatesg.sa3.proto.identity.WhoAmIRequest;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import org.mindrot.jbcrypt.BCrypt;

import java.util.Optional;

/** Provedor de identidade: valida credenciais (BCrypt) e emite JWT RS256 de curta duracao. */
public final class IdentityServiceImpl extends IdentityServiceGrpc.IdentityServiceImplBase {

    static final int BCRYPT_COST = 10;
    private static final int MAX_USERNAME = 64;
    private static final int MAX_PASSWORD = 128;

    private final UserRepository users;
    private final JwtIssuer issuer;
    private final LoginRateLimiter limiter;
    /** Hash ficticio: garante tempo de resposta semelhante para usuario inexistente (evita enumeracao). */
    private final String dummyHash = BCrypt.hashpw("usuario-inexistente", BCrypt.gensalt(BCRYPT_COST));

    public IdentityServiceImpl(UserRepository users, JwtIssuer issuer, LoginRateLimiter limiter) {
        this.users = users;
        this.issuer = issuer;
        this.limiter = limiter;
    }

    @Override
    public void login(LoginRequest request, StreamObserver<LoginResponse> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuditContext audit = Sa3Context.audit();
            audit.eventType(EventType.LOGIN_ATTEMPT);
            String username = request.getUsername().trim();
            if (username.isEmpty() || username.length() > MAX_USERNAME
                    || request.getPassword().isEmpty() || request.getPassword().length() > MAX_PASSWORD) {
                throw Rpc.invalid("usuario e senha sao obrigatorios");
            }
            audit.subjectHint(username);
            audit.resource("user:" + username);

            if (limiter.isLocked(username)) {
                throw Status.UNAUTHENTICATED.withDescription("AUTHN: conta temporariamente bloqueada por excesso de falhas")
                        .asRuntimeException();
            }

            Optional<UserRepository.User> found = users.findByUsername(username);
            String hash = found.map(UserRepository.User::passwordHash).orElse(dummyHash);
            boolean passwordOk = BCrypt.checkpw(request.getPassword(), hash);
            if (found.isEmpty() || !passwordOk || !found.get().active()) {
                limiter.recordFailure(username);
                throw Status.UNAUTHENTICATED.withDescription("AUTHN: credenciais invalidas").asRuntimeException();
            }
            limiter.recordSuccess(username);

            UserRepository.User user = found.get();
            JwtIssuer.IssuedToken token = issuer.issue(user.id(), user.username(), user.role(), user.tenantId());
            audit.principal(new AuthPrincipal(user.id(), user.username(), user.role(), user.tenantId(), token.tokenId(), 0));
            audit.reason("AUTHN: credenciais validas, JWT emitido (jti=" + token.tokenId() + ")");

            return LoginResponse.newBuilder()
                    .setAccessToken(token.token())
                    .setTokenType("Bearer")
                    .setExpiresInSeconds(token.expiresInSeconds())
                    .setRole(user.role())
                    .setTenantId(user.tenantId() == null ? "" : user.tenantId())
                    .build();
        });
    }

    @Override
    public void whoAmI(WhoAmIRequest request, StreamObserver<Principal> responseObserver) {
        Rpc.unary(responseObserver, () -> {
            AuthPrincipal p = Sa3Context.requirePrincipal();
            return Principal.newBuilder()
                    .setSubject(p.subject())
                    .setUsername(p.username() == null ? "" : p.username())
                    .setRole(p.role())
                    .setTenantId(p.tenantOrEmpty())
                    .setTokenId(p.tokenId())
                    .setExpiresAtEpochSeconds(p.expiresAtEpochSeconds())
                    .build();
        });
    }
}
