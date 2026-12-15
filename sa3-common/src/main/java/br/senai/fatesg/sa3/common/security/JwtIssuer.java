package br.senai.fatesg.sa3.common.security;

import br.senai.fatesg.sa3.proto.common.Role;
import io.jsonwebtoken.Jwts;

import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/**
 * Emissao de JWT assinado com RS256. Usado exclusivamente pelo identity-service, unico detentor da
 * chave privada. Tokens de curta duracao (padrao 15 min) reduzem a janela de abuso em caso de vazamento.
 */
public final class JwtIssuer {

    public static final String CLAIM_ROLE = "role";
    public static final String CLAIM_TENANT = "tenant_id";
    public static final String CLAIM_USERNAME = "username";

    private final PrivateKey privateKey;
    private final String keyId;
    private final String issuer;
    private final String audience;
    private final Duration ttl;
    private final Clock clock;

    public JwtIssuer(PrivateKey privateKey, String keyId, String issuer, String audience, Duration ttl, Clock clock) {
        this.privateKey = privateKey;
        this.keyId = keyId;
        this.issuer = issuer;
        this.audience = audience;
        this.ttl = ttl;
        this.clock = clock;
    }

    public IssuedToken issue(String subject, String username, Role role, String tenantId) {
        Instant now = clock.instant();
        Instant exp = now.plus(ttl);
        String jti = UUID.randomUUID().toString();
        var builder = Jwts.builder()
                .header().keyId(keyId).and()
                .issuer(issuer)
                .subject(subject)
                .audience().add(audience).and()
                .id(jti)
                .issuedAt(Date.from(now))
                .notBefore(Date.from(now))
                .expiration(Date.from(exp))
                .claim(CLAIM_ROLE, role.name())
                .claim(CLAIM_USERNAME, username);
        if (tenantId != null && !tenantId.isBlank()) {
            builder.claim(CLAIM_TENANT, tenantId);
        }
        String token = builder.signWith(privateKey, Jwts.SIG.RS256).compact();
        return new IssuedToken(token, jti, ttl.toSeconds());
    }

    public record IssuedToken(String token, String tokenId, long expiresInSeconds) {
    }
}
