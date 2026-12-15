package br.senai.fatesg.sa3.common.security;

import br.senai.fatesg.sa3.proto.common.Role;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;

import java.security.PublicKey;

/**
 * Validacao distribuida de JWT (RFC 7519) assinado com RS256.
 *
 * <p>Cada servico possui apenas a <b>chave publica</b> do provedor de identidade, portanto consegue validar
 * tokens localmente, sem consulta remota a cada chamada (stateless). Sao verificados: assinatura, algoritmo
 * fixado (RS256, evitando ataques de troca de algoritmo/"alg: none"), emissor (iss), audiencia (aud),
 * expiracao (exp), inicio de validade (nbf) com tolerancia de relogio e presenca das claims obrigatorias.</p>
 */
public final class JwtVerifier {

    public static final String EXPECTED_ALG = "RS256";

    private final JwtParser parser;

    public JwtVerifier(PublicKey publicKey, String issuer, String audience, long clockSkewSeconds) {
        this.parser = Jwts.parser()
                .verifyWith(publicKey)
                .requireIssuer(issuer)
                .requireAudience(audience)
                .clockSkewSeconds(clockSkewSeconds)
                .build();
    }

    public AuthPrincipal verify(String compactToken) throws InvalidTokenException {
        if (compactToken == null || compactToken.isBlank()) {
            throw new InvalidTokenException("token ausente");
        }
        final Jws<Claims> jws;
        try {
            jws = parser.parseSignedClaims(compactToken);
        } catch (ExpiredJwtException e) {
            throw new InvalidTokenException("token expirado", e);
        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidTokenException("token invalido: " + e.getClass().getSimpleName(), e);
        }

        if (!EXPECTED_ALG.equals(jws.getHeader().getAlgorithm())) {
            throw new InvalidTokenException("algoritmo nao permitido: " + jws.getHeader().getAlgorithm());
        }

        Claims claims = jws.getPayload();
        String subject = claims.getSubject();
        String tokenId = claims.getId();
        String roleClaim = claims.get(JwtIssuer.CLAIM_ROLE, String.class);
        String tenant = claims.get(JwtIssuer.CLAIM_TENANT, String.class);
        String username = claims.get(JwtIssuer.CLAIM_USERNAME, String.class);

        if (subject == null || subject.isBlank() || tokenId == null || roleClaim == null) {
            throw new InvalidTokenException("claims obrigatorias ausentes (sub, jti, role)");
        }
        final Role role;
        try {
            role = Role.valueOf(roleClaim);
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException("papel desconhecido: " + roleClaim);
        }
        if (role == Role.ROLE_UNSPECIFIED || role == Role.UNRECOGNIZED) {
            throw new InvalidTokenException("papel invalido: " + roleClaim);
        }
        if (role == Role.MERCHANT && (tenant == null || tenant.isBlank())) {
            throw new InvalidTokenException("token de lojista sem tenant_id");
        }
        long exp = claims.getExpiration() == null ? 0 : claims.getExpiration().toInstant().getEpochSecond();
        return new AuthPrincipal(subject, username, role, tenant, tokenId, exp);
    }
}
