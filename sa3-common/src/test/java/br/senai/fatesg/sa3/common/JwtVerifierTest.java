package br.senai.fatesg.sa3.common;

import br.senai.fatesg.sa3.common.security.AuthPrincipal;
import br.senai.fatesg.sa3.common.security.InvalidTokenException;
import br.senai.fatesg.sa3.common.security.JwtIssuer;
import br.senai.fatesg.sa3.common.security.JwtVerifier;
import br.senai.fatesg.sa3.proto.common.Role;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtVerifierTest {

    static KeyPair keys;
    static KeyPair otherKeys;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        keys = gen.generateKeyPair();
        otherKeys = gen.generateKeyPair();
    }

    static JwtIssuer issuer(KeyPair kp, Clock clock, String audience) {
        return new JwtIssuer(kp.getPrivate(), "k1", "sa3-identity", audience, Duration.ofMinutes(15), clock);
    }

    static JwtVerifier verifier() {
        return new JwtVerifier(keys.getPublic(), "sa3-identity", "sa3-marketplace", 30);
    }

    @Test
    void tokenValidoGeraPrincipalCompleto() throws Exception {
        String token = issuer(keys, Clock.systemUTC(), "sa3-marketplace")
                .issue("u-alfa", "lojista.alfa", Role.MERCHANT, "loja-alfa").token();
        AuthPrincipal p = verifier().verify(token);
        assertEquals("u-alfa", p.subject());
        assertEquals(Role.MERCHANT, p.role());
        assertEquals("loja-alfa", p.tenantId());
        assertTrue(p.expiresAtEpochSeconds() > Instant.now().getEpochSecond());
    }

    @Test
    void tokenExpiradoERejeitado() {
        Clock passado = Clock.fixed(Instant.now().minus(Duration.ofHours(1)), ZoneOffset.UTC);
        String token = issuer(keys, passado, "sa3-marketplace").issue("u-alfa", "a", Role.MERCHANT, "loja-alfa").token();
        InvalidTokenException e = assertThrows(InvalidTokenException.class, () -> verifier().verify(token));
        assertTrue(e.getMessage().contains("expirado"));
    }

    @Test
    void payloadAdulteradoERejeitado() {
        String token = issuer(keys, Clock.systemUTC(), "sa3-marketplace").issue("u-alfa", "a", Role.MERCHANT, "loja-alfa").token();
        String[] parts = token.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8).replace("MERCHANT", "ADMIN");
        String forged = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8))
                + "." + parts[2];
        assertThrows(InvalidTokenException.class, () -> verifier().verify(forged));
    }

    @Test
    void assinaturaDeOutraChaveERejeitada() {
        String token = issuer(otherKeys, Clock.systemUTC(), "sa3-marketplace").issue("u-x", "x", Role.ADMIN, null).token();
        assertThrows(InvalidTokenException.class, () -> verifier().verify(token));
    }

    @Test
    void audienciaIncorretaERejeitada() {
        String token = issuer(keys, Clock.systemUTC(), "outro-sistema").issue("u-x", "x", Role.ADMIN, null).token();
        assertThrows(InvalidTokenException.class, () -> verifier().verify(token));
    }

    @Test
    void algNoneERejeitado() {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String body = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"sub\":\"u-x\",\"role\":\"ADMIN\",\"jti\":\"1\",\"iss\":\"sa3-identity\",\"aud\":\"sa3-marketplace\"}"
                        .getBytes(StandardCharsets.UTF_8));
        assertThrows(InvalidTokenException.class, () -> verifier().verify(header + "." + body + "."));
    }

    @Test
    void lojistaSemTenantERejeitado() {
        String token = issuer(keys, Clock.systemUTC(), "sa3-marketplace").issue("u-y", "y", Role.MERCHANT, null).token();
        assertThrows(InvalidTokenException.class, () -> verifier().verify(token));
    }
}
