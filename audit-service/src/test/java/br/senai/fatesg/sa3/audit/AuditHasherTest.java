package br.senai.fatesg.sa3.audit;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class AuditHasherTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void hashEDeterministico() {
        String h1 = AuditHasher.hash(AuditHasher.GENESIS, 1, 5, 1000, "marketplace-service", b("evento"));
        String h2 = AuditHasher.hash(AuditHasher.GENESIS, 1, 5, 1000, "marketplace-service", b("evento"));
        assertEquals(h1, h2);
        assertEquals(64, h1.length());
    }

    @Test
    void qualquerAlteracaoQuebraACadeia() {
        String h1 = AuditHasher.hash(AuditHasher.GENESIS, 1, 5, 1000, "marketplace-service", b("preco 100->110"));
        String h2 = AuditHasher.hash(h1, 2, 6, 1001, "marketplace-service", b("status A->B"));

        String h1Adulterado = AuditHasher.hash(AuditHasher.GENESIS, 1, 5, 1000, "marketplace-service", b("preco 100->999"));
        assertNotEquals(h1, h1Adulterado);
        // o registro 2 recalculado sobre o registro 1 adulterado tambem diverge
        assertNotEquals(h2, AuditHasher.hash(h1Adulterado, 2, 6, 1001, "marketplace-service", b("status A->B")));
        // trocar o emissor ou a sequencia tambem altera o hash
        assertNotEquals(h1, AuditHasher.hash(AuditHasher.GENESIS, 1, 5, 1000, "identity-service", b("preco 100->110")));
        assertNotEquals(h1, AuditHasher.hash(AuditHasher.GENESIS, 2, 5, 1000, "marketplace-service", b("preco 100->110")));
    }
}
