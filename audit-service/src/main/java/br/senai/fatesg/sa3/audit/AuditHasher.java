package br.senai.fatesg.sa3.audit;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Encadeamento criptografico da trilha (hash chain), no espirito de Schneier e Kelsey (1999):
 *
 * <pre>
 *   hash_n = SHA-256( hash_{n-1} || seq_n || lamport_n || received_at_n || emitter_cn_n || payload_n )
 * </pre>
 * Alterar, remover ou reordenar qualquer registro invalida todos os hashes seguintes, tornando a
 * adulteracao detectavel mesmo por quem tem acesso administrativo ao banco.
 */
public final class AuditHasher {

    public static final String GENESIS = "0".repeat(64);

    private AuditHasher() {
    }

    public static String hash(String prevHash, long sequence, long auditLamport, long receivedAtMs, String emitterCn,
                              byte[] payload) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(prevHash.getBytes(StandardCharsets.US_ASCII));
            md.update(ByteBuffer.allocate(Long.BYTES * 3).putLong(sequence).putLong(auditLamport).putLong(receivedAtMs).array());
            byte[] cn = emitterCn.getBytes(StandardCharsets.UTF_8);
            md.update(ByteBuffer.allocate(Integer.BYTES).putInt(cn.length).array());
            md.update(cn);
            md.update(payload);
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponivel", e);
        }
    }
}
