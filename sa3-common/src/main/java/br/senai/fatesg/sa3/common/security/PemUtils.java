package br.senai.fatesg.sa3.common.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Carrega chaves RSA em PEM (PKCS#8 para privada, SubjectPublicKeyInfo para publica). */
public final class PemUtils {

    private PemUtils() {
    }

    public static PrivateKey readRsaPrivateKey(Path path) throws IOException, GeneralSecurityException {
        byte[] der = decode(Files.readString(path, StandardCharsets.US_ASCII), "PRIVATE KEY");
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    public static PublicKey readRsaPublicKey(Path path) throws IOException, GeneralSecurityException {
        byte[] der = decode(Files.readString(path, StandardCharsets.US_ASCII), "PUBLIC KEY");
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    static byte[] decode(String pem, String type) {
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        int start = pem.indexOf(begin);
        int stop = pem.indexOf(end);
        if (start < 0 || stop < 0) {
            throw new IllegalArgumentException("PEM nao contem bloco " + type);
        }
        String base64 = pem.substring(start + begin.length(), stop).replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }
}
