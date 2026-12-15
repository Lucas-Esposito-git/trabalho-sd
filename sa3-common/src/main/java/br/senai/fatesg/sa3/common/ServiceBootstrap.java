package br.senai.fatesg.sa3.common;

import br.senai.fatesg.sa3.common.audit.GrpcAuditPublisher;
import br.senai.fatesg.sa3.common.config.Env;
import br.senai.fatesg.sa3.common.security.JwtVerifier;
import br.senai.fatesg.sa3.common.security.PemUtils;
import br.senai.fatesg.sa3.common.tls.TlsSupport;
import io.grpc.ManagedChannel;

import java.io.File;
import java.nio.file.Path;
import java.security.PublicKey;

/** Configuracao comum aos servicos (certificados, verificador JWT e publicador de auditoria). */
public final class ServiceBootstrap {

    private ServiceBootstrap() {
    }

    public static File certFile(String envName, String defaultFile) {
        return Env.path(envName, Env.get("CERTS_DIR", "/certs") + "/" + defaultFile).toFile();
    }

    public static JwtVerifier jwtVerifier() throws Exception {
        PublicKey key = PemUtils.readRsaPublicKey(Env.path("JWT_PUBLIC_KEY", Env.get("CERTS_DIR", "/certs") + "/jwt-public.pem"));
        return new JwtVerifier(key,
                Env.get("JWT_ISSUER", "sa3-identity"),
                Env.get("JWT_AUDIENCE", "sa3-marketplace"),
                Env.getLong("JWT_CLOCK_SKEW_SECONDS", 30));
    }

    /** Canal mTLS para o audit-service, usando o certificado do proprio servico como identidade. */
    public static GrpcAuditPublisher auditPublisher(String serviceName) throws Exception {
        File ca = certFile("TLS_CA", "ca.crt");
        File cert = certFile("TLS_CERT", serviceName + ".crt");
        File key = certFile("TLS_KEY", serviceName + ".key");
        ManagedChannel channel = TlsSupport.channel(
                Env.get("AUDIT_HOST", "audit-service"),
                Env.getInt("AUDIT_PORT", 50053),
                TlsSupport.clientContext(ca, cert, key));
        return new GrpcAuditPublisher(channel, Path.of(Env.get("AUDIT_OUTBOX_DIR", "/var/lib/sa3/outbox")),
                Env.getLong("AUDIT_DEADLINE_MS", 2000));
    }
}
