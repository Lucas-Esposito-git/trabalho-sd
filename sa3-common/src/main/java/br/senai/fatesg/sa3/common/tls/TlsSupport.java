package br.senai.fatesg.sa3.common.tls;

import io.grpc.Grpc;
import io.grpc.ManagedChannel;
import io.grpc.ServerCall;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.security.auth.x500.X500Principal;
import java.io.File;
import java.io.IOException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

/**
 * Seguranca de transporte. Todos os canais usam TLS 1.3 com certificados emitidos por uma CA privada
 * (gerada por scripts/gen-certs.sh):
 * <ul>
 *   <li>cliente -> identity/marketplace: TLS com autenticacao do servidor (o cliente prova identidade via JWT);</li>
 *   <li>servico -> audit-service: <b>mTLS</b> obrigatorio (ambos apresentam certificado; o CN identifica o no).</li>
 * </ul>
 */
public final class TlsSupport {

    public static final String TLS_VERSION = "TLSv1.3";

    private TlsSupport() {
    }

    public static SslContext serverContext(File certChain, File privateKey, File trustedCa, boolean requireClientCert)
            throws IOException {
        SslContextBuilder builder = GrpcSslContexts.forServer(certChain, privateKey)
                .trustManager(trustedCa)
                .clientAuth(requireClientCert ? ClientAuth.REQUIRE : ClientAuth.OPTIONAL)
                .protocols(TLS_VERSION);
        return builder.build();
    }

    /** @param clientCert/clientKey nulos = TLS simples; preenchidos = mTLS. */
    public static SslContext clientContext(File trustedCa, File clientCert, File clientKey) throws IOException {
        SslContextBuilder builder = GrpcSslContexts.forClient()
                .trustManager(trustedCa)
                .protocols(TLS_VERSION);
        if (clientCert != null && clientKey != null) {
            builder.keyManager(clientCert, clientKey);
        }
        return builder.build();
    }

    public static ManagedChannel channel(String host, int port, SslContext sslContext) {
        return NettyChannelBuilder.forAddress(host, port)
                .sslContext(sslContext)
                .build();
    }

    /** CN do certificado cliente apresentado no handshake (vazio se o cliente nao apresentou certificado). */
    public static String peerCommonName(ServerCall<?, ?> call) {
        SSLSession session = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
        if (session == null) {
            return "";
        }
        try {
            Certificate[] chain = session.getPeerCertificates();
            if (chain.length > 0 && chain[0] instanceof X509Certificate x509) {
                return commonName(x509.getSubjectX500Principal());
            }
        } catch (SSLPeerUnverifiedException e) {
            return "";
        }
        return "";
    }

    static String commonName(X500Principal principal) {
        for (String part : principal.getName(X500Principal.RFC2253).split(",")) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) {
                return trimmed.substring(3);
            }
        }
        return "";
    }
}
