package br.senai.fatesg.sa3.common.security;

import br.senai.fatesg.sa3.proto.common.Role;

/**
 * Identidade autenticada extraida de um JWT valido. E imutavel e trafega no {@code io.grpc.Context}
 * da chamada, servindo de entrada para as decisoes RBAC (papel) e ABAC (tenant/sujeito).
 */
public record AuthPrincipal(String subject, String username, Role role, String tenantId, String tokenId,
                            long expiresAtEpochSeconds) {

    public boolean isAdmin() {
        return role == Role.ADMIN;
    }

    public boolean isMerchant() {
        return role == Role.MERCHANT;
    }

    public boolean isCourier() {
        return role == Role.COURIER;
    }

    public String tenantOrEmpty() {
        return tenantId == null ? "" : tenantId;
    }
}
