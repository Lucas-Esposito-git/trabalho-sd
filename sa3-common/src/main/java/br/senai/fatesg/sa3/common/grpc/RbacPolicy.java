package br.senai.fatesg.sa3.common.grpc;

import br.senai.fatesg.sa3.proto.common.Role;
import io.grpc.MethodDescriptor;

import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Politica RBAC declarativa: mapeia cada metodo gRPC (nome completo, ex.
 * {@code sa3.marketplace.v1.CatalogService/UpdateProductPrice}) ao conjunto de papeis autorizados.
 *
 * <p>Principio do menor privilegio / <b>negacao por padrao</b>: um metodo nao registrado e negado para todos.
 * Ha ainda metodos publicos (ex.: Login) e metodos autenticados somente por certificado mTLS
 * (chamadas servico-a-servico, ex.: AuditService/Append), com lista de CNs permitidos.</p>
 */
public final class RbacPolicy {

    private final Map<String, Set<Role>> allowed = new HashMap<>();
    private final Set<String> publicMethods = new HashSet<>();
    private final Map<String, Set<String>> certificateOnly = new HashMap<>();

    public RbacPolicy publicMethod(MethodDescriptor<?, ?> method) {
        publicMethods.add(method.getFullMethodName());
        return this;
    }

    public RbacPolicy allow(MethodDescriptor<?, ?> method, Role first, Role... others) {
        allowed.computeIfAbsent(method.getFullMethodName(), k -> EnumSet.noneOf(Role.class)).addAll(EnumSet.of(first, others));
        return this;
    }

    public RbacPolicy allowCertificates(MethodDescriptor<?, ?> method, String... commonNames) {
        certificateOnly.computeIfAbsent(method.getFullMethodName(), k -> new HashSet<>()).addAll(Set.of(commonNames));
        return this;
    }

    public boolean isPublic(String fullMethodName) {
        return publicMethods.contains(fullMethodName);
    }

    public boolean isCertificateOnly(String fullMethodName) {
        return certificateOnly.containsKey(fullMethodName);
    }

    public boolean isCertificateAllowed(String fullMethodName, String commonName) {
        return commonName != null && certificateOnly.getOrDefault(fullMethodName, Set.of()).contains(commonName);
    }

    public boolean isAllowed(String fullMethodName, Role role) {
        return allowed.getOrDefault(fullMethodName, Set.of()).contains(role);
    }

    public Set<Role> rolesFor(String fullMethodName) {
        return Collections.unmodifiableSet(allowed.getOrDefault(fullMethodName, Set.of()));
    }
}
