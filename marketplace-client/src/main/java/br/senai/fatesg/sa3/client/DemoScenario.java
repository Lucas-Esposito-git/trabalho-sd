package br.senai.fatesg.sa3.client;

import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.AuditQuery;
import br.senai.fatesg.sa3.proto.audit.AuditRecord;
import br.senai.fatesg.sa3.proto.audit.EventType;
import br.senai.fatesg.sa3.proto.audit.VerifyChainRequest;
import br.senai.fatesg.sa3.proto.audit.VerifyChainResponse;
import br.senai.fatesg.sa3.proto.identity.Principal;
import br.senai.fatesg.sa3.proto.identity.WhoAmIRequest;
import br.senai.fatesg.sa3.proto.marketplace.GetOrderRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListOrdersRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListPayoutsRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListProductsRequest;
import br.senai.fatesg.sa3.proto.marketplace.Order;
import br.senai.fatesg.sa3.proto.marketplace.OrderEvent;
import br.senai.fatesg.sa3.proto.marketplace.OrderStatus;
import br.senai.fatesg.sa3.proto.marketplace.Payout;
import br.senai.fatesg.sa3.proto.marketplace.Product;
import br.senai.fatesg.sa3.proto.marketplace.UpdateOrderStatusRequest;
import br.senai.fatesg.sa3.proto.marketplace.UpdateProductPriceRequest;
import br.senai.fatesg.sa3.proto.marketplace.WatchOrdersRequest;
import io.grpc.Context;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

/**
 * Roteiro de validacao ponta a ponta da arquitetura SA3. Cada cenario declara o status gRPC ESPERADO;
 * o roteiro compara com o obtido e, quando aplicavel, verifica o CONTEUDO (ex.: nenhum pedido de outro tenant).
 * O codigo de saida e 0 somente se todos os cenarios se comportarem como esperado.
 */
final class DemoScenario {

    private record Result(int n, String actor, String action, String expected, String actual, String detail) {
        boolean ok() {
            return expected.equals(actual);
        }
    }

    private final Sa3Connections conn;
    private final List<Result> results = new ArrayList<>();

    DemoScenario(Sa3Connections conn) {
        this.conn = conn;
    }

    int run() throws Exception {
        banner("SA3 Marketplace Multi-Tenant - demonstracao de Autenticacao, Autorizacao e Auditoria");
        String admin = waitForLogin("admin", "Admin@123");

        Order ord1001 = conn.orders(admin).getOrder(GetOrderRequest.newBuilder().setOrderId("ORD-1001").build());
        if (ord1001.getStatus() != OrderStatus.READY_FOR_PICKUP) {
            System.out.println("\n[!] Os dados ja foram alterados por uma execucao anterior da demonstracao.");
            System.out.println("    Para reiniciar o ambiente: docker compose down -v && docker compose up --build\n");
            return 2;
        }

        section("1. AUTENTICACAO (JWT RS256 emitido pelo identity-service)");
        step("anonimo", "Login lojista.alfa com senha incorreta", Status.Code.UNAUTHENTICATED,
                () -> conn.login("lojista.alfa", "senha-errada"));
        String[] alfa = new String[1];
        String[] beta = new String[1];
        String[] joao = new String[1];
        String[] maria = new String[1];
        step("lojista.alfa", "Login com credenciais validas", Status.Code.OK, () -> describeToken(alfa[0] = conn.login("lojista.alfa", "Alfa@123")));
        step("lojista.beta", "Login com credenciais validas", Status.Code.OK, () -> describeToken(beta[0] = conn.login("lojista.beta", "Beta@123")));
        step("entregador.joao", "Login com credenciais validas", Status.Code.OK, () -> describeToken(joao[0] = conn.login("entregador.joao", "Joao@123")));
        step("entregador.maria", "Login com credenciais validas", Status.Code.OK, () -> describeToken(maria[0] = conn.login("entregador.maria", "Maria@123")));
        step("lojista.alfa", "WhoAmI (claims extraidas do JWT)", Status.Code.OK, () -> {
            Principal p = conn.identity(alfa[0]).whoAmI(WhoAmIRequest.getDefaultInstance());
            return "sub=" + p.getSubject() + " role=" + p.getRole() + " tenant=" + p.getTenantId();
        });
        step("anonimo", "ListOrders sem token", Status.Code.UNAUTHENTICATED,
                () -> conn.orders(null).listOrders(ListOrdersRequest.getDefaultInstance()).getOrdersCount() + " pedidos");
        step("atacante", "ListOrders com JWT adulterado (role=ADMIN)", Status.Code.UNAUTHENTICATED,
                () -> conn.orders(tamper(alfa[0])).listOrders(ListOrdersRequest.getDefaultInstance()).getOrdersCount() + " pedidos");

        // streams abertos antes das alteracoes para comprovar o filtro ABAC em tempo real
        List<OrderEvent> alfaEvents = new CopyOnWriteArrayList<>();
        List<OrderEvent> betaEvents = new CopyOnWriteArrayList<>();
        List<OrderEvent> joaoEvents = new CopyOnWriteArrayList<>();
        Context.CancellableContext streams = Context.current().withCancellation();
        streams.run(() -> {
            conn.ordersAsync(alfa[0]).watchOrders(WatchOrdersRequest.getDefaultInstance(), collector(alfaEvents));
            conn.ordersAsync(beta[0]).watchOrders(WatchOrdersRequest.getDefaultInstance(), collector(betaEvents));
            conn.ordersAsync(joao[0]).watchOrders(WatchOrdersRequest.getDefaultInstance(), collector(joaoEvents));
        });
        Thread.sleep(500);

        section("2. AUTORIZACAO - isolamento multi-tenant (RBAC no interceptor + ABAC no servico)");
        step("lojista.alfa", "ListOrders (escopo proprio)", Status.Code.OK, () -> {
            List<Order> list = conn.orders(alfa[0]).listOrders(ListOrdersRequest.getDefaultInstance()).getOrdersList();
            require(!list.isEmpty() && list.stream().allMatch(o -> o.getMerchantId().equals("loja-alfa")),
                    "retornou pedido de outro tenant");
            return list.size() + " pedidos, todos de loja-alfa";
        });
        step("lojista.alfa", "ListOrders forjando merchant_id=loja-beta", Status.Code.PERMISSION_DENIED,
                () -> conn.orders(alfa[0]).listOrders(ListOrdersRequest.newBuilder().setMerchantId("loja-beta").build())
                        .getOrdersCount() + " pedidos");
        step("lojista.alfa", "GetOrder ORD-2001 (pedido da loja-beta)", Status.Code.PERMISSION_DENIED,
                () -> conn.orders(alfa[0]).getOrder(GetOrderRequest.newBuilder().setOrderId("ORD-2001").build()).getMerchantId());
        step("lojista.alfa", "ListProducts (escopo proprio)", Status.Code.OK, () -> {
            List<Product> list = conn.catalog(alfa[0]).listProducts(ListProductsRequest.getDefaultInstance()).getProductsList();
            require(!list.isEmpty() && list.stream().allMatch(p -> p.getMerchantId().equals("loja-alfa")),
                    "retornou produto de outro tenant");
            return list.size() + " produtos, todos de loja-alfa";
        });
        step("lojista.alfa", "ListPayouts (repasses proprios)", Status.Code.OK, () -> {
            List<Payout> list = conn.payouts(alfa[0]).listPayouts(ListPayoutsRequest.getDefaultInstance()).getPayoutsList();
            require(!list.isEmpty() && list.stream().allMatch(p -> p.getMerchantId().equals("loja-alfa")),
                    "retornou repasse de outro tenant");
            return list.size() + " repasses, todos de loja-alfa";
        });
        step("admin", "ListPayouts (escopo global)", Status.Code.OK, () -> {
            List<Payout> list = conn.payouts(admin).listPayouts(ListPayoutsRequest.getDefaultInstance()).getPayoutsList();
            return list.size() + " repasses de " + list.stream().map(Payout::getMerchantId).distinct().count() + " tenants";
        });
        step("entregador.joao", "ListPayouts (papel sem permissao)", Status.Code.PERMISSION_DENIED,
                () -> conn.payouts(joao[0]).listPayouts(ListPayoutsRequest.getDefaultInstance()).getPayoutsCount() + " repasses");
        step("entregador.joao", "ListOrders (somente atribuidos a ele)", Status.Code.OK, () -> {
            List<Order> list = conn.orders(joao[0]).listOrders(ListOrdersRequest.getDefaultInstance()).getOrdersList();
            require(!list.isEmpty() && list.stream().allMatch(o -> o.getCourierId().equals("u-joao")),
                    "retornou pedido nao atribuido");
            return list.stream().map(Order::getOrderId).collect(Collectors.joining(","));
        });

        section("3. AUTORIZACAO - alteracao de precos (auditada com valor anterior/novo)");
        step("lojista.alfa", "UpdateProductPrice P-ALFA-1 (+10%)", Status.Code.OK, () -> changePrice(alfa[0], "P-ALFA-1", 1.10));
        step("lojista.alfa", "UpdateProductPrice P-ALFA-1 (+200%, acima do limite ABAC)", Status.Code.PERMISSION_DENIED,
                () -> changePrice(alfa[0], "P-ALFA-1", 3.0));
        step("lojista.alfa", "UpdateProductPrice P-BETA-1 (produto de outro tenant)", Status.Code.PERMISSION_DENIED,
                () -> changePrice(alfa[0], "P-BETA-1", 1.05));
        step("admin", "UpdateProductPrice P-BETA-1 (+200%, ADMIN sem limite)", Status.Code.OK,
                () -> changePrice(admin, "P-BETA-1", 3.0));
        step("entregador.joao", "UpdateProductPrice P-ALFA-1 (papel sem permissao)", Status.Code.PERMISSION_DENIED,
                () -> changePrice(joao[0], "P-ALFA-1", 1.05));

        section("4. AUTORIZACAO - transicoes de status (papel + atributo + maquina de estados)");
        step("entregador.joao", "ORD-1001 READY_FOR_PICKUP -> IN_TRANSIT", Status.Code.OK,
                () -> setStatus(joao[0], "ORD-1001", OrderStatus.IN_TRANSIT));
        step("entregador.maria", "ORD-1001 -> DELIVERED (pedido nao atribuido a ela)", Status.Code.PERMISSION_DENIED,
                () -> setStatus(maria[0], "ORD-1001", OrderStatus.DELIVERED));
        step("entregador.joao", "ORD-1001 -> CONFIRMED (status proibido ao entregador)", Status.Code.PERMISSION_DENIED,
                () -> setStatus(joao[0], "ORD-1001", OrderStatus.CONFIRMED));
        step("entregador.joao", "ORD-1001 IN_TRANSIT -> DELIVERED", Status.Code.OK,
                () -> setStatus(joao[0], "ORD-1001", OrderStatus.DELIVERED));
        step("lojista.alfa", "ORD-1002 CREATED -> CONFIRMED", Status.Code.OK,
                () -> setStatus(alfa[0], "ORD-1002", OrderStatus.CONFIRMED));
        step("lojista.alfa", "ORD-1002 -> DELIVERED (status proibido ao lojista)", Status.Code.PERMISSION_DENIED,
                () -> setStatus(alfa[0], "ORD-1002", OrderStatus.DELIVERED));
        step("lojista.beta", "ORD-1002 -> CANCELED (pedido de outro tenant)", Status.Code.PERMISSION_DENIED,
                () -> setStatus(beta[0], "ORD-1002", OrderStatus.CANCELED));
        step("admin", "ORD-1001 DELIVERED -> CANCELED (transicao invalida)", Status.Code.FAILED_PRECONDITION,
                () -> setStatus(admin, "ORD-1001", OrderStatus.CANCELED));
        step("admin", "ORD-2002 CONFIRMED -> CANCELED", Status.Code.OK,
                () -> setStatus(admin, "ORD-2002", OrderStatus.CANCELED));

        Thread.sleep(1500);
        step("lojista.alfa", "WatchOrders (server streaming filtrado por tenant)", Status.Code.OK,
                () -> checkStream(alfaEvents, o -> o.getMerchantId().equals("loja-alfa"), 3));
        step("lojista.beta", "WatchOrders (server streaming filtrado por tenant)", Status.Code.OK,
                () -> checkStream(betaEvents, o -> o.getMerchantId().equals("loja-beta"), 1));
        step("entregador.joao", "WatchOrders (somente pedidos atribuidos)", Status.Code.OK,
                () -> checkStream(joaoEvents, o -> o.getCourierId().equals("u-joao"), 3));
        streams.cancel(null);

        section("5. AUDITORIA (mTLS + hash chain SHA-256 + relogio de Lamport)");
        step("cliente sem certificado", "AuditService.Query sem certificado cliente (mTLS)", Status.Code.UNAVAILABLE,
                () -> drain(conn.auditWithoutClientCertificate(admin).query(AuditQuery.newBuilder().setLimit(1).build())) + " registros");
        step("cert marketplace-client", "AuditService.Append (certificado nao autorizado a escrever)", Status.Code.PERMISSION_DENIED,
                () -> "seq=" + conn.audit(null).append(AuditEvent.newBuilder().setEventId(UUID.randomUUID().toString())
                        .setEventType(EventType.ACCESS_ATTEMPT).setSubject("forjado").build()).getSequence());
        step("lojista.alfa", "AuditService.Query (somente ADMIN)", Status.Code.PERMISSION_DENIED,
                () -> drain(conn.audit(alfa[0]).query(AuditQuery.newBuilder().setLimit(5).build())) + " registros");
        step("admin", "AuditService.Query PRICE_CHANGE (server streaming)", Status.Code.OK, () -> {
            int n = drain(conn.audit(admin).query(AuditQuery.newBuilder().setEventType(EventType.PRICE_CHANGE).setLimit(1000).build()));
            require(n >= 2, "eventos de alteracao de preco ausentes");
            return n + " alteracoes de preco registradas";
        });
        step("admin", "AuditService.VerifyChain (integridade da trilha)", Status.Code.OK, () -> {
            VerifyChainResponse r = conn.audit(admin).verifyChain(VerifyChainRequest.getDefaultInstance());
            require(r.getValid(), "cadeia invalida em seq=" + r.getFirstInvalidSequence() + ": " + r.getMessage());
            return r.getRecordsChecked() + " registros integros, head=" + r.getHeadHash().substring(0, 16) + "...";
        });

        printResults();
        printAuditTail(admin);
        long failures = results.stream().filter(r -> !r.ok()).count();
        banner(failures == 0
                ? "RESULTADO: " + results.size() + "/" + results.size() + " cenarios com o comportamento esperado"
                : "RESULTADO: " + failures + " cenario(s) divergente(s) de " + results.size());
        return failures == 0 ? 0 : 1;
    }

    // Utilitarios

    private String waitForLogin(String user, String password) throws InterruptedException {
        for (int attempt = 1; ; attempt++) {
            try {
                return conn.login(user, password);
            } catch (StatusRuntimeException e) {
                if (attempt >= 30) {
                    throw e;
                }
                System.out.println("aguardando servicos ficarem prontos (" + e.getStatus().getCode() + ")...");
                Thread.sleep(2000);
            }
        }
    }

    private void step(String actor, String action, Status.Code expected, Callable<String> body) {
        String actual;
        String detail;
        try {
            detail = body.call();
            actual = Status.Code.OK.name();
        } catch (StatusRuntimeException e) {
            actual = e.getStatus().getCode().name();
            detail = e.getStatus().getDescription() == null ? "" : e.getStatus().getDescription();
        } catch (Exception e) {
            actual = "VERIFICACAO_FALHOU";
            detail = e.getMessage();
        }
        Result r = new Result(results.size() + 1, actor, action, expected.name(), actual, detail);
        results.add(r);
        System.out.printf("%s %02d %-18s %-55s -> %s%n", r.ok() ? "[OK]  " : "[FALHA]", r.n(), actor, action, actual);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private String changePrice(String token, String productId, double factor) {
        Product current = conn.catalog(conn.login("admin", "Admin@123")).listProducts(ListProductsRequest.getDefaultInstance())
                .getProductsList().stream().filter(p -> p.getProductId().equals(productId)).findFirst().orElseThrow();
        long newPrice = Math.round(current.getPriceCents() * factor);
        Product updated = conn.catalog(token).updateProductPrice(UpdateProductPriceRequest.newBuilder()
                .setProductId(productId).setNewPriceCents(newPrice).setExpectedVersion(current.getVersion())
                .setReason("demonstracao SA3").build());
        return current.getPriceCents() + " -> " + updated.getPriceCents() + " centavos (versao " + updated.getVersion() + ")";
    }

    private String setStatus(String token, String orderId, OrderStatus status) {
        Order o = conn.orders(token).updateOrderStatus(UpdateOrderStatusRequest.newBuilder()
                .setOrderId(orderId).setNewStatus(status).setReason("demonstracao SA3").build());
        return o.getOrderId() + " agora " + o.getStatus();
    }

    private static String checkStream(List<OrderEvent> events, java.util.function.Predicate<Order> visible, int min) {
        require(events.stream().allMatch(e -> visible.test(e.getOrder())), "stream entregou evento de outro escopo");
        require(events.size() >= min, "esperava ao menos " + min + " eventos, recebeu " + events.size());
        return events.stream().map(e -> e.getOrder().getOrderId() + ":" + e.getOrder().getStatus())
                .collect(Collectors.joining(", "));
    }

    private static StreamObserver<OrderEvent> collector(List<OrderEvent> sink) {
        return new StreamObserver<>() {
            @Override
            public void onNext(OrderEvent value) {
                sink.add(value);
            }

            @Override
            public void onError(Throwable t) {
                // cancelamento ao final da demonstracao
            }

            @Override
            public void onCompleted() {
            }
        };
    }

    private static int drain(Iterator<AuditRecord> it) {
        int n = 0;
        while (it.hasNext()) {
            it.next();
            n++;
        }
        return n;
    }

    /** Troca a claim role do payload mantendo a assinatura original: deve ser rejeitado. */
    private static String tamper(String jwt) {
        String[] parts = jwt.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                .replace("\"MERCHANT\"", "\"ADMIN\"");
        return parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
    }

    private static String describeToken(String jwt) {
        String payload = new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
        return "JWT " + jwt.length() + " bytes " + payload;
    }

    private void printResults() {
        section("RESUMO DOS CENARIOS");
        System.out.printf("%-3s %-18s %-55s %-19s %-19s %s%n", "#", "ATOR", "OPERACAO", "ESPERADO", "OBTIDO", "OK");
        for (Result r : results) {
            System.out.printf("%-3d %-18s %-55s %-19s %-19s %s%n", r.n(), r.actor(), truncate(r.action(), 55),
                    r.expected(), r.actual(), r.ok() ? "sim" : "NAO");
        }
        System.out.println();
        System.out.println("Detalhes:");
        for (Result r : results) {
            System.out.printf("  %02d %s%n", r.n(), truncate(r.detail(), 160));
        }
    }

    private void printAuditTail(String admin) {
        section("ULTIMOS 25 REGISTROS DA TRILHA DE AUDITORIA");
        List<AuditRecord> all = new ArrayList<>();
        conn.audit(admin).query(AuditQuery.newBuilder().setLimit(1000).build()).forEachRemaining(all::add);
        List<AuditRecord> tail = all.subList(Math.max(0, all.size() - 25), all.size());
        System.out.printf("%-5s %-6s %-24s %-14s %-44s %-8s %-18s %s%n",
                "SEQ", "LAMP", "QUANDO (UTC)", "SUJEITO", "OPERACAO", "RESULT", "STATUS", "MOTIVO");
        for (AuditRecord r : tail) {
            AuditEvent e = r.getEvent();
            System.out.printf("%-5d %-6d %-24s %-14s %-44s %-8s %-18s %s%n", r.getSequence(), r.getAuditLamportTs(),
                    java.time.Instant.ofEpochMilli(e.getPhysicalTsEpochMs()), truncate(e.getSubject(), 14),
                    truncate(shortOp(e.getOperation()), 44), e.getOutcome(), e.getStatusCode(), truncate(e.getReason(), 70));
        }
    }

    private static String shortOp(String op) {
        int i = op.indexOf(".v1.");
        return i >= 0 ? op.substring(i + 4) : op;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private static void section(String title) {
        System.out.println();
        System.out.println("== " + title);
    }

    private static void banner(String text) {
        String line = "=".repeat(Math.max(60, text.length() + 4));
        System.out.println(line);
        System.out.println("  " + text);
        System.out.println(line);
    }
}
