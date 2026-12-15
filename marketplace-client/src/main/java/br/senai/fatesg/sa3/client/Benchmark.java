package br.senai.fatesg.sa3.client;

import br.senai.fatesg.sa3.proto.marketplace.ListOrdersRequest;
import br.senai.fatesg.sa3.proto.marketplace.ListProductsRequest;
import br.senai.fatesg.sa3.proto.marketplace.Product;
import br.senai.fatesg.sa3.proto.marketplace.UpdateProductPriceRequest;
import io.grpc.StatusRuntimeException;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Medicao de latencia/vazao para a analise critica do artigo. Compara o custo de cada camada:
 * <ol>
 *   <li>chamada rejeitada sem token (TLS + AuditInterceptor + autenticacao);</li>
 *   <li>leitura autorizada (+ validacao JWT, RBAC, ABAC e consulta SQL com filtro de tenant);</li>
 *   <li>escrita autorizada (+ transacao e auditoria sincrona fail-closed com hash chain);</li>
 *   <li>login (BCrypt custo 10 + assinatura RS256).</li>
 * </ol>
 */
final class Benchmark {

    private final Sa3Connections conn;

    Benchmark(Sa3Connections conn) {
        this.conn = conn;
    }

    int run(int iterations, int threads) throws Exception {
        String alfa = conn.login("lojista.alfa", "Alfa@123");
        System.out.printf("Benchmark: %d iteracoes por cenario (apos aquecimento), %d threads no teste de vazao%n%n",
                iterations, threads);
        header();

        measure("Rejeitada sem token (UNAUTHENTICATED)", iterations, () -> {
            try {
                conn.catalog(null).listProducts(ListProductsRequest.getDefaultInstance());
            } catch (StatusRuntimeException expected) {
                // esperado
            }
        });
        measure("ListProducts autorizada (JWT+RBAC+ABAC+SQL)", iterations,
                () -> conn.catalog(alfa).listProducts(ListProductsRequest.getDefaultInstance()));
        measure("ListOrders autorizada (JWT+RBAC+ABAC+SQL)", iterations,
                () -> conn.orders(alfa).listOrders(ListOrdersRequest.getDefaultInstance()));

        Product p = conn.catalog(alfa).listProducts(ListProductsRequest.getDefaultInstance()).getProducts(0);
        long base = p.getPriceCents();
        long[] counter = {0};
        measure("UpdateProductPrice (tx + auditoria sincrona)", Math.max(50, iterations / 4), () -> {
            long price = (counter[0]++ % 2 == 0) ? base + 100 : base;
            conn.catalog(alfa).updateProductPrice(UpdateProductPriceRequest.newBuilder()
                    .setProductId(p.getProductId()).setNewPriceCents(price).setReason("benchmark").build());
        });
        measure("Login (BCrypt + assinatura RS256)", Math.max(20, iterations / 20),
                () -> conn.login("lojista.alfa", "Alfa@123"));

        throughput(alfa, iterations, threads);
        return 0;
    }

    private static void header() {
        System.out.printf("%-46s %8s %8s %8s %8s %8s%n", "CENARIO", "N", "MEDIA", "P50", "P95", "P99");
        System.out.printf("%-46s %8s %8s %8s %8s %8s%n", "", "", "(ms)", "(ms)", "(ms)", "(ms)");
    }

    private static void measure(String name, int n, Runnable op) {
        for (int i = 0; i < Math.min(100, n); i++) {
            op.run(); // aquecimento (JIT, pool de conexoes, sessao TLS)
        }
        double[] ms = new double[n];
        for (int i = 0; i < n; i++) {
            long t0 = System.nanoTime();
            op.run();
            ms[i] = (System.nanoTime() - t0) / 1e6;
        }
        Arrays.sort(ms);
        double mean = Arrays.stream(ms).average().orElse(0);
        System.out.printf(Locale.ROOT, "%-46s %8d %8.2f %8.2f %8.2f %8.2f%n", name, n, mean,
                pct(ms, 50), pct(ms, 95), pct(ms, 99));
    }

    private void throughput(String token, int iterations, int threads) throws Exception {
        int perThread = Math.max(100, iterations / threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        long t0 = System.nanoTime();
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            futures.add(pool.submit(() -> {
                for (int i = 0; i < perThread; i++) {
                    conn.orders(token).listOrders(ListOrdersRequest.getDefaultInstance());
                }
            }));
        }
        for (Future<?> f : futures) {
            f.get();
        }
        double seconds = (System.nanoTime() - t0) / 1e9;
        pool.shutdown();
        int total = perThread * threads;
        System.out.printf(Locale.ROOT, "%nVazao ListOrders com %d threads: %d chamadas em %.2f s = %.0f chamadas/s%n",
                threads, total, seconds, total / seconds);
    }

    private static double pct(double[] sorted, int p) {
        int idx = (int) Math.ceil(p / 100.0 * sorted.length) - 1;
        return sorted[Math.max(0, Math.min(idx, sorted.length - 1))];
    }
}
