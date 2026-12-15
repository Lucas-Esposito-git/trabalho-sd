package br.senai.fatesg.sa3.common.audit;

import br.senai.fatesg.sa3.proto.audit.AppendBatchAck;
import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.AuditServiceGrpc;
import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Publica eventos no audit-service via gRPC sobre mTLS.
 *
 * <p><b>Resiliencia (padrao Outbox):</b> eventos de acesso que nao puderem ser entregues sao gravados em
 * disco (um arquivo por evento, nomeado pelo UUID) e reenviados periodicamente com o RPC client-streaming
 * {@code AppendBatch}. Como o audit-service deduplica por {@code event_id}, o reenvio e idempotente
 * (entrega "pelo menos uma vez" + deduplicacao = efeito "exatamente uma vez" na trilha).</p>
 */
public final class GrpcAuditPublisher implements AuditSink, AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(GrpcAuditPublisher.class);

    private final AuditServiceGrpc.AuditServiceBlockingStub blocking;
    private final AuditServiceGrpc.AuditServiceStub async;
    private final Path outboxDir;
    private final long deadlineMillis;
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "audit-outbox-flusher");
        t.setDaemon(true);
        return t;
    });

    public GrpcAuditPublisher(ManagedChannel channel, Path outboxDir, long deadlineMillis) throws IOException {
        this.blocking = AuditServiceGrpc.newBlockingStub(channel);
        this.async = AuditServiceGrpc.newStub(channel);
        this.outboxDir = outboxDir;
        this.deadlineMillis = deadlineMillis;
        Files.createDirectories(outboxDir);
        scheduler.scheduleWithFixedDelay(this::flushOutboxSafely, 5, 5, TimeUnit.SECONDS);
    }

    @Override
    public void appendRequired(AuditEvent event) throws AuditUnavailableException {
        try {
            blocking.withDeadlineAfter(deadlineMillis, TimeUnit.MILLISECONDS).append(event);
        } catch (StatusRuntimeException e) {
            throw new AuditUnavailableException("audit-service nao confirmou o evento: " + e.getStatus(), e);
        }
    }

    @Override
    public void appendOrSpool(AuditEvent event) {
        try {
            appendRequired(event);
        } catch (AuditUnavailableException e) {
            spool(event);
        }
    }

    private void spool(AuditEvent event) {
        Path target = outboxDir.resolve(event.getEventId() + ".pb");
        Path tmp = outboxDir.resolve(event.getEventId() + ".tmp");
        try (OutputStream out = Files.newOutputStream(tmp)) {
            event.writeTo(out);
        } catch (IOException io) {
            log.error("FALHA CRITICA: evento de auditoria {} nao pode ser retido na outbox", event.getEventId(), io);
            return;
        }
        try {
            Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
            log.warn("audit-service indisponivel; evento {} retido na outbox", event.getEventId());
        } catch (IOException io) {
            log.error("Falha ao mover evento para a outbox", io);
        }
    }

    private void flushOutboxSafely() {
        try {
            flushOutbox();
        } catch (Exception e) {
            log.warn("Reenvio da outbox falhou, nova tentativa em 5s: {}", e.getMessage());
        }
    }

    /** Reenvia os eventos retidos usando client streaming. Retorna a quantidade confirmada. */
    public int flushOutbox() throws IOException, InterruptedException {
        List<Path> pending = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(outboxDir, "*.pb")) {
            ds.forEach(pending::add);
        }
        if (pending.isEmpty()) {
            return 0;
        }
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<Throwable> error = new AtomicReference<>();
        AtomicReference<AppendBatchAck> ack = new AtomicReference<>();
        StreamObserver<AuditEvent> requests = async.withDeadlineAfter(30, TimeUnit.SECONDS)
                .appendBatch(new StreamObserver<>() {
                    @Override
                    public void onNext(AppendBatchAck value) {
                        ack.set(value);
                    }

                    @Override
                    public void onError(Throwable t) {
                        error.set(t);
                        done.countDown();
                    }

                    @Override
                    public void onCompleted() {
                        done.countDown();
                    }
                });
        for (Path p : pending) {
            try (InputStream in = Files.newInputStream(p)) {
                requests.onNext(AuditEvent.parseFrom(in));
            }
        }
        requests.onCompleted();
        if (!done.await(35, TimeUnit.SECONDS) || error.get() != null) {
            throw new IOException("AppendBatch nao confirmado", error.get());
        }
        for (Path p : pending) {
            Files.deleteIfExists(p);
        }
        log.info("Outbox reenviada: {} evento(s) confirmados ({} duplicados)", pending.size(),
                ack.get() == null ? 0 : ack.get().getDuplicates());
        return pending.size();
    }

    @Override
    public void close() {
        scheduler.shutdownNow();
    }
}
