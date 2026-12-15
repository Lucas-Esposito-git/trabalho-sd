package br.senai.fatesg.sa3.audit;

import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.common.grpc.Rpc;
import br.senai.fatesg.sa3.common.grpc.Sa3Context;
import br.senai.fatesg.sa3.proto.audit.AppendAck;
import br.senai.fatesg.sa3.proto.audit.AppendBatchAck;
import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.AuditQuery;
import br.senai.fatesg.sa3.proto.audit.AuditRecord;
import br.senai.fatesg.sa3.proto.audit.AuditServiceGrpc;
import br.senai.fatesg.sa3.proto.audit.EventType;
import br.senai.fatesg.sa3.proto.audit.VerifyChainRequest;
import br.senai.fatesg.sa3.proto.audit.VerifyChainResponse;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.UUID;

/** Implementacao gRPC do servico de auditoria (unario, client streaming e server streaming). */
public final class AuditServiceImpl extends AuditServiceGrpc.AuditServiceImplBase {

    private static final Logger log = LoggerFactory.getLogger(AuditServiceImpl.class);

    private final AuditStore store;
    private final LamportClock clock;

    public AuditServiceImpl(AuditStore store, LamportClock clock) {
        this.store = store;
        this.clock = clock;
    }

    @Override
    public void append(AuditEvent request, StreamObserver<AppendAck> responseObserver) {
        String emitter = Sa3Context.audit().peerCommonName();
        Rpc.unary(responseObserver, () -> {
            AuditStore.AppendResult r = store.append(validate(request), emitter, clock.update(request.getLamportTs()));
            return AppendAck.newBuilder().setSequence(r.sequence()).setHash(r.hash())
                    .setAuditLamportTs(r.auditLamport()).setDuplicate(r.duplicate()).build();
        });
    }

    @Override
    public StreamObserver<AuditEvent> appendBatch(StreamObserver<AppendBatchAck> responseObserver) {
        String emitter = Sa3Context.audit().peerCommonName();
        return new StreamObserver<>() {
            int received;
            int stored;
            int duplicates;
            long lastSequence;
            boolean failed;

            @Override
            public void onNext(AuditEvent event) {
                if (failed) {
                    return;
                }
                received++;
                try {
                    AuditStore.AppendResult r = store.append(validate(event), emitter, clock.update(event.getLamportTs()));
                    if (r.duplicate()) {
                        duplicates++;
                    } else {
                        stored++;
                    }
                    lastSequence = r.sequence();
                } catch (Exception e) {
                    failed = true;
                    log.error("Falha no AppendBatch", e);
                    responseObserver.onError(Status.INTERNAL.withDescription("falha ao gravar lote").asRuntimeException());
                }
            }

            @Override
            public void onError(Throwable t) {
                log.warn("AppendBatch interrompido pelo cliente: {}", t.getMessage());
            }

            @Override
            public void onCompleted() {
                if (failed) {
                    return;
                }
                responseObserver.onNext(AppendBatchAck.newBuilder().setReceived(received).setStored(stored)
                        .setDuplicates(duplicates).setLastSequence(lastSequence).build());
                responseObserver.onCompleted();
            }
        };
    }

    @Override
    public void query(AuditQuery request, StreamObserver<AuditRecord> responseObserver) {
        Sa3Context.audit().resource("audit:query");
        try {
            store.query(request, responseObserver::onNext);
            responseObserver.onCompleted();
        } catch (Exception e) {
            log.error("Falha na consulta de auditoria", e);
            responseObserver.onError(Status.INTERNAL.withDescription("falha na consulta").asRuntimeException());
        }
    }

    @Override
    public void verifyChain(VerifyChainRequest request, StreamObserver<VerifyChainResponse> responseObserver) {
        Sa3Context.audit().resource("audit:chain");
        Rpc.unary(responseObserver, store::verifyChain);
    }

    private static AuditEvent validate(AuditEvent e) {
        try {
            UUID.fromString(e.getEventId());
        } catch (IllegalArgumentException ex) {
            throw Rpc.invalid("event_id deve ser um UUID");
        }
        if (e.getEventType() == EventType.EVENT_TYPE_UNSPECIFIED || e.getEventType() == EventType.UNRECOGNIZED) {
            throw Rpc.invalid("event_type obrigatorio");
        }
        return e;
    }
}
