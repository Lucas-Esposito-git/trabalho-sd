package br.senai.fatesg.sa3.audit;

import br.senai.fatesg.sa3.common.audit.AuditSink;
import br.senai.fatesg.sa3.common.audit.AuditUnavailableException;
import br.senai.fatesg.sa3.common.clock.LamportClock;
import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.SQLException;

/** Permite ao proprio audit-service auditar os acessos que recebe ("quem audita o auditor"). */
public final class LocalAuditSink implements AuditSink {

    private static final Logger log = LoggerFactory.getLogger(LocalAuditSink.class);

    private final AuditStore store;
    private final LamportClock clock;
    private final String selfName;

    public LocalAuditSink(AuditStore store, LamportClock clock, String selfName) {
        this.store = store;
        this.clock = clock;
        this.selfName = selfName;
    }

    @Override
    public void appendRequired(AuditEvent event) throws AuditUnavailableException {
        try {
            store.append(event, selfName, clock.update(event.getLamportTs()));
        } catch (SQLException e) {
            throw new AuditUnavailableException("falha ao gravar auditoria local", e);
        }
    }

    @Override
    public void appendOrSpool(AuditEvent event) {
        try {
            appendRequired(event);
        } catch (AuditUnavailableException e) {
            log.error("Evento de auditoria local nao gravado: {}", event, e);
        }
    }
}
