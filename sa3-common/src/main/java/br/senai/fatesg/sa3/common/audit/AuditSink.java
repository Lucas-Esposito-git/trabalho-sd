package br.senai.fatesg.sa3.common.audit;

import br.senai.fatesg.sa3.proto.audit.AuditEvent;

/**
 * Destino dos eventos de auditoria. Implementacoes: {@link GrpcAuditPublisher} (servicos remotos via mTLS)
 * e o armazenamento local do proprio audit-service.
 */
public interface AuditSink {

    /**
     * Grava o evento de forma sincrona e duravel. Lanca {@link AuditUnavailableException} se nao for possivel
     * confirmar a gravacao: o chamador deve abortar a operacao (politica <i>fail-closed</i>).
     */
    void appendRequired(AuditEvent event) throws AuditUnavailableException;

    /**
     * Tenta gravar de forma sincrona; se o servico de auditoria estiver indisponivel, o evento e retido
     * em armazenamento local (outbox) e reenviado depois. Nunca perde o evento silenciosamente.
     */
    void appendOrSpool(AuditEvent event);
}
