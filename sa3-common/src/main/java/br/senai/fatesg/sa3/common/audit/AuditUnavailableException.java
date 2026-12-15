package br.senai.fatesg.sa3.common.audit;

/** O servico de auditoria nao confirmou a gravacao do evento. */
public class AuditUnavailableException extends Exception {

    public AuditUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
