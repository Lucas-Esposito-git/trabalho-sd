package br.senai.fatesg.sa3.marketplace.policy;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;

/** Resultado de uma avaliacao de politica ABAC, com motivo legivel (gravado na trilha de auditoria). */
public record Decision(boolean allowed, String reason, Status.Code denyCode) {

    public static Decision allow(String reason) {
        return new Decision(true, reason, Status.Code.OK);
    }

    public static Decision deny(String reason) {
        return new Decision(false, reason, Status.Code.PERMISSION_DENIED);
    }

    public static Decision invalidState(String reason) {
        return new Decision(false, reason, Status.Code.FAILED_PRECONDITION);
    }

    public StatusRuntimeException toException() {
        return Status.fromCode(denyCode).withDescription(reason).asRuntimeException();
    }
}
