package br.senai.fatesg.sa3.common.security;

/** Token ausente, malformado, expirado, com assinatura invalida ou com claims inconsistentes. */
public class InvalidTokenException extends Exception {

    public InvalidTokenException(String message) {
        super(message);
    }

    public InvalidTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
