package com.tdsi.softhsm.auth;

/**
 * Échec d'authentification ou d'opération sur les comptes.
 */
public class AuthenticationException extends Exception {

    /** Motif de l'échec, utile pour l'affichage et les tests. */
    public enum Reason {
        INVALID_CREDENTIALS,
        ACCOUNT_LOCKED,
        ACCOUNT_DISABLED,
        SESSION_EXPIRED,
        NOT_AUTHORIZED,
        INVALID_INPUT
    }

    private final Reason reason;

    public AuthenticationException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}
