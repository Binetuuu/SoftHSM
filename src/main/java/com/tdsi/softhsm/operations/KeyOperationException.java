package com.tdsi.softhsm.operations;

/**
 * Refus ou échec d'une opération cryptographique (Module 6).
 */
public class KeyOperationException extends Exception {

    public enum Reason {
        /** Session expirée ou fermée */
        SESSION_INVALID,
        /** Rôle insuffisant (RBAC) */
        ACCESS_DENIED,
        /** Clé ou métadonnées introuvables */
        KEY_NOT_FOUND,
        /** Statut ou date d'expiration interdisant l'usage */
        KEY_NOT_USABLE,
        /** Changement de statut interdit (ex. réactiver une clé compromise) */
        INVALID_TRANSITION,
        /** Usage non autorisé pour cette clé (ex. signer avec X25519) */
        USAGE_NOT_ALLOWED,
        /** Opération impossible avec cet algorithme */
        UNSUPPORTED,
        /** Mot de passe de la clé incorrect */
        WRONG_KEY_PASSWORD,
        /** Données invalides, falsifiées ou trop longues */
        INVALID_DATA
    }

    private final Reason reason;

    public KeyOperationException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public KeyOperationException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}
