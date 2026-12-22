package com.tdsi.softhsm.operations;

import com.tdsi.softhsm.model.enums.KeyOperation;

import java.util.Base64;

/**
 * Résultat d'une opération cryptographique : données produites,
 * mécanisme utilisé et temps d'exécution.
 */
public class OperationResult {

    private final KeyOperation operation;
    private final String keyId;
    private final String mechanism;
    private final byte[] output;
    private final Boolean signatureValid;
    private final long durationMicros;
    private final String warning;

    OperationResult(KeyOperation operation, String keyId, String mechanism,
                    byte[] output, Boolean signatureValid, long durationMicros) {
        this(operation, keyId, mechanism, output, signatureValid, durationMicros, null);
    }

    OperationResult(KeyOperation operation, String keyId, String mechanism,
                    byte[] output, Boolean signatureValid, long durationMicros, String warning) {
        this.warning = warning;
        this.operation = operation;
        this.keyId = keyId;
        this.mechanism = mechanism;
        this.output = output;
        this.signatureValid = signatureValid;
        this.durationMicros = durationMicros;
    }

    public KeyOperation getOperation() { return operation; }
    public String getKeyId() { return keyId; }

    /** Mécanisme exact, ex. « AES-256/GCM (IV 96 bits, tag 128 bits) ». */
    public String getMechanism() { return mechanism; }

    /** Données produites (chiffré, clair, signature ou secret dérivé) ; null pour une vérification. */
    public byte[] getOutput() { return output != null ? output.clone() : null; }

    public String getOutputBase64() {
        return output != null ? Base64.getEncoder().encodeToString(output) : null;
    }

    /** Pour une vérification : la signature est-elle valide ? */
    public boolean isSignatureValid() { return Boolean.TRUE.equals(signatureValid); }

    public long getDurationMicros() { return durationMicros; }

    public double getDurationMillis() { return durationMicros / 1000.0; }

    /** Avertissement éventuel (ex. clé expirée utilisée pour d'anciennes données), ou null. */
    public String getWarning() { return warning; }
}
