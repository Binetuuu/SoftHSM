package com.tdsi.softhsm.security;

import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * Hachage des mots de passe des comptes utilisateurs.
 *
 * Le mot de passe n'est jamais enregistré : on conserve seulement son
 * empreinte PBKDF2-HMAC-SHA256 calculée avec un sel aléatoire de 32 octets.
 *
 * Format stocké (une seule chaîne) :
 *   pbkdf2-sha256$&lt;itérations&gt;$&lt;sel Base64&gt;$&lt;empreinte Base64&gt;
 *
 * Le nombre d'itérations est inscrit dans la chaîne : on pourra l'augmenter
 * plus tard sans invalider les anciens comptes.
 */
public class PasswordHasher {

    private static final String SCHEME = "pbkdf2-sha256";
    private static final int KEY_LENGTH = 256;

    private final KeyDerivationService derivationService;
    private final int iterations;

    /** Paramètres par défaut : 210 000 itérations (recommandation OWASP). */
    public PasswordHasher() {
        this(210_000);
    }

    public PasswordHasher(int iterations) {
        this.iterations = iterations;
        this.derivationService = new KeyDerivationService(iterations, KEY_LENGTH);
    }

    /**
     * Calcule l'empreinte d'un mot de passe avec un nouveau sel aléatoire.
     */
    public String hash(char[] password) {
        Objects.requireNonNull(password, "Le mot de passe ne peut pas être null");
        byte[] salt = derivationService.generateSalt();
        byte[] digest = null;
        try {
            digest = derivationService.deriveKey(password, salt);
            Base64.Encoder b64 = Base64.getEncoder();
            return SCHEME + "$" + iterations + "$" + b64.encodeToString(salt)
                + "$" + b64.encodeToString(digest);
        } catch (KeyDerivationException e) {
            throw new IllegalStateException("Échec du hachage du mot de passe", e);
        } finally {
            if (digest != null) {
                Arrays.fill(digest, (byte) 0);
            }
        }
    }

    /**
     * Vérifie un mot de passe contre une empreinte stockée.
     * La comparaison est faite en temps constant (MessageDigest.isEqual).
     */
    public boolean verify(char[] password, String stored) {
        if (password == null || password.length == 0 || stored == null) {
            return false;
        }
        String[] parts = stored.split("\\$");
        if (parts.length != 4 || !SCHEME.equals(parts[0])) {
            return false;
        }
        try {
            int storedIterations = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expected = Base64.getDecoder().decode(parts[3]);
            KeyDerivationService kds = storedIterations == iterations
                ? derivationService
                : new KeyDerivationService(storedIterations, KEY_LENGTH);
            return kds.verifyPassword(password, expected, salt);
        } catch (IllegalArgumentException | KeyDerivationException e) {
            return false;
        }
    }

    public int getIterations() {
        return iterations;
    }
}
