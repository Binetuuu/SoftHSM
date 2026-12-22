package com.tdsi.softhsm.operations;

import com.tdsi.softhsm.auth.AuthenticationException;
import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.model.AccessContext;
import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyOperation;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.KeyUsage;
import com.tdsi.softhsm.operations.KeyOperationException.Reason;
import com.tdsi.softhsm.security.AccessDeniedException;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.SecureKeyStorage;
import com.tdsi.softhsm.storage.SecureKeyStorage.KeyMetadata;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Objects;

/**
 * Utilisation des clés stockées (Module 6).
 *
 * Avant toute opération, le service vérifie dans l'ordre :
 *   1. la session de l'utilisateur (non expirée) ;
 *   2. son rôle (RBAC) — la décision est journalisée ;
 *   3. l'existence de la clé et de ses métadonnées ;
 *   4. son statut et sa date d'expiration ;
 *   5. que l'usage demandé est autorisé pour cette clé.
 *
 * Mécanismes utilisés :
 *   - AES          : AES/GCM, IV aléatoire de 96 bits, tag de 128 bits
 *   - ChaCha20     : ChaCha20-Poly1305, nonce aléatoire de 96 bits
 *   - RSA          : chiffrement RSA-OAEP (SHA-256), signature RSA-PSS (SHA-256)
 *   - ECC          : signature ECDSA (SHA-256/384/512 selon la courbe), échange ECDH
 *   - Ed25519      : signature EdDSA
 *   - X25519       : échange de clés
 *
 * Le chiffré produit contient l'IV/nonce en tête : [IV (12 octets) | chiffré | tag].
 * Le secret partagé brut n'est jamais renvoyé : on renvoie SHA-256(secret),
 * utilisable comme clé AES-256.
 *
 * Le journal d'audit contient l'opération, la clé, le mécanisme, le résultat
 * et la durée — jamais les données, les clés ni les mots de passe.
 */
public class KeyOperationService {

    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int OAEP_SHA256_OVERHEAD = 2 * 32 + 2;

    private final SecureKeyStorage storage;
    private final KeyAccessControl accessControl;
    private final AuthenticationService authService;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public KeyOperationService(SecureKeyStorage storage, KeyAccessControl accessControl,
                               AuthenticationService authService) {
        this(storage, accessControl, authService, Clock.systemDefaultZone());
    }

    public KeyOperationService(SecureKeyStorage storage, KeyAccessControl accessControl,
                               AuthenticationService authService, Clock clock) {
        this.storage = Objects.requireNonNull(storage);
        this.accessControl = Objects.requireNonNull(accessControl);
        this.authService = Objects.requireNonNull(authService);
        this.clock = Objects.requireNonNull(clock);
    }

    // ==================================================================
    // Chiffrement / déchiffrement
    // ==================================================================

    /**
     * Chiffre des données. Pour RSA, seule la clé publique est utilisée :
     * le mot de passe de la clé n'est pas nécessaire (keyPassword peut être null).
     */
    public OperationResult encrypt(Session session, String keyId, char[] keyPassword, byte[] plaintext)
            throws KeyOperationException {
        KeyMetadata meta = authorize(session, keyId, KeyOperation.ENCRYPT, KeyUsage.ENCRYPTION);
        Objects.requireNonNull(plaintext, "Les données sont obligatoires");
        Algorithm algo = algorithmOf(meta);
        long start = System.nanoTime();
        try {
            byte[] out;
            String mechanism;
            switch (family(algo)) {
                case AES -> {
                    out = aeadEncrypt("AES/GCM/NoPadding", secret(session, meta, keyPassword, "AES"),
                                      plaintext, true);
                    mechanism = algo.getDisplayName() + "/GCM (IV 96 bits, tag 128 bits)";
                }
                case CHACHA -> {
                    out = aeadEncrypt("ChaCha20-Poly1305", secret(session, meta, keyPassword, "ChaCha20"),
                                      plaintext, false);
                    mechanism = "ChaCha20-Poly1305 (nonce 96 bits, tag 128 bits)";
                }
                case RSA -> {
                    PublicKey pub = publicKey(meta);
                    int max = ((RSAKey) pub).getModulus().bitLength() / 8 - OAEP_SHA256_OVERHEAD;
                    if (plaintext.length > max) {
                        throw new KeyOperationException(Reason.INVALID_DATA,
                            "RSA-OAEP ne chiffre que " + max + " octets au plus avec cette clé ("
                            + plaintext.length + " fournis). Pour des données plus longues, "
                            + "chiffrez-les avec une clé AES.");
                    }
                    Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
                    c.init(Cipher.ENCRYPT_MODE, pub, oaepSpec());
                    out = c.doFinal(plaintext);
                    mechanism = "RSA-OAEP (SHA-256, MGF1-SHA-256), clé publique";
                }
                default -> throw unsupported(algo, "le chiffrement",
                    "ECC et X25519 ne chiffrent pas directement : faites un échange de clés puis utilisez AES.");
            }
            return success(session, meta, KeyOperation.ENCRYPT, mechanism, out, null, start);
        } catch (KeyOperationException e) {
            throw failure(session, meta, KeyOperation.ENCRYPT, e);
        } catch (GeneralSecurityException e) {
            throw failure(session, meta, KeyOperation.ENCRYPT,
                new KeyOperationException(Reason.INVALID_DATA, "Échec du chiffrement : " + e.getMessage(), e));
        }
    }

    public OperationResult decrypt(Session session, String keyId, char[] keyPassword, byte[] ciphertext)
            throws KeyOperationException {
        KeyMetadata meta = authorize(session, keyId, KeyOperation.DECRYPT, KeyUsage.DECRYPTION);
        Objects.requireNonNull(ciphertext, "Les données sont obligatoires");
        Algorithm algo = algorithmOf(meta);
        long start = System.nanoTime();
        try {
            byte[] out;
            String mechanism;
            switch (family(algo)) {
                case AES -> {
                    out = aeadDecrypt("AES/GCM/NoPadding", secret(session, meta, keyPassword, "AES"),
                                      ciphertext, true);
                    mechanism = algo.getDisplayName() + "/GCM";
                }
                case CHACHA -> {
                    out = aeadDecrypt("ChaCha20-Poly1305", secret(session, meta, keyPassword, "ChaCha20"),
                                      ciphertext, false);
                    mechanism = "ChaCha20-Poly1305";
                }
                case RSA -> {
                    Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
                    c.init(Cipher.DECRYPT_MODE, privateKey(session, meta, keyPassword), oaepSpec());
                    out = c.doFinal(ciphertext);
                    mechanism = "RSA-OAEP (SHA-256), clé privée";
                }
                default -> throw unsupported(algo, "le déchiffrement", null);
            }
            return success(session, meta, KeyOperation.DECRYPT, mechanism, out, null, start);
        } catch (KeyOperationException e) {
            throw failure(session, meta, KeyOperation.DECRYPT, e);
        } catch (AEADBadTagException e) {
            throw failure(session, meta, KeyOperation.DECRYPT, new KeyOperationException(Reason.INVALID_DATA,
                "Authentification échouée : les données ont été modifiées ou la clé ne correspond pas.", e));
        } catch (GeneralSecurityException e) {
            throw failure(session, meta, KeyOperation.DECRYPT, new KeyOperationException(Reason.INVALID_DATA,
                "Déchiffrement impossible : données invalides ou clé incorrecte.", e));
        }
    }

    // ==================================================================
    // Signature / vérification
    // ==================================================================

    public OperationResult sign(Session session, String keyId, char[] keyPassword, byte[] data)
            throws KeyOperationException {
        KeyMetadata meta = authorize(session, keyId, KeyOperation.SIGN, KeyUsage.SIGNING);
        Objects.requireNonNull(data, "Les données sont obligatoires");
        long start = System.nanoTime();
        try {
            Signature sig = signatureFor(algorithmOf(meta));
            sig.initSign(privateKey(session, meta, keyPassword), random);
            sig.update(data);
            byte[] out = sig.sign();
            return success(session, meta, KeyOperation.SIGN, mechanismName(algorithmOf(meta)), out, null, start);
        } catch (KeyOperationException e) {
            throw failure(session, meta, KeyOperation.SIGN, e);
        } catch (GeneralSecurityException e) {
            throw failure(session, meta, KeyOperation.SIGN,
                new KeyOperationException(Reason.INVALID_DATA, "Échec de la signature : " + e.getMessage(), e));
        }
    }

    /**
     * Vérifie une signature avec la clé publique seule : aucun mot de passe
     * n'est demandé et la clé privée n'est jamais déchiffrée.
     */
    public OperationResult verify(Session session, String keyId, byte[] data, byte[] signature)
            throws KeyOperationException {
        KeyMetadata meta = authorize(session, keyId, KeyOperation.VERIFY, KeyUsage.VERIFICATION);
        Objects.requireNonNull(data, "Les données sont obligatoires");
        Objects.requireNonNull(signature, "La signature est obligatoire");
        long start = System.nanoTime();
        try {
            Signature sig = signatureFor(algorithmOf(meta));
            sig.initVerify(publicKey(meta));
            sig.update(data);
            boolean valid;
            try {
                valid = sig.verify(signature);
            } catch (SignatureException e) {
                valid = false;   // signature mal formée = signature invalide
            }
            return success(session, meta, KeyOperation.VERIFY, mechanismName(algorithmOf(meta)),
                null, valid, start);
        } catch (KeyOperationException e) {
            throw failure(session, meta, KeyOperation.VERIFY, e);
        } catch (GeneralSecurityException e) {
            throw failure(session, meta, KeyOperation.VERIFY,
                new KeyOperationException(Reason.INVALID_DATA, "Échec de la vérification : " + e.getMessage(), e));
        }
    }

    // ==================================================================
    // Échange de clés
    // ==================================================================

    /**
     * Calcule le secret partagé entre la clé privée stockée et la clé
     * publique d'un correspondant (encodage X.509), puis renvoie
     * SHA-256(secret) : une clé de session AES-256.
     *
     * Les deux parties obtiennent la même valeur :
     *   priv(A) + pub(B)  =  priv(B) + pub(A)
     */
    public OperationResult keyAgreement(Session session, String keyId, char[] keyPassword,
                                        byte[] peerPublicKeyX509) throws KeyOperationException {
        KeyMetadata meta = authorize(session, keyId, KeyOperation.KEY_AGREEMENT, KeyUsage.KEY_AGREEMENT);
        Objects.requireNonNull(peerPublicKeyX509, "La clé publique du correspondant est obligatoire");
        Algorithm algo = algorithmOf(meta);
        long start = System.nanoTime();
        byte[] shared = null;
        try {
            String kaAlgo = switch (family(algo)) {
                case EC -> "ECDH";
                case X25519 -> "X25519";
                default -> throw unsupported(algo, "l'échange de clés", null);
            };
            PublicKey peer;
            try {
                peer = KeyFactory.getInstance(algo.getAlgorithmName())
                    .generatePublic(new X509EncodedKeySpec(peerPublicKeyX509));
            } catch (GeneralSecurityException e) {
                throw new KeyOperationException(Reason.INVALID_DATA,
                    "Clé publique du correspondant invalide ou d'un autre type (" + algo.getDisplayName()
                    + " attendu).", e);
            }
            KeyAgreement ka = KeyAgreement.getInstance(kaAlgo);
            ka.init(privateKey(session, meta, keyPassword));
            try {
                ka.doPhase(peer, true);
            } catch (GeneralSecurityException e) {
                throw new KeyOperationException(Reason.INVALID_DATA,
                    "La clé du correspondant n'est pas sur la même courbe que votre clé.", e);
            }
            shared = ka.generateSecret();
            byte[] sessionKey = MessageDigest.getInstance("SHA-256").digest(shared);
            String mechanism = ("ECDH".equals(kaAlgo) ? "ECDH " + algo.getDisplayName() : "X25519")
                + ", clé de session = SHA-256(secret partagé)";
            return success(session, meta, KeyOperation.KEY_AGREEMENT, mechanism, sessionKey, null, start);
        } catch (KeyOperationException e) {
            throw failure(session, meta, KeyOperation.KEY_AGREEMENT, e);
        } catch (GeneralSecurityException e) {
            throw failure(session, meta, KeyOperation.KEY_AGREEMENT,
                new KeyOperationException(Reason.INVALID_DATA, "Échec de l'échange de clés : " + e.getMessage(), e));
        } finally {
            if (shared != null) {
                Arrays.fill(shared, (byte) 0);
            }
        }
    }

    /**
     * Clé publique d'une clé stockée (X.509), pour la transmettre à un
     * correspondant. Nécessite le droit EXPORT_PUBLIC.
     */
    public byte[] getPublicKey(Session session, String keyId) throws KeyOperationException {
        checkSession(session);
        checkRole(session, keyId, KeyOperation.EXPORT_PUBLIC);
        KeyMetadata meta = metadata(keyId);
        if (!meta.hasPublicKey()) {
            throw new KeyOperationException(Reason.UNSUPPORTED, "Cette clé n'a pas de clé publique.");
        }
        return meta.getPublicKey();
    }

    // ==================================================================
    // Contrôles
    // ==================================================================

    private KeyMetadata authorize(Session session, String keyId, KeyOperation op, KeyUsage usage)
            throws KeyOperationException {
        checkSession(session);
        checkRole(session, keyId, op);
        KeyMetadata meta = metadata(keyId);
        try {
            checkStatus(meta, op);
            if (!meta.getAllowedUsages().contains(usage)) {
                throw new KeyOperationException(Reason.USAGE_NOT_ALLOWED,
                    "Usage non autorisé : la clé " + label(meta) + " ne permet pas « "
                    + op.getDescription() + " ». Usages autorisés : " + meta.getAllowedUsages());
            }
        } catch (KeyOperationException e) {
            throw failure(session, meta, op, e);
        }
        return meta;
    }

    private void checkSession(Session session) throws KeyOperationException {
        try {
            authService.validateSession(session);
        } catch (AuthenticationException e) {
            throw new KeyOperationException(Reason.SESSION_INVALID, e.getMessage(), e);
        } catch (KeyStorageException e) {
            throw new KeyOperationException(Reason.SESSION_INVALID, "Session impossible à vérifier", e);
        }
    }

    /** RBAC : checkAccess journalise ACCESS_GRANTED ou ACCESS_DENIED. */
    private void checkRole(Session session, String keyId, KeyOperation op) throws KeyOperationException {
        try {
            accessControl.checkAccess(new AccessContext.Builder()
                .user(session.getUser())
                .operation(op)
                .keyId(keyId)
                .build());
        } catch (AccessDeniedException e) {
            throw new KeyOperationException(Reason.ACCESS_DENIED,
                "Accès refusé : « " + op.getDescription() + " » demande le rôle "
                + op.getRequiredRole().getDescription() + ".", e);
        }
    }

    /**
     * Statut et expiration (NIST SP 800-57) :
     * <ul>
     *   <li>active, non expirée : tout est permis ;</li>
     *   <li>archivée, expirée, remplacée, ou date d'expiration dépassée : seulement
     *       déchiffrer et vérifier (accès aux anciennes données), jamais protéger
     *       de nouvelles données ;</li>
     *   <li>désactivée, compromise, perdue, inutilisable, supprimée : tout est refusé.</li>
     * </ul>
     */
    private void checkStatus(KeyMetadata meta, KeyOperation op) throws KeyOperationException {
        KeyStatus status = meta.getStatus();
        boolean readOp = op == KeyOperation.DECRYPT || op == KeyOperation.VERIFY;
        if (status != KeyStatus.ACTIVE && !(status.isReadOnly() && readOp)) {
            String hint = status.isReadOnly()
                ? " Elle ne sert plus qu'à déchiffrer d'anciennes données et vérifier d'anciennes signatures."
                : status.isTerminal() ? " Ce blocage est définitif." : "";
            throw new KeyOperationException(Reason.KEY_NOT_USABLE,
                "La clé " + label(meta) + " a le statut « " + status.getLabel()
                + " » : elle ne peut pas être utilisée pour cette opération." + hint);
        }
        if (meta.isPastExpiry(LocalDateTime.now(clock)) && !readOp) {
            throw new KeyOperationException(Reason.KEY_NOT_USABLE,
                "La clé " + label(meta) + " a expiré le " + meta.getExpiresAt().toLocalDate()
                + " : elle ne peut plus chiffrer ni signer (seulement déchiffrer et vérifier"
                + " d'anciennes données).");
        }
    }
    
    /** Avertissement affiché quand une clé en fin de vie sert encore à lire d'anciennes données. */
    private String endOfLifeWarning(KeyMetadata meta) {
        if (meta.getStatus().isReadOnly()) {
            return "Clé « " + meta.getStatus().getLabel() + " » : utilisée seulement pour d'anciennes données.";
        }
        if (meta.isPastExpiry(LocalDateTime.now(clock))) {
            return "Clé expirée le " + meta.getExpiresAt().toLocalDate()
                + " : utilisée seulement pour d'anciennes données.";
        }
        return null;
    }

    private KeyMetadata metadata(String keyId) throws KeyOperationException {
        try {
            if (keyId == null || !storage.keyExists(keyId)) {
                throw new KeyOperationException(Reason.KEY_NOT_FOUND, "Aucune clé avec l'ID : " + keyId);
            }
            return storage.getKeyMetadata(keyId);
        } catch (KeyStorageException e) {
            throw new KeyOperationException(Reason.KEY_NOT_FOUND,
                "Métadonnées introuvables pour la clé " + keyId
                + " (clé créée avant la persistance des métadonnées ?)", e);
        }
    }

    // ==================================================================
    // Accès au matériel cryptographique
    // ==================================================================

    private SecretKey secret(Session session, KeyMetadata meta, char[] keyPassword, String jcaName)
            throws KeyOperationException {
        byte[] raw = unwrap(meta, keyPassword);
        try {
            return new SecretKeySpec(raw, jcaName);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    private PrivateKey privateKey(Session session, KeyMetadata meta, char[] keyPassword)
            throws KeyOperationException {
        byte[] pkcs8 = unwrap(meta, keyPassword);
        try {
            return KeyFactory.getInstance(algorithmOf(meta).getAlgorithmName())
                .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException e) {
            throw new KeyOperationException(Reason.UNSUPPORTED, "Clé privée illisible", e);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    private PublicKey publicKey(KeyMetadata meta) throws KeyOperationException {
        if (!meta.hasPublicKey()) {
            throw new KeyOperationException(Reason.UNSUPPORTED,
                "La clé publique de " + label(meta) + " n'a pas été conservée (clé trop ancienne).");
        }
        try {
            return KeyFactory.getInstance(algorithmOf(meta).getAlgorithmName())
                .generatePublic(new X509EncodedKeySpec(meta.getPublicKey()));
        } catch (GeneralSecurityException e) {
            throw new KeyOperationException(Reason.UNSUPPORTED, "Clé publique illisible", e);
        }
    }

    /** Déchiffre la clé stockée (KEK + mot de passe de la clé). */
    private byte[] unwrap(KeyMetadata meta, char[] keyPassword) throws KeyOperationException {
        if (keyPassword == null || keyPassword.length == 0) {
            throw new KeyOperationException(Reason.WRONG_KEY_PASSWORD,
                "Le mot de passe de la clé est obligatoire pour cette opération.");
        }
        try {
            return storage.retrieveKey(meta.getKeyId(), keyPassword).getEncoded();
        } catch (KeyStorageException e) {
            throw new KeyOperationException(Reason.WRONG_KEY_PASSWORD,
                "Mot de passe de la clé incorrect.", e);
        }
    }

    // ==================================================================
    // Mécanismes
    // ==================================================================

    private enum Family { AES, CHACHA, RSA, EC, EDDSA, X25519 }

    private static Family family(Algorithm algo) {
        return switch (algo) {
            case AES_128, AES_192, AES_256 -> Family.AES;
            case CHACHA20 -> Family.CHACHA;
            case RSA_2048, RSA_3072, RSA_4096 -> Family.RSA;
            case ECC_P256, ECC_P384, ECC_P521 -> Family.EC;
            case ED25519 -> Family.EDDSA;
            case X25519 -> Family.X25519;
        };
    }

    private Signature signatureFor(Algorithm algo) throws GeneralSecurityException, KeyOperationException {
        return switch (algo) {
            case RSA_2048, RSA_3072, RSA_4096 -> {
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield s;
            }
            case ECC_P256 -> Signature.getInstance("SHA256withECDSA");
            case ECC_P384 -> Signature.getInstance("SHA384withECDSA");
            case ECC_P521 -> Signature.getInstance("SHA512withECDSA");
            case ED25519 -> Signature.getInstance("Ed25519");
            default -> throw unsupported(algo, "la signature", null);
        };
    }

    private static String mechanismName(Algorithm algo) {
        return switch (algo) {
            case RSA_2048, RSA_3072, RSA_4096 -> "RSA-PSS (SHA-256, sel 32 octets)";
            case ECC_P256 -> "ECDSA P-256 / SHA-256";
            case ECC_P384 -> "ECDSA P-384 / SHA-384";
            case ECC_P521 -> "ECDSA P-521 / SHA-512";
            case ED25519 -> "Ed25519 (EdDSA)";
            default -> algo.getDisplayName();
        };
    }

    private static OAEPParameterSpec oaepSpec() {
        return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT);
    }

    /** Chiffrement authentifié ; sortie = IV (12 octets) | chiffré | tag. */
    private byte[] aeadEncrypt(String transformation, SecretKey key, byte[] plaintext, boolean gcm)
            throws GeneralSecurityException {
        byte[] iv = new byte[GCM_IV_BYTES];
        random.nextBytes(iv);
        Cipher c = Cipher.getInstance(transformation);
        c.init(Cipher.ENCRYPT_MODE, key,
            gcm ? new GCMParameterSpec(GCM_TAG_BITS, iv) : new IvParameterSpec(iv));
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    private byte[] aeadDecrypt(String transformation, SecretKey key, byte[] data, boolean gcm)
            throws GeneralSecurityException, KeyOperationException {
        if (data.length < GCM_IV_BYTES + GCM_TAG_BITS / 8) {
            throw new KeyOperationException(Reason.INVALID_DATA, "Données chiffrées trop courtes.");
        }
        byte[] iv = Arrays.copyOfRange(data, 0, GCM_IV_BYTES);
        Cipher c = Cipher.getInstance(transformation);
        c.init(Cipher.DECRYPT_MODE, key,
            gcm ? new GCMParameterSpec(GCM_TAG_BITS, iv) : new IvParameterSpec(iv));
        return c.doFinal(data, GCM_IV_BYTES, data.length - GCM_IV_BYTES);
    }

    // ==================================================================
    // Journalisation et utilitaires
    // ==================================================================

    private OperationResult success(Session session, KeyMetadata meta, KeyOperation op, String mechanism,
                                    byte[] out, Boolean valid, long startNanos) {
        long micros = (System.nanoTime() - startNanos) / 1000;
        String detail = op == KeyOperation.VERIFY
            ? (Boolean.TRUE.equals(valid) ? "signature VALIDE" : "signature INVALIDE")
            : "OK";
        String warning = endOfLifeWarning(meta);
        accessControl.logSecurityEvent(session.getUsername(), String.format(
            "KEY_OPERATION: %s %s | clé %s (%s) | %s | %.2f ms%s",
            op.name(), detail, meta.getKeyId(), meta.getAlgorithm(), mechanism, micros / 1000.0,
            warning != null ? " | clé en fin de vie (" + meta.getStatus().name()
                + (meta.isPastExpiry(LocalDateTime.now(clock)) ? ", expirée" : "") + ")" : ""));
        return new OperationResult(op, meta.getKeyId(), mechanism, out, valid, micros, warning);
    }

    private KeyOperationException failure(Session session, KeyMetadata meta, KeyOperation op,
                                          KeyOperationException e) {
        accessControl.logSecurityEvent(session.getUsername(), String.format(
            "KEY_OPERATION_REFUSED: %s | clé %s | %s", op.name(), meta.getKeyId(), e.getReason()));
        return e;
    }

    private static KeyOperationException unsupported(Algorithm algo, String what, String hint) {
        return new KeyOperationException(Reason.UNSUPPORTED,
            algo.getDisplayName() + " ne permet pas " + what + "." + (hint != null ? " " + hint : ""));
    }

    private static Algorithm algorithmOf(KeyMetadata meta) throws KeyOperationException {
        try {
            return Algorithm.valueOf(meta.getAlgorithm());
        } catch (IllegalArgumentException e) {
            throw new KeyOperationException(Reason.UNSUPPORTED, "Algorithme inconnu : " + meta.getAlgorithm());
        }
    }

    private static String label(KeyMetadata meta) {
        return meta.getAlias() != null ? "« " + meta.getAlias() + " »" : meta.getKeyId();
    }
}
