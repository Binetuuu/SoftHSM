package com.tdsi.softhsm.lifecycle;

import com.tdsi.softhsm.auth.AuthenticationException;
import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.core.KeyGenerationRequest;
import com.tdsi.softhsm.core.KeyGenerationResult;
import com.tdsi.softhsm.core.KeyGenerator;
import com.tdsi.softhsm.model.AccessContext;
import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyOperation;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.operations.KeyOperationException;
import com.tdsi.softhsm.operations.KeyOperationException.Reason;
import com.tdsi.softhsm.security.AccessDeniedException;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.SecureKeyStorage;
import com.tdsi.softhsm.storage.SecureKeyStorage.KeyMetadata;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Objects;

/**
 * Module 8 : révocation, désactivation et compromission des clés.
 *
 * <ul>
 *   <li>déclarer une clé compromise, perdue, expirée, désactivée, inutilisable ;</li>
 *   <li>réactiver une clé désactivée ;</li>
 *   <li>générer une clé de remplacement liée à l'ancienne (l'ancienne devient « remplacée ») ;</li>
 *   <li>conserver l'historique de tous les changements de statut.</li>
 * </ul>
 *
 * Chaque changement enregistre la date, le motif et l'utilisateur, dans les
 * métadonnées de la clé, dans l'historique (chiffré) et dans le journal d'audit.
 * Le blocage est immédiat : {@code KeyOperationService} relit le statut avant
 * chaque opération.
 *
 * Droits : rôle Opérateur ou plus. Exception volontaire : le propriétaire
 * d'une clé peut signaler lui-même sa compromission ou sa perte, pour réagir
 * sans attendre un opérateur.
 */
public class KeyLifecycleService {

    /** Longueur maximale du motif enregistré. */
    public static final int MAX_REASON_LENGTH = 300;

    private final SecureKeyStorage storage;
    private final KeyHistory history;
    private final KeyAccessControl accessControl;
    private final AuthenticationService authService;
    private final KeyGenerator keyGenerator;
    private final Clock clock;

    public KeyLifecycleService(SecureKeyStorage storage, KeyHistory history, KeyAccessControl accessControl,
                               AuthenticationService authService, KeyGenerator keyGenerator) {
        this(storage, history, accessControl, authService, keyGenerator, Clock.systemDefaultZone());
    }

    public KeyLifecycleService(SecureKeyStorage storage, KeyHistory history, KeyAccessControl accessControl,
                               AuthenticationService authService, KeyGenerator keyGenerator, Clock clock) {
        this.storage = Objects.requireNonNull(storage);
        this.history = Objects.requireNonNull(history);
        this.accessControl = Objects.requireNonNull(accessControl);
        this.authService = Objects.requireNonNull(authService);
        this.keyGenerator = keyGenerator;
        this.clock = Objects.requireNonNull(clock);
    }

    // ------------------------------------------------------------------
    // Changements de statut
    // ------------------------------------------------------------------

    /**
     * Change le statut d'une clé.
     *
     * @param reason motif obligatoire (ex. « portable volé le 12/01 »)
     * @return les nouvelles métadonnées
     */
    public KeyMetadata changeStatus(Session session, String keyId, KeyStatus target, String reason)
            throws KeyOperationException {
        checkSession(session);
        KeyMetadata meta = metadata(keyId);
        checkRight(session, meta, target);

        String motif = cleanReason(reason);
        KeyStatus from = meta.getStatus();
        try {
            if (target == KeyStatus.DELETED) {
                throw new KeyOperationException(Reason.INVALID_TRANSITION,
                    "La suppression se fait depuis le menu de suppression.");
            }
            if (!from.canTransitionTo(target)) {
                throw new KeyOperationException(Reason.INVALID_TRANSITION, transitionMessage(meta, target));
            }
            if (target == KeyStatus.ACTIVE && meta.isPastExpiry(LocalDateTime.now(clock))) {
                throw new KeyOperationException(Reason.INVALID_TRANSITION,
                    "Impossible de réactiver la clé " + label(meta) + " : elle a expiré le "
                    + meta.getExpiresAt().toLocalDate() + ". Générez une clé de remplacement.");
            }
            if (motif == null) {
                throw new KeyOperationException(Reason.INVALID_DATA,
                    "Le motif est obligatoire : il sera conservé dans l'historique.");
            }
        } catch (KeyOperationException e) {
            refused(session, meta, target, e);
            throw e;
        }

        LocalDateTime now = LocalDateTime.now(clock);
        KeyMetadata updated = meta.withStatus(target, now, session.getUsername(), motif);
        try {
            storage.updateMetadata(updated);
            history.record(new StatusChange(keyId, StatusChange.Type.STATUS_CHANGE, from, target,
                motif, session.getUsername(), now, null));
        } catch (KeyStorageException e) {
            throw new KeyOperationException(Reason.INVALID_DATA,
                "Enregistrement du statut impossible : " + e.getMessage(), e);
        }
        accessControl.logSecurityEvent(session.getUsername(), String.format(
            "KEY_STATUS_CHANGE: %s -> %s | clé %s (%s) | motif : %s",
            from.name(), target.name(), keyId, meta.getAlias(), motif));
        return updated;
    }

    /** Déclare une clé compromise : blocage immédiat et définitif. */
    public KeyMetadata declareCompromised(Session session, String keyId, String reason)
            throws KeyOperationException {
        return changeStatus(session, keyId, KeyStatus.COMPROMISED, reason);
    }

    /** Désactivation temporaire (réversible). */
    public KeyMetadata deactivate(Session session, String keyId, String reason) throws KeyOperationException {
        return changeStatus(session, keyId, KeyStatus.DISABLED, reason);
    }

    /** Réactive une clé désactivée (ou archivée). */
    public KeyMetadata reactivate(Session session, String keyId, String reason) throws KeyOperationException {
        return changeStatus(session, keyId, KeyStatus.ACTIVE, reason);
    }

    // ------------------------------------------------------------------
    // Clé de remplacement
    // ------------------------------------------------------------------

    /**
     * Génère une nouvelle clé qui remplace l'ancienne : même algorithme, mêmes
     * usages, même propriétaire, même durée de validité.
     *
     * Les deux clés sont liées dans leurs métadonnées et leur historique.
     * Si l'ancienne clé est active ou désactivée, elle devient « remplacée »
     * (elle peut encore déchiffrer et vérifier les anciennes données). Une clé
     * compromise ou perdue garde son statut.
     *
     * @return les métadonnées de la nouvelle clé
     */
    public KeyMetadata generateReplacement(Session session, String oldKeyId, String newAlias,
                                           char[] newKeyPassword) throws KeyOperationException {
        checkSession(session);
        if (keyGenerator == null) {
            throw new KeyOperationException(Reason.UNSUPPORTED, "Générateur de clés non disponible.");
        }
        KeyMetadata old = metadata(oldKeyId);
        if (old.getReplacedBy() != null) {
            throw new KeyOperationException(Reason.INVALID_TRANSITION,
                "La clé " + label(old) + " a déjà été remplacée par " + old.getReplacedBy() + ".");
        }
        Algorithm algorithm;
        try {
            algorithm = Algorithm.valueOf(old.getAlgorithm());
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new KeyOperationException(Reason.UNSUPPORTED,
                "Algorithme inconnu pour la clé " + label(old) + ".");
        }

        LocalDateTime now = LocalDateTime.now(clock);
        LocalDateTime newExpiry = null;
        if (old.getExpiresAt() != null && old.getCreatedAt() != null
                && old.getExpiresAt().isAfter(old.getCreatedAt())) {
            newExpiry = now.plus(Duration.between(old.getCreatedAt(), old.getExpiresAt()));
        }
        String alias = newAlias != null && !newAlias.isBlank() ? newAlias.trim() : suggestAlias(old);

        KeyGenerationResult result;
        try {
            result = keyGenerator.generateAndStoreKey(KeyGenerationRequest.builder()
                .alias(alias)
                .algorithm(algorithm)
                .owner(old.getOwner() != null ? old.getOwner() : session.getUsername())
                .expirationDate(newExpiry)
                .allowedUsages(old.getAllowedUsages().isEmpty() ? null : old.getAllowedUsages())
                .description("Remplace la clé " + label(old))
                .build(), session.getUser(), newKeyPassword);
        } catch (AccessDeniedException e) {
            throw new KeyOperationException(Reason.ACCESS_DENIED,
                "Accès refusé : générer une clé demande le rôle "
                + KeyOperation.GENERATE.getRequiredRole().getDescription() + ".", e);
        } catch (KeyStorageException | RuntimeException e) {
            throw new KeyOperationException(Reason.INVALID_DATA,
                "Génération de la clé de remplacement impossible : " + e.getMessage(), e);
        }

        String newId = result.getMetadata().getId();
        String user = session.getUsername();
        try {
            KeyMetadata created = storage.getKeyMetadata(newId).withReplaces(oldKeyId);
            storage.updateMetadata(created);
            history.record(new StatusChange(newId, StatusChange.Type.CREATED_AS_REPLACEMENT,
                null, KeyStatus.ACTIVE, "Remplace la clé " + label(old), user, now, oldKeyId));

            KeyMetadata oldUpdated = old.withReplacedBy(newId);
            KeyStatus from = old.getStatus();
            if (from.canTransitionTo(KeyStatus.REPLACED)) {
                oldUpdated = oldUpdated.withStatus(KeyStatus.REPLACED, now, user,
                    "Remplacée par la clé " + alias);
                history.record(new StatusChange(oldKeyId, StatusChange.Type.STATUS_CHANGE,
                    from, KeyStatus.REPLACED, "Remplacée par la clé " + alias, user, now, newId));
            } else {
                history.record(new StatusChange(oldKeyId, StatusChange.Type.REPLACEMENT_LINKED,
                    from, from, "Clé de remplacement créée : " + alias, user, now, newId));
            }
            storage.updateMetadata(oldUpdated);

            accessControl.logSecurityEvent(user, String.format(
                "KEY_REPLACED: clé %s (%s) remplacée par %s (%s) | ancien statut : %s",
                oldKeyId, old.getAlias(), newId, alias, oldUpdated.getStatus().name()));
            return created;
        } catch (KeyStorageException e) {
            throw new KeyOperationException(Reason.INVALID_DATA,
                "Liaison avec la clé de remplacement impossible : " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------
    // Consultation
    // ------------------------------------------------------------------

    /** Historique d'une clé, du plus ancien au plus récent. */
    public List<StatusChange> history(Session session, String keyId) throws KeyOperationException {
        checkSession(session);
        try {
            accessControl.checkAccess(new AccessContext.Builder()
                .user(session.getUser()).operation(KeyOperation.VIEW_METADATA).keyId(keyId).build());
        } catch (AccessDeniedException e) {
            throw new KeyOperationException(Reason.ACCESS_DENIED, "Accès refusé à l'historique.", e);
        }
        return history.forKey(keyId);
    }

    /** Alias proposé pour la clé de remplacement : « alias-v2 », « alias-v3 »... */
    public static String suggestAlias(KeyMetadata old) {
        String base = old.getAlias() != null && !old.getAlias().isBlank() ? old.getAlias() : "cle";
        var m = java.util.regex.Pattern.compile("^(.*)-v(\\d+)$").matcher(base);
        if (m.matches()) {
            return m.group(1) + "-v" + (Integer.parseInt(m.group(2)) + 1);
        }
        return base + "-v2";
    }

    // ------------------------------------------------------------------
    // Contrôles
    // ------------------------------------------------------------------

    private void checkRight(Session session, KeyMetadata meta, KeyStatus target) throws KeyOperationException {
        UserRole role = session.getUser().getRole();
        boolean ownerReport = (target == KeyStatus.COMPROMISED || target == KeyStatus.LOST)
            && session.getUsername().equals(meta.getOwner())
            && role.hasAccessLevel(UserRole.USER);
        if (ownerReport && !role.hasAccessLevel(KeyOperation.CHANGE_STATUS.getRequiredRole())) {
            accessControl.logSecurityEvent(session.getUsername(),
                "ACCESS_GRANTED: CHANGE_STATUS (signalement par le propriétaire) | clé " + meta.getKeyId());
            return;
        }
        try {
            accessControl.checkAccess(new AccessContext.Builder()
                .user(session.getUser()).operation(KeyOperation.CHANGE_STATUS).keyId(meta.getKeyId()).build());
        } catch (AccessDeniedException e) {
            throw new KeyOperationException(Reason.ACCESS_DENIED,
                "Accès refusé : changer le statut d'une clé demande le rôle "
                + KeyOperation.CHANGE_STATUS.getRequiredRole().getDescription()
                + " (le propriétaire peut seulement signaler une compromission ou une perte).", e);
        }
    }

    private void checkSession(Session session) throws KeyOperationException {
        try {
            authService.validateSession(session);
        } catch (AuthenticationException | KeyStorageException e) {
            throw new KeyOperationException(Reason.SESSION_INVALID, e.getMessage(), e);
        }
    }

    private KeyMetadata metadata(String keyId) throws KeyOperationException {
        if (keyId == null || keyId.isBlank()) {
            throw new KeyOperationException(Reason.KEY_NOT_FOUND, "Identifiant de clé vide.");
        }
        try {
            if (!storage.keyExists(keyId)) {
                throw new KeyOperationException(Reason.KEY_NOT_FOUND, "Clé introuvable : " + keyId);
            }
            return storage.getKeyMetadata(keyId);
        } catch (KeyStorageException e) {
            throw new KeyOperationException(Reason.KEY_NOT_FOUND, "Clé introuvable : " + keyId, e);
        }
    }

    private void refused(Session session, KeyMetadata meta, KeyStatus target, KeyOperationException e) {
        accessControl.logSecurityEvent(session.getUsername(), String.format(
            "KEY_STATUS_CHANGE_REFUSED: %s -> %s | clé %s | %s",
            meta.getStatus().name(), target.name(), meta.getKeyId(), e.getReason()));
    }

    private static String transitionMessage(KeyMetadata meta, KeyStatus target) {
        KeyStatus from = meta.getStatus();
        if (from == target) {
            return "La clé " + label(meta) + " est déjà « " + from.getLabel() + " ».";
        }
        if (from.isTerminal()) {
            return "La clé " + label(meta) + " est « " + from.getLabel()
                + " » : ce statut est définitif, il ne peut plus changer.";
        }
        return "Passage de « " + from.getLabel() + " » à « " + target.getLabel()
            + " » non autorisé pour la clé " + label(meta) + ".";
    }

    /** Motif sur une ligne, sans caractères de contrôle, longueur limitée. */
    static String cleanReason(String reason) {
        if (reason == null) {
            return null;
        }
        String s = reason.replaceAll("\\p{Cntrl}", " ").trim().replaceAll("\\s+", " ");
        if (s.isEmpty()) {
            return null;
        }
        return s.length() > MAX_REASON_LENGTH ? s.substring(0, MAX_REASON_LENGTH) : s;
    }

    private static String label(KeyMetadata meta) {
        return meta.getAlias() != null && !meta.getAlias().isBlank()
            ? "« " + meta.getAlias() + " »" : meta.getKeyId();
    }
}
