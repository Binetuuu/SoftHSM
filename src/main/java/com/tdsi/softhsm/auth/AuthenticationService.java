package com.tdsi.softhsm.auth;

import com.tdsi.softhsm.auth.AuthenticationException.Reason;
import com.tdsi.softhsm.model.UserAccount;
import com.tdsi.softhsm.model.enums.KeyOperation;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.security.PasswordHasher;
import com.tdsi.softhsm.security.PasswordValidator;
import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.UserAccountStore;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Authentification et gestion des comptes (Module 11).
 *
 * Règles de sécurité :
 *   - mots de passe hachés (PBKDF2-HMAC-SHA256 + sel), jamais stockés ;
 *   - message d'erreur identique pour « utilisateur inconnu » et « mauvais
 *     mot de passe » (on ne révèle pas quels comptes existent) ;
 *   - blocage temporaire après N échecs consécutifs (anti force brute) ;
 *   - expiration de la session après une période d'inactivité ;
 *   - seuls les administrateurs créent et gèrent les comptes ;
 *   - chaque événement est inscrit au journal d'audit.
 */
public class AuthenticationService {

    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final Duration DEFAULT_LOCK_DURATION = Duration.ofMinutes(15);
    public static final Duration DEFAULT_SESSION_TIMEOUT = Duration.ofMinutes(15);

    private static final String GENERIC_FAILURE = "Nom d'utilisateur ou mot de passe incorrect";

    private final UserAccountStore store;
    private final PasswordHasher hasher;
    private final PasswordValidator passwordValidator;
    private final KeyAccessControl accessControl;
    private final Clock clock;
    private final int maxAttempts;
    private final Duration lockDuration;
    private final Duration sessionTimeout;

    /** Empreinte factice : vérifiée quand l'utilisateur n'existe pas (temps constant). */
    private final String dummyHash;

    public AuthenticationService(UserAccountStore store, KeyAccessControl accessControl) {
        this(store, new PasswordHasher(), accessControl, Clock.systemDefaultZone(),
             DEFAULT_MAX_ATTEMPTS, DEFAULT_LOCK_DURATION, DEFAULT_SESSION_TIMEOUT);
    }

    public AuthenticationService(UserAccountStore store, PasswordHasher hasher,
                                 KeyAccessControl accessControl, Clock clock,
                                 int maxAttempts, Duration lockDuration, Duration sessionTimeout) {
        this.store = Objects.requireNonNull(store);
        this.hasher = Objects.requireNonNull(hasher);
        this.accessControl = Objects.requireNonNull(accessControl);
        this.clock = Objects.requireNonNull(clock);
        this.passwordValidator = new PasswordValidator();
        this.maxAttempts = maxAttempts;
        this.lockDuration = lockDuration;
        this.sessionTimeout = sessionTimeout;
        this.dummyHash = hasher.hash("compte-inexistant".toCharArray());
    }

    // ------------------------------------------------------------------
    // Premier démarrage
    // ------------------------------------------------------------------

    /** Vrai tant qu'aucun compte n'a été créé (premier démarrage). */
    public boolean needsInitialAdmin() throws KeyStorageException {
        return store.findAll().isEmpty();
    }

    /**
     * Crée le premier compte administrateur. Possible uniquement
     * lorsqu'il n'existe encore aucun compte.
     */
    public UserAccount createInitialAdmin(String username, char[] password)
            throws AuthenticationException, KeyStorageException {
        if (!needsInitialAdmin()) {
            throw new AuthenticationException(Reason.NOT_AUTHORIZED,
                "Un administrateur existe déjà");
        }
        UserAccount account = buildAccount(username, password, UserRole.ADMIN, "installation");
        store.save(account);
        accessControl.logSecurityEvent(account.getUsername(), "ACCOUNT_CREATED: administrateur initial");
        return account;
    }

    // ------------------------------------------------------------------
    // Connexion / déconnexion / session
    // ------------------------------------------------------------------

    /**
     * Vérifie l'identifiant et le mot de passe, puis ouvre une session.
     */
    public Session login(String username, char[] password)
            throws AuthenticationException, KeyStorageException {
        LocalDateTime now = now();
        Optional<UserAccount> found = findQuietly(username);

        if (found.isEmpty()) {
            // Même coût de calcul qu'un vrai compte : pas d'énumération par le temps
            hasher.verify(password, dummyHash);
            accessControl.logSecurityEvent(safeName(username), "LOGIN_FAILED: compte inconnu");
            throw new AuthenticationException(Reason.INVALID_CREDENTIALS, GENERIC_FAILURE);
        }

        UserAccount account = found.get();

        if (account.isLocked(now)) {
            accessControl.logSecurityEvent(account.getUsername(), "LOGIN_REFUSED: compte bloqué");
            throw new AuthenticationException(Reason.ACCOUNT_LOCKED,
                "Compte bloqué après trop d'échecs. Réessayez après "
                + account.getLockedUntil().toLocalTime().withNano(0)
                + " ou demandez à un administrateur de le débloquer.");
        }

        if (!hasher.verify(password, account.getPasswordHash())) {
            account.recordFailedAttempt(now, maxAttempts, lockDuration);
            store.save(account);
            if (account.isLocked(now)) {
                accessControl.logSecurityEvent(account.getUsername(),
                    "ACCOUNT_LOCKED: " + maxAttempts + " échecs consécutifs");
                throw new AuthenticationException(Reason.ACCOUNT_LOCKED,
                    "Trop d'échecs : compte bloqué pendant " + lockDuration.toMinutes() + " minutes.");
            }
            accessControl.logSecurityEvent(account.getUsername(),
                "LOGIN_FAILED: mot de passe incorrect (" + account.getFailedAttempts()
                + "/" + maxAttempts + ")");
            throw new AuthenticationException(Reason.INVALID_CREDENTIALS, GENERIC_FAILURE);
        }

        if (!account.isEnabled()) {
            accessControl.logSecurityEvent(account.getUsername(), "LOGIN_REFUSED: compte désactivé");
            throw new AuthenticationException(Reason.ACCOUNT_DISABLED, "Ce compte est désactivé.");
        }

        account.recordSuccessfulLogin(now);
        store.save(account);

        Session session = new Session(account.toUser(), now);
        accessControl.registerSession(session.getUser());   // journalise SESSION_STARTED
        accessControl.logSecurityEvent(account.getUsername(), "LOGIN_SUCCESS");
        return session;
    }

    /**
     * Vérifie que la session est toujours valide et repousse son expiration.
     * À appeler avant chaque action de l'utilisateur.
     */
    public void validateSession(Session session) throws AuthenticationException, KeyStorageException {
        Objects.requireNonNull(session, "Aucune session");
        LocalDateTime now = now();
        if (session.isExpired(now, sessionTimeout)) {
            if (!session.isClosed()) {
                session.close();
                accessControl.unregisterSession(session.getUser().getUserId());
                accessControl.logSecurityEvent(session.getUsername(), "SESSION_EXPIRED: inactivité");
            }
            throw new AuthenticationException(Reason.SESSION_EXPIRED,
                "Session expirée après " + sessionTimeout.toMinutes()
                + " minutes d'inactivité. Veuillez vous reconnecter.");
        }
        // Un compte désactivé entre-temps perd immédiatement l'accès
        UserAccount account = store.find(session.getUsername()).orElse(null);
        if (account == null || !account.isEnabled()) {
            logout(session);
            throw new AuthenticationException(Reason.ACCOUNT_DISABLED, "Ce compte n'est plus actif.");
        }
        session.touch(now);
    }

    public void logout(Session session) {
        if (session != null && !session.isClosed()) {
            session.close();
            accessControl.unregisterSession(session.getUser().getUserId());   // SESSION_ENDED
        }
    }

    /** Changement de son propre mot de passe (l'ancien est exigé). */
    public void changePassword(Session session, char[] oldPassword, char[] newPassword)
            throws AuthenticationException, KeyStorageException {
        validateSession(session);
        UserAccount account = store.find(session.getUsername()).orElseThrow();
        if (!hasher.verify(oldPassword, account.getPasswordHash())) {
            accessControl.logSecurityEvent(account.getUsername(),
                "PASSWORD_CHANGE_FAILED: ancien mot de passe incorrect");
            throw new AuthenticationException(Reason.INVALID_CREDENTIALS,
                "Ancien mot de passe incorrect");
        }
        checkPasswordPolicy(newPassword);
        account.changePasswordHash(hasher.hash(newPassword), now());
        store.save(account);
        accessControl.logSecurityEvent(account.getUsername(), "PASSWORD_CHANGED");
    }

    // ------------------------------------------------------------------
    // Gestion des comptes (administrateur)
    // ------------------------------------------------------------------

    public UserAccount createUser(Session admin, String username, char[] password, UserRole role)
            throws AuthenticationException, KeyStorageException {
        requireAdmin(admin);
        if (findQuietly(username).isPresent()) {
            throw new AuthenticationException(Reason.INVALID_INPUT,
                "Ce nom d'utilisateur existe déjà");
        }
        UserAccount account = buildAccount(username, password, role, admin.getUsername());
        store.save(account);
        accessControl.logSecurityEvent(admin.getUsername(),
            "ACCOUNT_CREATED: " + account.getUsername() + " (" + role.name() + ")");
        return account;
    }

    public List<UserAccount> listUsers(Session admin)
            throws AuthenticationException, KeyStorageException {
        requireAdmin(admin);
        return store.findAll();
    }

    public void unlockUser(Session admin, String username)
            throws AuthenticationException, KeyStorageException {
        requireAdmin(admin);
        UserAccount account = requireAccount(username);
        account.unlock();
        store.save(account);
        accessControl.logSecurityEvent(admin.getUsername(), "ACCOUNT_UNLOCKED: " + account.getUsername());
    }

    public void setUserEnabled(Session admin, String username, boolean enabled)
            throws AuthenticationException, KeyStorageException {
        requireAdmin(admin);
        UserAccount account = requireAccount(username);
        if (!enabled) {
            if (account.getUsername().equals(admin.getUsername())) {
                throw new AuthenticationException(Reason.INVALID_INPUT,
                    "Vous ne pouvez pas désactiver votre propre compte");
            }
            if (account.getRole() == UserRole.ADMIN && countActiveAdmins() <= 1) {
                throw new AuthenticationException(Reason.INVALID_INPUT,
                    "Impossible de désactiver le dernier administrateur actif");
            }
        }
        account.setEnabled(enabled);
        store.save(account);
        accessControl.logSecurityEvent(admin.getUsername(),
            (enabled ? "ACCOUNT_ENABLED: " : "ACCOUNT_DISABLED: ") + account.getUsername());
    }

    /** Réinitialisation du mot de passe d'un utilisateur par un administrateur. */
    public void resetPassword(Session admin, String username, char[] newPassword)
            throws AuthenticationException, KeyStorageException {
        requireAdmin(admin);
        UserAccount account = requireAccount(username);
        checkPasswordPolicy(newPassword);
        account.changePasswordHash(hasher.hash(newPassword), now());
        account.unlock();
        store.save(account);
        accessControl.logSecurityEvent(admin.getUsername(), "PASSWORD_RESET: " + account.getUsername());
    }

    // ------------------------------------------------------------------
    // Outils internes
    // ------------------------------------------------------------------

    private UserAccount buildAccount(String username, char[] password, UserRole role, String createdBy)
            throws AuthenticationException {
        String normalized;
        try {
            normalized = UserAccount.normalizeUsername(username);
        } catch (IllegalArgumentException e) {
            throw new AuthenticationException(Reason.INVALID_INPUT, e.getMessage());
        }
        if (role == null) {
            throw new AuthenticationException(Reason.INVALID_INPUT, "Le rôle est obligatoire");
        }
        checkPasswordPolicy(password);
        return new UserAccount(normalized, role, hasher.hash(password), createdBy);
    }

    private void checkPasswordPolicy(char[] password) throws AuthenticationException {
        if (password == null || password.length == 0) {
            throw new AuthenticationException(Reason.INVALID_INPUT, "Le mot de passe est obligatoire");
        }
        PasswordValidator.ValidationResult result = passwordValidator.validate(password);
        if (!result.isValid()) {
            throw new AuthenticationException(Reason.INVALID_INPUT, result.getMessage());
        }
    }

    private void requireAdmin(Session session) throws AuthenticationException, KeyStorageException {
        validateSession(session);
        if (!accessControl.hasPermission(session.getUser(), KeyOperation.MANAGE_USERS)) {
            accessControl.logSecurityEvent(session.getUsername(),
                "ACCESS_DENIED: gestion des comptes réservée aux administrateurs");
            throw new AuthenticationException(Reason.NOT_AUTHORIZED,
                "Action réservée aux administrateurs");
        }
    }

    private UserAccount requireAccount(String username)
            throws AuthenticationException, KeyStorageException {
        return findQuietly(username).orElseThrow(() ->
            new AuthenticationException(Reason.INVALID_INPUT, "Compte introuvable : " + username));
    }

    private Optional<UserAccount> findQuietly(String username) throws KeyStorageException {
        try {
            return store.find(UserAccount.normalizeUsername(username));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private long countActiveAdmins() throws KeyStorageException {
        return store.findAll().stream()
            .filter(a -> a.getRole() == UserRole.ADMIN && a.isEnabled())
            .count();
    }

    /** Nom affichable dans le journal sans risque d'injection de lignes. */
    private static String safeName(String username) {
        if (username == null) {
            return "?";
        }
        String cleaned = username.replaceAll("[\\r\\n|]", "_");
        return cleaned.length() > 40 ? cleaned.substring(0, 40) : cleaned;
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock);
    }

    public Duration getSessionTimeout() {
        return sessionTimeout;
    }

    public int getMaxAttempts() {
        return maxAttempts;
    }
}
