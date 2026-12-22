package com.tdsi.softhsm.auth;

import com.tdsi.softhsm.auth.AuthenticationException.Reason;
import com.tdsi.softhsm.model.UserAccount;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.security.PasswordHasher;
import com.tdsi.softhsm.storage.UserAccountStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class AuthenticationServiceTest {

    private static final char[] ADMIN_PWD = "Gk7#Ucad2026!rT".toCharArray();
    private static final char[] ALICE_PWD = "Bn4$Lacgaa2026!q".toCharArray();

    @TempDir
    Path tempDir;

    private MutableClock clock;
    private InMemoryStore store;
    private KeyAccessControl accessControl;
    private AuthenticationService auth;
    private Path auditLog;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
        store = new InMemoryStore();
        auditLog = tempDir.resolve("audit.log");
        accessControl = new KeyAccessControl(true, auditLog);
        auth = new AuthenticationService(store, new PasswordHasher(100_000), accessControl, clock,
            5, Duration.ofMinutes(15), Duration.ofMinutes(15));
    }

    private Session adminSession() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        return auth.login("admin", ADMIN_PWD.clone());
    }

    // ---------------- Premier démarrage ----------------

    @Test
    @DisplayName("Au premier démarrage un administrateur doit être créé, une seule fois")
    void initialAdminOnlyOnce() throws Exception {
        assertTrue(auth.needsInitialAdmin());
        UserAccount admin = auth.createInitialAdmin("Admin", ADMIN_PWD.clone());
        assertEquals("admin", admin.getUsername());
        assertEquals(UserRole.ADMIN, admin.getRole());
        assertFalse(auth.needsInitialAdmin());

        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.createInitialAdmin("autre", ADMIN_PWD.clone()));
        assertEquals(Reason.NOT_AUTHORIZED, e.getReason());
    }

    @Test
    @DisplayName("Le mot de passe est stocké haché, jamais en clair")
    void passwordIsNeverStoredInClear() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        UserAccount stored = store.find("admin").orElseThrow();
        assertFalse(stored.getPasswordHash().contains(new String(ADMIN_PWD)));
        assertTrue(stored.getPasswordHash().startsWith("pbkdf2-sha256$"));
        assertFalse(new String(stored.serialize(), StandardCharsets.UTF_8).contains(new String(ADMIN_PWD)));
    }

    @Test
    @DisplayName("Un mot de passe faible est refusé")
    void weakPasswordRejected() {
        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.createInitialAdmin("admin", "court".toCharArray()));
        assertEquals(Reason.INVALID_INPUT, e.getReason());
    }

    @Test
    @DisplayName("Un nom d'utilisateur invalide est refusé")
    void invalidUsernameRejected() {
        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.createInitialAdmin("a b", ADMIN_PWD.clone()));
        assertEquals(Reason.INVALID_INPUT, e.getReason());
    }

    // ---------------- Connexion ----------------

    @Test
    @DisplayName("Connexion réussie : session ouverte avec le rôle du compte")
    void loginSuccess() throws Exception {
        Session s = adminSession();
        assertEquals("admin", s.getUsername());
        assertEquals(UserRole.ADMIN, s.getUser().getRole());
        assertNotNull(store.find("admin").orElseThrow().getLastLoginAt());
    }

    @Test
    @DisplayName("Mauvais mot de passe et compte inconnu donnent le même message")
    void sameMessageForUnknownUserAndWrongPassword() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        AuthenticationException wrong = assertThrows(AuthenticationException.class,
            () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
        AuthenticationException unknown = assertThrows(AuthenticationException.class,
            () -> auth.login("inconnu", ADMIN_PWD.clone()));
        assertEquals(Reason.INVALID_CREDENTIALS, wrong.getReason());
        assertEquals(Reason.INVALID_CREDENTIALS, unknown.getReason());
        assertEquals(wrong.getMessage(), unknown.getMessage());
    }

    @Test
    @DisplayName("Le nom d'utilisateur est insensible à la casse")
    void usernameIsCaseInsensitive() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        assertEquals("admin", auth.login("ADMIN", ADMIN_PWD.clone()).getUsername());
    }

    // ---------------- Blocage anti force brute ----------------

    @Test
    @DisplayName("Le compte est bloqué après 5 échecs, même avec le bon mot de passe ensuite")
    void lockAfterFiveFailures() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        for (int i = 1; i <= 4; i++) {
            AuthenticationException e = assertThrows(AuthenticationException.class,
                () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
            assertEquals(Reason.INVALID_CREDENTIALS, e.getReason());
        }
        AuthenticationException fifth = assertThrows(AuthenticationException.class,
            () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
        assertEquals(Reason.ACCOUNT_LOCKED, fifth.getReason());

        AuthenticationException locked = assertThrows(AuthenticationException.class,
            () -> auth.login("admin", ADMIN_PWD.clone()));
        assertEquals(Reason.ACCOUNT_LOCKED, locked.getReason());
    }

    @Test
    @DisplayName("Le blocage se lève automatiquement après 15 minutes")
    void lockExpires() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        for (int i = 0; i < 5; i++) {
            assertThrows(AuthenticationException.class,
                () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
        }
        clock.advance(Duration.ofMinutes(14));
        assertThrows(AuthenticationException.class, () -> auth.login("admin", ADMIN_PWD.clone()));
        clock.advance(Duration.ofMinutes(2));
        assertNotNull(auth.login("admin", ADMIN_PWD.clone()));
    }

    @Test
    @DisplayName("Une connexion réussie remet le compteur d'échecs à zéro")
    void successResetsFailureCounter() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        for (int i = 0; i < 4; i++) {
            assertThrows(AuthenticationException.class,
                () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
        }
        auth.login("admin", ADMIN_PWD.clone());
        assertEquals(0, store.find("admin").orElseThrow().getFailedAttempts());
        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
        assertEquals(Reason.INVALID_CREDENTIALS, e.getReason());
    }

    @Test
    @DisplayName("Un administrateur peut débloquer un compte")
    void adminCanUnlock() throws Exception {
        Session admin = adminSession();
        auth.createUser(admin, "alice", ALICE_PWD.clone(), UserRole.USER);
        for (int i = 0; i < 5; i++) {
            assertThrows(AuthenticationException.class,
                () -> auth.login("alice", "Zz9#Faux2026!kp".toCharArray()));
        }
        auth.unlockUser(admin, "alice");
        assertNotNull(auth.login("alice", ALICE_PWD.clone()));
    }

    // ---------------- Session ----------------

    @Test
    @DisplayName("La session expire après 15 minutes d'inactivité")
    void sessionExpires() throws Exception {
        Session s = adminSession();
        clock.advance(Duration.ofMinutes(16));
        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.validateSession(s));
        assertEquals(Reason.SESSION_EXPIRED, e.getReason());
        assertTrue(s.isClosed());
    }

    @Test
    @DisplayName("Chaque action repousse l'expiration de la session")
    void activityExtendsSession() throws Exception {
        Session s = adminSession();
        for (int i = 0; i < 4; i++) {
            clock.advance(Duration.ofMinutes(10));
            auth.validateSession(s);
        }
        assertFalse(s.isClosed());
    }

    @Test
    @DisplayName("Après déconnexion, la session n'est plus valide")
    void logoutClosesSession() throws Exception {
        Session s = adminSession();
        auth.logout(s);
        assertThrows(AuthenticationException.class, () -> auth.validateSession(s));
    }

    // ---------------- Gestion des comptes ----------------

    @Test
    @DisplayName("L'administrateur crée un compte ; l'utilisateur se connecte avec son rôle")
    void adminCreatesUser() throws Exception {
        Session admin = adminSession();
        auth.createUser(admin, "alice", ALICE_PWD.clone(), UserRole.OPERATOR);
        Session alice = auth.login("alice", ALICE_PWD.clone());
        assertEquals(UserRole.OPERATOR, alice.getUser().getRole());
        assertEquals("admin", store.find("alice").orElseThrow().getCreatedBy());
    }

    @Test
    @DisplayName("Un non-administrateur ne peut pas créer de compte")
    void nonAdminCannotCreateUser() throws Exception {
        Session admin = adminSession();
        auth.createUser(admin, "alice", ALICE_PWD.clone(), UserRole.OPERATOR);
        Session alice = auth.login("alice", ALICE_PWD.clone());
        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.createUser(alice, "pirate", "Pr6#Intrus2026!x".toCharArray(), UserRole.ADMIN));
        assertEquals(Reason.NOT_AUTHORIZED, e.getReason());
        assertTrue(store.find("pirate").isEmpty());
    }

    @Test
    @DisplayName("Un nom déjà utilisé est refusé")
    void duplicateUserRejected() throws Exception {
        Session admin = adminSession();
        auth.createUser(admin, "alice", ALICE_PWD.clone(), UserRole.USER);
        assertThrows(AuthenticationException.class,
            () -> auth.createUser(admin, "ALICE", ALICE_PWD.clone(), UserRole.USER));
    }

    @Test
    @DisplayName("Un compte désactivé ne peut plus se connecter et perd sa session")
    void disabledAccount() throws Exception {
        Session admin = adminSession();
        auth.createUser(admin, "alice", ALICE_PWD.clone(), UserRole.USER);
        Session alice = auth.login("alice", ALICE_PWD.clone());
        auth.setUserEnabled(admin, "alice", false);

        assertThrows(AuthenticationException.class, () -> auth.validateSession(alice));
        AuthenticationException e = assertThrows(AuthenticationException.class,
            () -> auth.login("alice", ALICE_PWD.clone()));
        assertEquals(Reason.ACCOUNT_DISABLED, e.getReason());

        auth.setUserEnabled(admin, "alice", true);
        assertNotNull(auth.login("alice", ALICE_PWD.clone()));
    }

    @Test
    @DisplayName("Impossible de désactiver son propre compte ou le dernier administrateur")
    void cannotDisableSelfOrLastAdmin() throws Exception {
        Session admin = adminSession();
        assertThrows(AuthenticationException.class, () -> auth.setUserEnabled(admin, "admin", false));

        auth.createUser(admin, "root2", "Sd5#Racine2026!y".toCharArray(), UserRole.ADMIN);
        Session root2 = auth.login("root2", "Sd5#Racine2026!y".toCharArray());
        auth.setUserEnabled(root2, "admin", false);
        assertFalse(store.find("admin").orElseThrow().isEnabled());
    }

    @Test
    @DisplayName("Changer son mot de passe exige l'ancien")
    void changePassword() throws Exception {
        Session admin = adminSession();
        char[] nouveau = "Nv8#Change2026!w".toCharArray();
        assertThrows(AuthenticationException.class,
            () -> auth.changePassword(admin, "Zz9#Faux2026!kp".toCharArray(), nouveau.clone()));
        auth.changePassword(admin, ADMIN_PWD.clone(), nouveau.clone());
        assertThrows(AuthenticationException.class, () -> auth.login("admin", ADMIN_PWD.clone()));
        assertNotNull(auth.login("admin", nouveau.clone()));
    }

    // ---------------- Audit ----------------

    @Test
    @DisplayName("Les événements sont journalisés, jamais les mots de passe")
    void eventsAreAudited() throws Exception {
        auth.createInitialAdmin("admin", ADMIN_PWD.clone());
        for (int i = 0; i < 5; i++) {
            assertThrows(AuthenticationException.class,
                () -> auth.login("admin", "Zz9#Faux2026!kp".toCharArray()));
        }
        String log = Files.readString(auditLog, StandardCharsets.UTF_8);
        assertTrue(log.contains("ACCOUNT_CREATED"));
        assertTrue(log.contains("LOGIN_FAILED"));
        assertTrue(log.contains("ACCOUNT_LOCKED"));
        assertFalse(log.contains("Zz9#Faux2026!kp"));
        assertFalse(log.contains(new String(ADMIN_PWD)));
    }

    // ---------------- Outils de test ----------------

    static class InMemoryStore implements UserAccountStore {
        private final Map<String, UserAccount> data = new TreeMap<>();
        public Optional<UserAccount> find(String u) { return Optional.ofNullable(data.get(u)); }
        public List<UserAccount> findAll() { return new ArrayList<>(data.values()); }
        public void save(UserAccount a) { data.put(a.getUsername(), a); }
        public void delete(String u) { data.remove(u); }
    }

    static class MutableClock extends Clock {
        private Instant instant;
        MutableClock(Instant start) { this.instant = start; }
        void advance(Duration d) { instant = instant.plus(d); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return instant; }
    }
}
