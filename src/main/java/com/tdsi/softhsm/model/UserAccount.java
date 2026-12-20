package com.tdsi.softhsm.model;

import com.tdsi.softhsm.model.enums.UserRole;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Objects;
import java.util.Properties;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Compte utilisateur persistant (Module 11).
 *
 * Contient l'empreinte du mot de passe (jamais le mot de passe lui-même)
 * et l'état de sécurité du compte : activé ou non, nombre d'échecs de
 * connexion consécutifs, date de fin de blocage.
 */
public class UserAccount {

    /** 3 à 32 caractères : minuscules, chiffres, point, tiret, souligné. */
    private static final Pattern USERNAME_PATTERN = Pattern.compile("[a-z0-9._-]{3,32}");

    private final String userId;
    private final String username;
    private UserRole role;
    private String passwordHash;
    private boolean enabled;
    private final LocalDateTime createdAt;
    private final String createdBy;
    private int failedAttempts;
    private LocalDateTime lockedUntil;
    private LocalDateTime lastLoginAt;
    private LocalDateTime passwordChangedAt;

    public UserAccount(String username, UserRole role, String passwordHash, String createdBy) {
        this(UUID.randomUUID().toString(), username, role, passwordHash, true,
             LocalDateTime.now(), createdBy, 0, null, null, LocalDateTime.now());
    }

    private UserAccount(String userId, String username, UserRole role, String passwordHash,
                        boolean enabled, LocalDateTime createdAt, String createdBy,
                        int failedAttempts, LocalDateTime lockedUntil,
                        LocalDateTime lastLoginAt, LocalDateTime passwordChangedAt) {
        this.userId = Objects.requireNonNull(userId);
        this.username = normalizeUsername(username);
        this.role = Objects.requireNonNull(role, "Le rôle est obligatoire");
        this.passwordHash = Objects.requireNonNull(passwordHash);
        this.enabled = enabled;
        this.createdAt = createdAt;
        this.createdBy = createdBy;
        this.failedAttempts = failedAttempts;
        this.lockedUntil = lockedUntil;
        this.lastLoginAt = lastLoginAt;
        this.passwordChangedAt = passwordChangedAt;
    }

    /**
     * Met le nom en minuscules et vérifie son format.
     *
     * @throws IllegalArgumentException si le nom est invalide
     */
    public static String normalizeUsername(String username) {
        if (username == null) {
            throw new IllegalArgumentException("Le nom d'utilisateur est obligatoire");
        }
        String normalized = username.trim().toLowerCase();
        if (!USERNAME_PATTERN.matcher(normalized).matches()) {
            throw new IllegalArgumentException(
                "Nom d'utilisateur invalide : 3 à 32 caractères parmi a-z, 0-9, '.', '-', '_'");
        }
        return normalized;
    }

    /** Le compte est-il bloqué à l'instant donné ? */
    public boolean isLocked(LocalDateTime now) {
        return lockedUntil != null && now.isBefore(lockedUntil);
    }

    /** Enregistre un échec ; bloque le compte si le seuil est atteint. */
    public void recordFailedAttempt(LocalDateTime now, int maxAttempts, java.time.Duration lockDuration) {
        failedAttempts++;
        if (failedAttempts >= maxAttempts) {
            lockedUntil = now.plus(lockDuration);
            failedAttempts = 0;
        }
    }

    public void recordSuccessfulLogin(LocalDateTime now) {
        failedAttempts = 0;
        lockedUntil = null;
        lastLoginAt = now;
    }

    public void unlock() {
        failedAttempts = 0;
        lockedUntil = null;
    }

    public void changePasswordHash(String newHash, LocalDateTime now) {
        this.passwordHash = Objects.requireNonNull(newHash);
        this.passwordChangedAt = now;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public void setRole(UserRole role) {
        this.role = Objects.requireNonNull(role);
    }

    /** Vue « session » du compte, utilisée par le contrôle d'accès RBAC. */
    public User toUser() {
        return new User(userId, username, role, createdAt, lastLoginAt, enabled);
    }

    // --- Sérialisation (le résultat est ensuite chiffré par la KEK) ---

    public byte[] serialize() {
        Properties p = new Properties();
        p.setProperty("userId", userId);
        p.setProperty("username", username);
        p.setProperty("role", role.name());
        p.setProperty("passwordHash", passwordHash);
        p.setProperty("enabled", Boolean.toString(enabled));
        put(p, "createdAt", createdAt);
        if (createdBy != null) {
            p.setProperty("createdBy", createdBy);
        }
        p.setProperty("failedAttempts", Integer.toString(failedAttempts));
        put(p, "lockedUntil", lockedUntil);
        put(p, "lastLoginAt", lastLoginAt);
        put(p, "passwordChangedAt", passwordChangedAt);
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            OutputStreamWriter writer = new OutputStreamWriter(out, StandardCharsets.UTF_8);
            p.store(writer, null);
            writer.flush();
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static UserAccount deserialize(byte[] data) throws IOException {
        Properties p = new Properties();
        p.load(new InputStreamReader(new ByteArrayInputStream(data), StandardCharsets.UTF_8));
        return new UserAccount(
            p.getProperty("userId"),
            p.getProperty("username"),
            UserRole.valueOf(p.getProperty("role")),
            p.getProperty("passwordHash"),
            Boolean.parseBoolean(p.getProperty("enabled", "true")),
            date(p, "createdAt"),
            p.getProperty("createdBy"),
            Integer.parseInt(p.getProperty("failedAttempts", "0")),
            date(p, "lockedUntil"),
            date(p, "lastLoginAt"),
            date(p, "passwordChangedAt"));
    }

    private static void put(Properties p, String key, LocalDateTime value) {
        if (value != null) {
            p.setProperty(key, value.toString());
        }
    }

    private static LocalDateTime date(Properties p, String key) {
        String v = p.getProperty(key);
        return v != null ? LocalDateTime.parse(v) : null;
    }

    // --- Accesseurs ---

    public String getUserId() { return userId; }
    public String getUsername() { return username; }
    public UserRole getRole() { return role; }
    public String getPasswordHash() { return passwordHash; }
    public boolean isEnabled() { return enabled; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public String getCreatedBy() { return createdBy; }
    public int getFailedAttempts() { return failedAttempts; }
    public LocalDateTime getLockedUntil() { return lockedUntil; }
    public LocalDateTime getLastLoginAt() { return lastLoginAt; }
    public LocalDateTime getPasswordChangedAt() { return passwordChangedAt; }

    /** N'affiche jamais l'empreinte du mot de passe. */
    @Override
    public String toString() {
        return "UserAccount{username='" + username + "', role=" + role
            + ", enabled=" + enabled + ", lockedUntil=" + lockedUntil + '}';
    }
}
