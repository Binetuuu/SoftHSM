package com.tdsi.softhsm.auth;

import com.tdsi.softhsm.model.User;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Session ouverte après une connexion réussie.
 *
 * La session expire après une période d'inactivité : chaque action
 * réussie repousse l'échéance ({@link #touch}).
 */
public class Session {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final String sessionId;
    private final User user;
    private final LocalDateTime openedAt;
    private LocalDateTime lastActivity;
    private boolean closed;

    Session(User user, LocalDateTime now) {
        byte[] id = new byte[16];
        RANDOM.nextBytes(id);
        this.sessionId = HexFormat.of().formatHex(id);
        this.user = Objects.requireNonNull(user);
        this.openedAt = now;
        this.lastActivity = now;
    }

    public boolean isExpired(LocalDateTime now, Duration timeout) {
        return closed || now.isAfter(lastActivity.plus(timeout));
    }

    void touch(LocalDateTime now) {
        this.lastActivity = now;
    }

    void close() {
        this.closed = true;
    }

    public boolean isClosed() { return closed; }
    public String getSessionId() { return sessionId; }
    public User getUser() { return user; }
    public String getUsername() { return user.getUsername(); }
    public LocalDateTime getOpenedAt() { return openedAt; }
    public LocalDateTime getLastActivity() { return lastActivity; }
}
