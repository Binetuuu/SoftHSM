package com.tdsi.softhsm.lifecycle;

import com.tdsi.softhsm.model.enums.KeyStatus;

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

/**
 * Une ligne de l'historique d'une clé (Module 8) : qui a changé le statut,
 * quand, de quoi vers quoi, et pourquoi.
 *
 * L'historique est conservé même si la clé est ensuite supprimée.
 */
public final class StatusChange {

    /** Nature de l'événement. */
    public enum Type {
        /** Changement de statut (révocation, compromission, désactivation...) */
        STATUS_CHANGE,
        /** Cette clé a été créée pour en remplacer une autre */
        CREATED_AS_REPLACEMENT,
        /** Une nouvelle clé a été créée pour remplacer celle-ci */
        REPLACEMENT_LINKED
    }

    private final String id;
    private final String keyId;
    private final Type type;
    private final KeyStatus from;
    private final KeyStatus to;
    private final String reason;
    private final String user;
    private final LocalDateTime at;
    private final String relatedKeyId;

    StatusChange(String keyId, Type type, KeyStatus from, KeyStatus to, String reason,
                 String user, LocalDateTime at, String relatedKeyId) {
        this(UUID.randomUUID().toString(), keyId, type, from, to, reason, user, at, relatedKeyId);
    }

    private StatusChange(String id, String keyId, Type type, KeyStatus from, KeyStatus to,
                         String reason, String user, LocalDateTime at, String relatedKeyId) {
        this.id = Objects.requireNonNull(id);
        this.keyId = Objects.requireNonNull(keyId);
        this.type = Objects.requireNonNull(type);
        this.from = from;
        this.to = to;
        this.reason = reason;
        this.user = user;
        this.at = Objects.requireNonNull(at);
        this.relatedKeyId = relatedKeyId;
    }

    byte[] serialize() {
        Properties p = new Properties();
        p.setProperty("id", id);
        p.setProperty("keyId", keyId);
        p.setProperty("type", type.name());
        if (from != null) p.setProperty("from", from.name());
        if (to != null) p.setProperty("to", to.name());
        if (reason != null) p.setProperty("reason", reason);
        if (user != null) p.setProperty("user", user);
        p.setProperty("at", at.toString());
        if (relatedKeyId != null) p.setProperty("relatedKeyId", relatedKeyId);
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            OutputStreamWriter w = new OutputStreamWriter(out, StandardCharsets.UTF_8);
            p.store(w, null);
            w.flush();
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static StatusChange deserialize(byte[] data) throws IOException {
        Properties p = new Properties();
        p.load(new InputStreamReader(new ByteArrayInputStream(data), StandardCharsets.UTF_8));
        String from = p.getProperty("from");
        String to = p.getProperty("to");
        return new StatusChange(p.getProperty("id"), p.getProperty("keyId"),
            Type.valueOf(p.getProperty("type")),
            from != null ? KeyStatus.valueOf(from) : null,
            to != null ? KeyStatus.valueOf(to) : null,
            p.getProperty("reason"), p.getProperty("user"),
            LocalDateTime.parse(p.getProperty("at")), p.getProperty("relatedKeyId"));
    }

    public String getId() { return id; }
    public String getKeyId() { return keyId; }
    public Type getType() { return type; }
    public KeyStatus getFrom() { return from; }
    public KeyStatus getTo() { return to; }
    public String getReason() { return reason; }
    public String getUser() { return user; }
    public LocalDateTime getAt() { return at; }
    public String getRelatedKeyId() { return relatedKeyId; }
}
