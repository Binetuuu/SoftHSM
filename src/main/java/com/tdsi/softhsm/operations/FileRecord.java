package com.tdsi.softhsm.operations;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.Objects;
import java.util.Properties;
import java.util.UUID;

/**
 * Entrée du registre des fichiers produits par SoftHSM : un fichier
 * chiffré, déchiffré ou signé.
 *
 * Le registre ne contient jamais le contenu du fichier, seulement
 * son emplacement et le contexte de l'opération (clé, utilisateur, date).
 */
public class FileRecord {

    /** Type de fichier produit. */
    public enum Kind {
        ENCRYPTED("Chiffré"),
        DECRYPTED("Déchiffré"),
        SIGNATURE("Signature");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        public String getLabel() {
            return label;
        }
    }

    private final String id;
    private final Kind kind;
    private final Path file;
    private final Path source;
    private final String keyId;
    private final String keyAlias;
    private final String owner;
    private final LocalDateTime createdAt;
    private final long size;

    FileRecord(Kind kind, Path file, Path source, String keyId, String keyAlias,
               String owner, LocalDateTime createdAt, long size) {
        this(UUID.randomUUID().toString(), kind, file, source, keyId, keyAlias, owner, createdAt, size);
    }

    private FileRecord(String id, Kind kind, Path file, Path source, String keyId, String keyAlias,
                       String owner, LocalDateTime createdAt, long size) {
        this.id = Objects.requireNonNull(id);
        this.kind = Objects.requireNonNull(kind);
        this.file = Objects.requireNonNull(file).toAbsolutePath().normalize();
        this.source = source != null ? source.toAbsolutePath().normalize() : null;
        this.keyId = keyId;
        this.keyAlias = keyAlias;
        this.owner = owner;
        this.createdAt = createdAt;
        this.size = size;
    }

    /** Le fichier est-il toujours présent sur le disque ? */
    public boolean exists() {
        return Files.isRegularFile(file);
    }

    byte[] serialize() {
        Properties p = new Properties();
        p.setProperty("id", id);
        p.setProperty("kind", kind.name());
        p.setProperty("file", file.toString());
        if (source != null) {
            p.setProperty("source", source.toString());
        }
        if (keyId != null) {
            p.setProperty("keyId", keyId);
        }
        if (keyAlias != null) {
            p.setProperty("keyAlias", keyAlias);
        }
        if (owner != null) {
            p.setProperty("owner", owner);
        }
        p.setProperty("createdAt", createdAt.toString());
        p.setProperty("size", Long.toString(size));
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            OutputStreamWriter w = new OutputStreamWriter(out, StandardCharsets.UTF_8);
            p.store(w, null);
            w.flush();
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static FileRecord deserialize(byte[] data) throws IOException {
        Properties p = new Properties();
        p.load(new InputStreamReader(new ByteArrayInputStream(data), StandardCharsets.UTF_8));
        String source = p.getProperty("source");
        return new FileRecord(
            p.getProperty("id"),
            Kind.valueOf(p.getProperty("kind")),
            Paths.get(p.getProperty("file")),
            source != null ? Paths.get(source) : null,
            p.getProperty("keyId"),
            p.getProperty("keyAlias"),
            p.getProperty("owner"),
            LocalDateTime.parse(p.getProperty("createdAt")),
            Long.parseLong(p.getProperty("size", "0")));
    }

    public String getId() { return id; }
    public Kind getKind() { return kind; }

    /** Fichier produit (chemin absolu). */
    public Path getFile() { return file; }

    /** Fichier d'origine : pour une signature, ce sont les données signées. */
    public Path getSource() { return source; }

    public String getKeyId() { return keyId; }
    public String getKeyAlias() { return keyAlias; }
    public String getOwner() { return owner; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public long getSize() { return size; }
}
