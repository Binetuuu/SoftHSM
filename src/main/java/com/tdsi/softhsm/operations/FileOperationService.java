package com.tdsi.softhsm.operations;

import com.tdsi.softhsm.auth.AuthenticationException;
import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.operations.KeyOperationException.Reason;
import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.SecureKeyStorage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Objects;

/**
 * Opérations cryptographiques sur des fichiers, avec un dossier de travail
 * et un registre (menu « Mes fichiers »).
 *
 *   rapport.txt      --chiffrer-->    fichiers/rapport.txt.enc
 *   rapport.txt.enc  --déchiffrer-->  fichiers/rapport.txt
 *   rapport.txt      --signer-->      fichiers/rapport.txt.sig
 *
 * Un fichier existant n'est jamais écrasé : un suffixe (1), (2)... est ajouté.
 *
 * Chaque utilisateur ne voit que ses propres fichiers ; l'administrateur
 * voit tout. Les contrôles cryptographiques (rôle, statut, usage...) sont
 * ceux de {@link KeyOperationService}.
 */
public class FileOperationService {

    public static final String ENCRYPTED_EXT = ".enc";
    public static final String SIGNATURE_EXT = ".sig";

    private final KeyOperationService operations;
    private final FileRegistry registry;
    private final SecureKeyStorage storage;
    private final AuthenticationService authService;
    private final Path workDir;
    private final Clock clock;

    public FileOperationService(KeyOperationService operations, FileRegistry registry,
                                SecureKeyStorage storage, AuthenticationService authService,
                                Path workDir) {
        this(operations, registry, storage, authService, workDir, Clock.systemDefaultZone());
    }

    public FileOperationService(KeyOperationService operations, FileRegistry registry,
                                SecureKeyStorage storage, AuthenticationService authService,
                                Path workDir, Clock clock) {
        this.operations = Objects.requireNonNull(operations);
        this.registry = Objects.requireNonNull(registry);
        this.storage = Objects.requireNonNull(storage);
        this.authService = Objects.requireNonNull(authService);
        this.workDir = Objects.requireNonNull(workDir).toAbsolutePath().normalize();
        this.clock = Objects.requireNonNull(clock);
    }

    /** Résultat : l'opération cryptographique et le fichier produit. */
    public record FileResult(OperationResult operation, FileRecord record) { }

    // ------------------------------------------------------------------
    // Opérations
    // ------------------------------------------------------------------

    public FileResult encryptFile(Session session, String keyId, char[] keyPassword, Path input)
            throws KeyOperationException {
        byte[] data = read(input);
        OperationResult r = operations.encrypt(session, keyId, keyPassword, data);
        Path out = uniquePath(input.getFileName().toString() + ENCRYPTED_EXT);
        return new FileResult(r, save(session, FileRecord.Kind.ENCRYPTED, out, input, keyId, r.getOutput()));
    }

    public FileResult decryptFile(Session session, String keyId, char[] keyPassword, Path input)
            throws KeyOperationException {
        byte[] data = read(input);
        OperationResult r = operations.decrypt(session, keyId, keyPassword, data);
        String name = input.getFileName().toString();
        String restored = name.endsWith(ENCRYPTED_EXT)
            ? name.substring(0, name.length() - ENCRYPTED_EXT.length())
            : name + ".dechiffre";
        Path out = uniquePath(restored);
        return new FileResult(r, save(session, FileRecord.Kind.DECRYPTED, out, input, keyId, r.getOutput()));
    }

    public FileResult signFile(Session session, String keyId, char[] keyPassword, Path input)
            throws KeyOperationException {
        byte[] data = read(input);
        OperationResult r = operations.sign(session, keyId, keyPassword, data);
        Path out = uniquePath(input.getFileName().toString() + SIGNATURE_EXT);
        return new FileResult(r, save(session, FileRecord.Kind.SIGNATURE, out, input, keyId, r.getOutput()));
    }

    /** Vérifie la signature d'un fichier (aucun fichier n'est produit). */
    public OperationResult verifyFile(Session session, String keyId, Path data, Path signature)
            throws KeyOperationException {
        return operations.verify(session, keyId, read(data), read(signature));
    }

    // ------------------------------------------------------------------
    // Registre
    // ------------------------------------------------------------------

    /** Fichiers visibles par l'utilisateur : les siens, ou tous pour l'administrateur. */
    public List<FileRecord> listFiles(Session session) throws KeyOperationException {
        checkSession(session);
        boolean admin = session.getUser().getRole() == UserRole.ADMIN;
        return registry.all().stream()
            .filter(r -> admin || session.getUsername().equals(r.getOwner()))
            .toList();
    }

    /** Retire un fichier de la liste ; on peut aussi le supprimer du disque. */
    public void forget(Session session, FileRecord record, boolean deleteFile) throws KeyOperationException {
        checkSession(session);
        if (listFiles(session).stream().noneMatch(r -> r.getId().equals(record.getId()))) {
            throw new KeyOperationException(Reason.ACCESS_DENIED, "Ce fichier ne vous appartient pas.");
        }
        try {
            if (deleteFile) {
                Files.deleteIfExists(record.getFile());
            }
            registry.remove(record.getId());
        } catch (IOException | KeyStorageException e) {
            throw new KeyOperationException(Reason.INVALID_DATA, "Suppression impossible : " + e.getMessage(), e);
        }
    }

    public Path getWorkDir() {
        return workDir;
    }

    // ------------------------------------------------------------------
    // Outils
    // ------------------------------------------------------------------

    private FileRecord save(Session session, FileRecord.Kind kind, Path out, Path source,
                            String keyId, byte[] content) throws KeyOperationException {
        try {
            Files.createDirectories(workDir);
            Files.write(out, content);
            String alias = null;
            try {
                alias = storage.getKeyMetadata(keyId).getAlias();
            } catch (KeyStorageException ignored) {
                // l'alias est facultatif
            }
            FileRecord record = new FileRecord(kind, out, source, keyId, alias,
                session.getUsername(), LocalDateTime.now(clock), content.length);
            registry.add(record);
            return record;
        } catch (IOException | KeyStorageException e) {
            throw new KeyOperationException(Reason.INVALID_DATA,
                "Impossible d'écrire le fichier " + out + " : " + e.getMessage(), e);
        }
    }

    private static byte[] read(Path file) throws KeyOperationException {
        if (file == null || !Files.isRegularFile(file)) {
            throw new KeyOperationException(Reason.INVALID_DATA, "Fichier introuvable : " + file);
        }
        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new KeyOperationException(Reason.INVALID_DATA, "Lecture impossible : " + file, e);
        }
    }

    /** Chemin dans le dossier de travail, sans écraser un fichier existant. */
    private Path uniquePath(String fileName) {
        Path candidate = workDir.resolve(fileName);
        if (!Files.exists(candidate)) {
            return candidate;
        }
        int dot = fileName.indexOf('.');
        String base = dot > 0 ? fileName.substring(0, dot) : fileName;
        String ext = dot > 0 ? fileName.substring(dot) : "";
        for (int i = 1; ; i++) {
            candidate = workDir.resolve(base + " (" + i + ")" + ext);
            if (!Files.exists(candidate)) {
                return candidate;
            }
        }
    }

    private void checkSession(Session session) throws KeyOperationException {
        try {
            authService.validateSession(session);
        } catch (AuthenticationException | KeyStorageException e) {
            throw new KeyOperationException(Reason.SESSION_INVALID, e.getMessage(), e);
        }
    }
}
