package com.tdsi.softhsm.operations;

import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.SecureKeyStorage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Registre des fichiers produits (chiffrés, déchiffrés, signés).
 *
 * Il est enregistré dans le KeyStore, chiffré par la KEK : sans le mot
 * de passe maître, on ne peut même pas savoir quels fichiers existent.
 */
public class FileRegistry {

    private static final Logger logger = LoggerFactory.getLogger(FileRegistry.class);
    private static final String CATEGORY = "file";

    private final SecureKeyStorage storage;
    private final Map<String, FileRecord> records = new LinkedHashMap<>();

    public FileRegistry(SecureKeyStorage storage) throws KeyStorageException {
        this.storage = Objects.requireNonNull(storage);
        reload();
    }

    /** Relit le registre depuis le KeyStore (ex. après une restauration). */
    public synchronized void reload() throws KeyStorageException {
        records.clear();
        for (Map.Entry<String, byte[]> e : storage.loadRecords(CATEGORY).entrySet()) {
            try {
                FileRecord r = FileRecord.deserialize(e.getValue());
                records.put(r.getId(), r);
            } catch (Exception ex) {
                logger.warn("Entrée du registre de fichiers illisible : {}", e.getKey());
            } finally {
                Arrays.fill(e.getValue(), (byte) 0);
            }
        }
    }

    synchronized void add(FileRecord record) throws KeyStorageException {
        byte[] data = record.serialize();
        try {
            storage.storeRecord(CATEGORY, record.getId(), data);
            records.put(record.getId(), record);
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    /** Retire une entrée du registre (le fichier lui-même n'est pas supprimé). */
    public synchronized void remove(String id) throws KeyStorageException {
        storage.deleteRecord(CATEGORY, id);
        records.remove(id);
    }

    public synchronized Optional<FileRecord> find(String id) {
        return Optional.ofNullable(records.get(id));
    }

    /** Toutes les entrées, de la plus ancienne à la plus récente. */
    public synchronized List<FileRecord> all() {
        List<FileRecord> list = new ArrayList<>(records.values());
        list.sort(Comparator.comparing(FileRecord::getCreatedAt));
        return list;
    }
}
