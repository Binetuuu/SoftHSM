package com.tdsi.softhsm.lifecycle;

import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.SecureKeyStorage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Historique des changements de statut de toutes les clés.
 *
 * Chaque événement est un enregistrement séparé, chiffré par la KEK dans le
 * KeyStore. L'historique est en ajout seul : aucune méthode ne permet de
 * modifier ou d'effacer un événement.
 */
public class KeyHistory {

    private static final Logger logger = LoggerFactory.getLogger(KeyHistory.class);
    private static final String CATEGORY = "hist";

    private final SecureKeyStorage storage;
    private final List<StatusChange> events = new ArrayList<>();

    public KeyHistory(SecureKeyStorage storage) throws KeyStorageException {
        this.storage = Objects.requireNonNull(storage);
        reload();
    }

    /** Relit l'historique depuis le KeyStore (ex. après une restauration). */
    public synchronized void reload() throws KeyStorageException {
        events.clear();
        for (Map.Entry<String, byte[]> e : storage.loadRecords(CATEGORY).entrySet()) {
            try {
                events.add(StatusChange.deserialize(e.getValue()));
            } catch (Exception ex) {
                logger.warn("Événement d'historique illisible : {}", e.getKey());
            } finally {
                Arrays.fill(e.getValue(), (byte) 0);
            }
        }
        events.sort(Comparator.comparing(StatusChange::getAt));
    }

    synchronized void record(StatusChange change) throws KeyStorageException {
        byte[] data = change.serialize();
        try {
            storage.storeRecord(CATEGORY, change.getId(), data);
            events.add(change);
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    /** Événements d'une clé, du plus ancien au plus récent. */
    public synchronized List<StatusChange> forKey(String keyId) {
        return events.stream().filter(e -> e.getKeyId().equals(keyId)).toList();
    }

    /** Tous les événements, du plus ancien au plus récent. */
    public synchronized List<StatusChange> all() {
        return List.copyOf(events);
    }
}
