package com.tdsi.softhsm.storage;

import com.tdsi.softhsm.model.UserAccount;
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
 * Comptes utilisateurs enregistrés dans le KeyStore PKCS#12, chiffrés par
 * la KEK (AES-256-GCM), au même titre que les métadonnées des clés.
 *
 * Les comptes sont donc illisibles sans le mot de passe maître et sont
 * inclus dans les sauvegardes du KeyStore.
 */
public class KeyStoreUserAccountStore implements UserAccountStore {

    private static final Logger logger = LoggerFactory.getLogger(KeyStoreUserAccountStore.class);
    private static final String CATEGORY = "user";

    private final SecureKeyStorage storage;
    private final Map<String, UserAccount> cache = new LinkedHashMap<>();

    public KeyStoreUserAccountStore(SecureKeyStorage storage) throws KeyStorageException {
        this.storage = Objects.requireNonNull(storage);
        reload();
    }

    /** Relit tous les comptes depuis le KeyStore (ex. après une restauration). */
    public synchronized void reload() throws KeyStorageException {
        cache.clear();
        for (Map.Entry<String, byte[]> e : storage.loadRecords(CATEGORY).entrySet()) {
            try {
                UserAccount account = UserAccount.deserialize(e.getValue());
                cache.put(account.getUsername(), account);
            } catch (Exception ex) {
                logger.warn("Compte illisible ignoré : {}", e.getKey());
            } finally {
                Arrays.fill(e.getValue(), (byte) 0);
            }
        }
    }

    @Override
    public synchronized Optional<UserAccount> find(String username) {
        if (username == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(cache.get(username.trim().toLowerCase()));
    }

    @Override
    public synchronized List<UserAccount> findAll() {
        List<UserAccount> all = new ArrayList<>(cache.values());
        all.sort(Comparator.comparing(UserAccount::getUsername));
        return all;
    }

    @Override
    public synchronized void save(UserAccount account) throws KeyStorageException {
        byte[] data = account.serialize();
        try {
            storage.storeRecord(CATEGORY, account.getUsername(), data);
            cache.put(account.getUsername(), account);
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    @Override
    public synchronized void delete(String username) throws KeyStorageException {
        String normalized = UserAccount.normalizeUsername(username);
        storage.deleteRecord(CATEGORY, normalized);
        cache.remove(normalized);
    }
}
