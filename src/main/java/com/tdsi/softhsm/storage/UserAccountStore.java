package com.tdsi.softhsm.storage;

import com.tdsi.softhsm.model.UserAccount;

import java.util.List;
import java.util.Optional;

/**
 * Stockage des comptes utilisateurs (Module 11).
 */
public interface UserAccountStore {

    Optional<UserAccount> find(String username) throws KeyStorageException;

    List<UserAccount> findAll() throws KeyStorageException;

    /** Crée ou met à jour le compte. */
    void save(UserAccount account) throws KeyStorageException;

    void delete(String username) throws KeyStorageException;
}
