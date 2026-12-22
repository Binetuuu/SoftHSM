package com.tdsi.softhsm.storage;

import com.tdsi.softhsm.model.UserAccount;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/** Stockage de comptes en mémoire, pour les tests. */
public class InMemoryUserAccountStore implements UserAccountStore {
    private final Map<String, UserAccount> data = new TreeMap<>();
    public Optional<UserAccount> find(String u) { return Optional.ofNullable(data.get(u)); }
    public List<UserAccount> findAll() { return new ArrayList<>(data.values()); }
    public void save(UserAccount a) { data.put(a.getUsername(), a); }
    public void delete(String u) { data.remove(u); }
}
