package com.tdsi.softhsm.storage;

import com.tdsi.softhsm.model.UserAccount;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.security.PasswordHasher;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

class KeyStoreUserAccountStoreTest {

    @TempDir
    Path tempDir;

    private final char[] keystorePassword = "KeyStore_P@ss2026!".toCharArray();
    private final char[] masterPassword = "Master_P@ss2026!".toCharArray();

    @Test
    @DisplayName("Les comptes sont conservés chiffrés dans le KeyStore et rechargés au redémarrage")
    void accountsPersistAcrossRestart() throws Exception {
        Path ks = tempDir.resolve("users.p12");
        String hash = new PasswordHasher(100_000).hash("Alice_Secret#2026".toCharArray());

        SecureKeyStorage storage = new SecureKeyStorage(ks, keystorePassword, masterPassword);
        KeyStoreUserAccountStore store = new KeyStoreUserAccountStore(storage);
        UserAccount alice = new UserAccount("alice", UserRole.OPERATOR, hash, "admin");
        alice.recordFailedAttempt(LocalDateTime.now(), 5, Duration.ofMinutes(15));
        store.save(alice);
        store.save(new UserAccount("bob", UserRole.AUDITOR, hash, "admin"));
        assertEquals(0, storage.getKeyCount(), "Un compte n'est pas une clé");
        storage.close();

        // Le nom du compte et l'empreinte n'apparaissent pas en clair dans le fichier
        String raw = new String(Files.readAllBytes(ks), StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("pbkdf2-sha256"));
        assertFalse(raw.contains("OPERATOR"));

        SecureKeyStorage reopened = new SecureKeyStorage(ks, keystorePassword, masterPassword);
        KeyStoreUserAccountStore store2 = new KeyStoreUserAccountStore(reopened);
        assertEquals(2, store2.findAll().size());
        UserAccount back = store2.find("alice").orElseThrow();
        assertEquals(UserRole.OPERATOR, back.getRole());
        assertEquals(hash, back.getPasswordHash());
        assertEquals(1, back.getFailedAttempts());
        assertEquals(alice.getUserId(), back.getUserId());

        store2.delete("bob");
        assertTrue(store2.find("bob").isEmpty());
        reopened.close();

        SecureKeyStorage third = new SecureKeyStorage(ks, keystorePassword, masterPassword);
        assertEquals(1, new KeyStoreUserAccountStore(third).findAll().size());
        third.close();
    }
}
