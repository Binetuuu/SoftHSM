package com.tdsi.softhsm.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordHasherTest {

    private final PasswordHasher hasher = new PasswordHasher(100_000);

    @Test
    @DisplayName("Le bon mot de passe est accepté, un mauvais est refusé")
    void verifiesCorrectPasswordOnly() {
        String stored = hasher.hash("Correct_Horse#42".toCharArray());
        assertTrue(hasher.verify("Correct_Horse#42".toCharArray(), stored));
        assertFalse(hasher.verify("Correct_Horse#43".toCharArray(), stored));
        assertFalse(hasher.verify(new char[0], stored));
    }

    @Test
    @DisplayName("Le mot de passe n'apparaît pas dans l'empreinte et le format est documenté")
    void storedFormatDoesNotContainPassword() {
        String stored = hasher.hash("Correct_Horse#42".toCharArray());
        assertFalse(stored.contains("Correct_Horse"));
        String[] parts = stored.split("\\$");
        assertEquals(4, parts.length);
        assertEquals("pbkdf2-sha256", parts[0]);
        assertEquals("100000", parts[1]);
    }

    @Test
    @DisplayName("Deux hachages du même mot de passe diffèrent grâce au sel")
    void saltMakesHashesDifferent() {
        String a = hasher.hash("Correct_Horse#42".toCharArray());
        String b = hasher.hash("Correct_Horse#42".toCharArray());
        assertNotEquals(a, b);
    }

    @Test
    @DisplayName("Une empreinte créée avec un autre nombre d'itérations reste vérifiable")
    void verifiesHashWithOtherIterationCount() {
        String stored = new PasswordHasher(120_000).hash("Correct_Horse#42".toCharArray());
        assertTrue(hasher.verify("Correct_Horse#42".toCharArray(), stored));
    }

    @Test
    @DisplayName("Une empreinte malformée est refusée sans exception")
    void rejectsMalformedHash() {
        assertFalse(hasher.verify("x".toCharArray(), "n'importe quoi"));
        assertFalse(hasher.verify("x".toCharArray(), "pbkdf2-sha256$abc$$"));
        assertFalse(hasher.verify("x".toCharArray(), null));
    }
}
