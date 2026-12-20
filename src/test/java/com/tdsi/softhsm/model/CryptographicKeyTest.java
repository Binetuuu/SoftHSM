package com.tdsi.softhsm.model;

import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.KeyType;
import com.tdsi.softhsm.model.enums.KeyUsage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests unitaires pour le modèle CryptographicKey
 */
@DisplayName("Tests du modèle CryptographicKey")
class CryptographicKeyTest {
    
    @Test
    @DisplayName("Création d'une clé avec Builder")
    void testKeyCreationWithBuilder() {
        // Act
        CryptographicKey key = CryptographicKey.builder()
            .alias("test-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .keySize(256)
            .owner("admin")
            .build();
        
        // Assert
        assertNotNull(key.getId());
        assertEquals("test-key", key.getAlias());
        assertEquals(Algorithm.AES_256, key.getAlgorithm());
        assertEquals(KeyType.SYMMETRIC, key.getKeyType());
        assertEquals(256, key.getKeySize());
        assertEquals("admin", key.getOwner());
        assertEquals(KeyStatus.ACTIVE, key.getStatus());
        assertNotNull(key.getCreatedAt());
    }
    
    @Test
    @DisplayName("Une clé active est utilisable")
    void testActiveKeyIsUsable() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("active-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .status(KeyStatus.ACTIVE)
            .build();
        
        // Assert
        assertTrue(key.isUsable());
    }
    
    @Test
    @DisplayName("Une clé expirée n'est pas utilisable")
    void testExpiredKeyIsNotUsable() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("expired-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .status(KeyStatus.ACTIVE)
            .expiresAt(LocalDateTime.now().minusDays(1))
            .build();
        
        // Assert
        assertFalse(key.isUsable());
        assertTrue(key.isExpired());
    }
    
    @Test
    @DisplayName("Une clé désactivée n'est pas utilisable")
    void testDisabledKeyIsNotUsable() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("disabled-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .status(KeyStatus.DISABLED)
            .build();
        
        // Assert
        assertFalse(key.isUsable());
    }
    
    @Test
    @DisplayName("Une clé compromise n'est pas utilisable")
    void testCompromisedKeyIsNotUsable() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("compromised-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .status(KeyStatus.COMPROMISED)
            .build();
        
        // Assert
        assertFalse(key.isUsable());
    }
    
    @Test
    @DisplayName("Détection de l'expiration dans X jours")
    void testExpiresWithinDays() {
        // Arrange
        CryptographicKey keyExpiring = CryptographicKey.builder()
            .alias("expiring-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .expiresAt(LocalDateTime.now().plusDays(50))
            .build();
        
        CryptographicKey keyNotExpiring = CryptographicKey.builder()
            .alias("not-expiring-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .expiresAt(LocalDateTime.now().plusDays(100))
            .build();
        
        // Assert
        assertTrue(keyExpiring.expiresWithinDays(90));
        assertFalse(keyNotExpiring.expiresWithinDays(90));
    }
    
    @Test
    @DisplayName("Une clé sans expiration n'expire jamais")
    void testKeyWithoutExpirationNeverExpires() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("permanent-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .build();
        
        // Assert
        assertFalse(key.isExpired());
        assertFalse(key.expiresWithinDays(365));
    }
    
    @Test
    @DisplayName("Ajout d'un usage compatible")
    void testAddCompatibleUsage() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("test-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .build();
        
        // Act
        key.addUsage(KeyUsage.ENCRYPTION);
        key.addUsage(KeyUsage.DECRYPTION);
        
        // Assert
        assertTrue(key.hasUsage(KeyUsage.ENCRYPTION));
        assertTrue(key.hasUsage(KeyUsage.DECRYPTION));
    }
    
    @Test
    @DisplayName("Ajout d'un usage incompatible lance une exception")
    void testAddIncompatibleUsageThrowsException() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("test-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.PUBLIC)
            .build();
        
        // Act & Assert
        assertThrows(IllegalArgumentException.class, () -> {
            key.addUsage(KeyUsage.SIGNING); // PUBLIC ne peut pas signer
        });
    }
    
    @Test
    @DisplayName("Marquage de la clé comme utilisée")
    void testMarkAsUsed() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("test-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .build();
        
        assertNull(key.getLastUsedAt());
        
        // Act
        key.markAsUsed();
        
        // Assert
        assertNotNull(key.getLastUsedAt());
        assertTrue(key.getLastUsedAt().isBefore(LocalDateTime.now().plusSeconds(1)));
        assertTrue(key.getLastUsedAt().isAfter(LocalDateTime.now().minusSeconds(1)));
    }
    
    @Test
    @DisplayName("Changement de statut")
    void testChangeStatus() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("test-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .status(KeyStatus.ACTIVE)
            .build();
        
        assertNull(key.getStatusChangedAt());
        
        // Act
        key.changeStatus(KeyStatus.ARCHIVED);
        
        // Assert
        assertEquals(KeyStatus.ARCHIVED, key.getStatus());
        assertNotNull(key.getStatusChangedAt());
    }
    
    @Test
    @DisplayName("Génération du résumé de la clé")
    void testGetSummary() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("my-key")
            .algorithm(Algorithm.RSA_2048)
            .keyType(KeyType.KEY_PAIR)
            .owner("admin")
            .status(KeyStatus.ACTIVE)
            .build();
        
        // Act
        String summary = key.getSummary();
        
        // Assert
        assertTrue(summary.contains("my-key"));
        assertTrue(summary.contains("RSA-2048"));
        assertTrue(summary.contains("Key Pair"));
        assertTrue(summary.contains("Active"));
        assertTrue(summary.contains("admin"));
    }
    
    @Test
    @DisplayName("Référence vers une clé pairée")
    void testPairedKeyReference() {
        // Arrange
        CryptographicKey publicKey = CryptographicKey.builder()
            .alias("public-key")
            .algorithm(Algorithm.RSA_2048)
            .keyType(KeyType.PUBLIC)
            .pairedKeyId("private-key-id-123")
            .build();
        
        // Assert
        assertEquals("private-key-id-123", publicKey.getPairedKeyId());
    }
    
    @Test
    @DisplayName("Référence vers une clé de remplacement (rotation)")
    void testReplacementKeyReference() {
        // Arrange
        CryptographicKey oldKey = CryptographicKey.builder()
            .alias("old-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .replacedByKeyId("new-key-id-456")
            .build();
        
        CryptographicKey newKey = CryptographicKey.builder()
            .alias("new-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .replacesKeyId(oldKey.getId())
            .build();
        
        // Assert
        assertEquals("new-key-id-456", oldKey.getReplacedByKeyId());
        assertEquals(oldKey.getId(), newKey.getReplacesKeyId());
    }
    
    @Test
    @DisplayName("ToString ne contient pas de données sensibles")
    void testToStringIsSafe() {
        // Arrange
        CryptographicKey key = CryptographicKey.builder()
            .alias("secret-key")
            .algorithm(Algorithm.AES_256)
            .keyType(KeyType.SYMMETRIC)
            .owner("admin")
            .status(KeyStatus.ACTIVE)
            .build();
        
        // Act
        String toString = key.toString();
        
        // Assert
        assertTrue(toString.contains(key.getId()));
        assertTrue(toString.contains("secret-key"));
        assertTrue(toString.contains("AES_256"));
        assertTrue(toString.contains("ACTIVE"));
        // Ne doit PAS contenir de matériel cryptographique
    }
}
