package com.tdsi.softhsm.core;

import com.tdsi.softhsm.model.CryptographicKey;
import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.KeyType;
import com.tdsi.softhsm.model.enums.KeyUsage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests unitaires pour le générateur de clés cryptographiques
 */
@DisplayName("Tests du générateur de clés")
class KeyGeneratorTest {
    
    private KeyGenerator keyGenerator;
    
    @BeforeEach
    void setUp() {
        keyGenerator = new KeyGenerator();
    }
    
    // ========== Tests des clés symétriques AES ==========
    
    @Test
    @DisplayName("Génération d'une clé AES-128")
    void testGenerateAES128() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-aes-128")
            .algorithm(Algorithm.AES_128)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertNotNull(result.getSecretKey());
        assertTrue(result.isSymmetric());
        assertFalse(result.isAsymmetric());
        
        // Vérifier les métadonnées
        CryptographicKey metadata = result.getMetadata();
        assertEquals("test-aes-128", metadata.getAlias());
        assertEquals(Algorithm.AES_128, metadata.getAlgorithm());
        assertEquals(KeyType.SYMMETRIC, metadata.getKeyType());
        assertEquals(128, metadata.getKeySize());
        assertEquals(KeyStatus.ACTIVE, metadata.getStatus());
        assertEquals("test-user", metadata.getOwner());
        
        // Vérifier la clé générée
        assertEquals("AES", result.getSecretKey().getAlgorithm());
        assertEquals(128 / 8, result.getSecretKey().getEncoded().length); // 128 bits = 16 bytes
    }
    
    @Test
    @DisplayName("Génération d'une clé AES-192")
    void testGenerateAES192() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-aes-192")
            .algorithm(Algorithm.AES_192)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(192, result.getMetadata().getKeySize());
        assertEquals(192 / 8, result.getSecretKey().getEncoded().length); // 192 bits = 24 bytes
    }
    
    @Test
    @DisplayName("Génération d'une clé AES-256")
    void testGenerateAES256() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-aes-256")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(256, result.getMetadata().getKeySize());
        assertEquals(256 / 8, result.getSecretKey().getEncoded().length); // 256 bits = 32 bytes
    }
    
    @Test
    @DisplayName("Génération d'une clé ChaCha20")
    void testGenerateChaCha20() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-chacha20")
            .algorithm(Algorithm.CHACHA20)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(Algorithm.CHACHA20, result.getMetadata().getAlgorithm());
        assertEquals(256, result.getMetadata().getKeySize());
        assertNotNull(result.getSecretKey());
    }
    
    @Test
    @DisplayName("Les clés symétriques ont les usages par défaut corrects")
    void testSymmetricKeyDefaultUsages() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-aes")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        CryptographicKey key = result.getMetadata();
        assertTrue(key.hasUsage(KeyUsage.ENCRYPTION));
        assertTrue(key.hasUsage(KeyUsage.DECRYPTION));
        assertTrue(key.hasUsage(KeyUsage.KEY_WRAPPING));
    }
    
    // ========== Tests des clés asymétriques RSA ==========
    
    @Test
    @DisplayName("Génération d'une paire RSA-2048")
    void testGenerateRSA2048() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-rsa-2048")
            .algorithm(Algorithm.RSA_2048)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertNotNull(result.getKeyPair());
        assertFalse(result.isSymmetric());
        assertTrue(result.isAsymmetric());
        
        // Vérifier les métadonnées
        CryptographicKey metadata = result.getMetadata();
        assertEquals(Algorithm.RSA_2048, metadata.getAlgorithm());
        assertEquals(KeyType.KEY_PAIR, metadata.getKeyType());
        assertEquals(2048, metadata.getKeySize());
        
        // Vérifier la paire de clés
        assertEquals("RSA", result.getKeyPair().getPublic().getAlgorithm());
        assertEquals("RSA", result.getKeyPair().getPrivate().getAlgorithm());
        assertNotNull(result.getKeyPair().getPublic().getEncoded());
        assertNotNull(result.getKeyPair().getPrivate().getEncoded());
    }
    
    @Test
    @DisplayName("Génération d'une paire RSA-3072")
    void testGenerateRSA3072() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-rsa-3072")
            .algorithm(Algorithm.RSA_3072)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(3072, result.getMetadata().getKeySize());
    }
    
    @Test
    @DisplayName("Génération d'une paire RSA-4096")
    void testGenerateRSA4096() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-rsa-4096")
            .algorithm(Algorithm.RSA_4096)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(4096, result.getMetadata().getKeySize());
    }
    
    // ========== Tests des courbes elliptiques ==========
    
    @Test
    @DisplayName("Génération d'une paire ECC P-256")
    void testGenerateECCP256() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-ecc-256")
            .algorithm(Algorithm.ECC_P256)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(Algorithm.ECC_P256, result.getMetadata().getAlgorithm());
        assertEquals(256, result.getMetadata().getKeySize());
        assertEquals("EC", result.getKeyPair().getPublic().getAlgorithm());
    }
    
    @Test
    @DisplayName("Génération d'une paire ECC P-384")
    void testGenerateECCP384() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-ecc-384")
            .algorithm(Algorithm.ECC_P384)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(384, result.getMetadata().getKeySize());
    }
    
    @Test
    @DisplayName("Génération d'une paire ECC P-521")
    void testGenerateECCP521() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-ecc-521")
            .algorithm(Algorithm.ECC_P521)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(521, result.getMetadata().getKeySize());
    }
    
    @Test
    @DisplayName("Génération d'une paire Ed25519")
    void testGenerateEd25519() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-ed25519")
            .algorithm(Algorithm.ED25519)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(Algorithm.ED25519, result.getMetadata().getAlgorithm());
        
        // Ed25519 est spécialisé pour la signature
        CryptographicKey key = result.getMetadata();
        assertTrue(key.hasUsage(KeyUsage.SIGNING));
        assertTrue(key.hasUsage(KeyUsage.VERIFICATION));
    }
    
    @Test
    @DisplayName("Génération d'une paire X25519")
    void testGenerateX25519() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-x25519")
            .algorithm(Algorithm.X25519)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess());
        assertEquals(Algorithm.X25519, result.getMetadata().getAlgorithm());
        
        // X25519 est spécialisé pour l'échange de clés
        CryptographicKey key = result.getMetadata();
        assertTrue(key.hasUsage(KeyUsage.KEY_AGREEMENT));
    }
    
    // ========== Tests des métadonnées ==========
    
    @Test
    @DisplayName("Génération avec date d'expiration")
    void testGenerateWithExpiration() {
        // Arrange
        LocalDateTime expiration = LocalDateTime.now().plusDays(365);
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-with-expiration")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .expirationDate(expiration)
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertNotNull(result.getMetadata().getExpiresAt());
        assertEquals(expiration, result.getMetadata().getExpiresAt());
        assertFalse(result.getMetadata().isExpired());
        assertTrue(result.getMetadata().expiresWithinDays(400));
    }
    
    @Test
    @DisplayName("Génération avec description")
    void testGenerateWithDescription() {
        // Arrange
        String description = "Clé de test pour le chiffrement des backups";
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-with-description")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .description(description)
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertEquals(description, result.getMetadata().getDescription());
    }
    
    @Test
    @DisplayName("Génération avec usages personnalisés")
    void testGenerateWithCustomUsages() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-custom-usages")
            .algorithm(Algorithm.RSA_2048)
            .owner("test-user")
            .allowedUsages(java.util.Set.of(KeyUsage.SIGNING, KeyUsage.VERIFICATION))
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        CryptographicKey key = result.getMetadata();
        assertTrue(key.hasUsage(KeyUsage.SIGNING));
        assertTrue(key.hasUsage(KeyUsage.VERIFICATION));
        assertFalse(key.hasUsage(KeyUsage.ENCRYPTION));
        assertFalse(key.hasUsage(KeyUsage.DECRYPTION));
    }
    
    @Test
    @DisplayName("Vérification de l'ID unique")
    void testUniqueIdGeneration() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-unique-id")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result1 = keyGenerator.generateKey(request);
        KeyGenerationResult result2 = keyGenerator.generateKey(request);
        
        // Assert
        assertNotNull(result1.getMetadata().getId());
        assertNotNull(result2.getMetadata().getId());
        assertNotEquals(result1.getMetadata().getId(), result2.getMetadata().getId());
    }
    
    @Test
    @DisplayName("Mesure du temps de génération")
    void testGenerationTime() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-timing")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.getGenerationTimeMs() >= 0);
        assertTrue(result.getGenerationTimeMs() < 5000); // Devrait être rapide (< 5 secondes)
    }
    
    // ========== Tests de validation ==========
    
    @Test
    @DisplayName("Échec si l'alias est manquant")
    void testFailureWhenAliasIsMissing() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .build();
        
        // Act & Assert
        assertThrows(IllegalArgumentException.class, request::validate);
    }
    
    @Test
    @DisplayName("Échec si l'algorithme est manquant")
    void testFailureWhenAlgorithmIsMissing() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-no-algo")
            .owner("test-user")
            .build();
        
        // Act & Assert
        assertThrows(IllegalArgumentException.class, request::validate);
    }
    
    @Test
    @DisplayName("Échec si le propriétaire est manquant")
    void testFailureWhenOwnerIsMissing() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-no-owner")
            .algorithm(Algorithm.AES_256)
            .build();
        
        // Act & Assert
        assertThrows(IllegalArgumentException.class, request::validate);
    }
    
    @Test
    @DisplayName("Échec si la date d'expiration est dans le passé")
    void testFailureWhenExpirationIsInPast() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-past-expiration")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .expirationDate(LocalDateTime.now().minusDays(1))
            .build();
        
        // Act & Assert
        assertThrows(IllegalArgumentException.class, request::validate);
    }
    
    // ========== Tests du caractère aléatoire ==========
    
    @Test
    @DisplayName("Les clés générées sont différentes à chaque fois")
    void testKeysAreDifferent() {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-randomness")
            .algorithm(Algorithm.AES_256)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result1 = keyGenerator.generateKey(request);
        KeyGenerationResult result2 = keyGenerator.generateKey(request);
        
        // Assert
        assertNotEquals(
            java.util.Arrays.toString(result1.getSecretKey().getEncoded()),
            java.util.Arrays.toString(result2.getSecretKey().getEncoded()),
            "Les clés générées devraient être différentes (SecureRandom)"
        );
    }
    
    // ========== Test paramétré pour tous les algorithmes ==========
    
    @ParameterizedTest
    @EnumSource(Algorithm.class)
    @DisplayName("Génération réussie pour tous les algorithmes")
    void testAllAlgorithms(Algorithm algorithm) {
        // Arrange
        KeyGenerationRequest request = KeyGenerationRequest.builder()
            .alias("test-" + algorithm.name().toLowerCase())
            .algorithm(algorithm)
            .owner("test-user")
            .build();
        
        // Act
        KeyGenerationResult result = keyGenerator.generateKey(request);
        
        // Assert
        assertTrue(result.isSuccess(), 
            "La génération devrait réussir pour " + algorithm);
        assertEquals(algorithm, result.getMetadata().getAlgorithm());
        assertEquals(algorithm.getKeySize(), result.getMetadata().getKeySize());
    }
}
