package com.tdsi.softhsm.storage;

import com.tdsi.softhsm.model.CryptographicKey;
import com.tdsi.softhsm.security.EncryptionException;
import com.tdsi.softhsm.security.KeyDerivationException;
import com.tdsi.softhsm.security.KeyDerivationService;
import com.tdsi.softhsm.security.KeyEncryptionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.KeyType;
import com.tdsi.softhsm.model.enums.KeyUsage;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStoreException;
import java.security.PublicKey;
import java.time.LocalDateTime;
import java.util.*;

/**
 * Gestionnaire de stockage sécurisé des clés cryptographiques.
 * 
 * Cette classe orchestre tous les composants de sécurité pour assurer :
 * - Le chiffrement des clés avant stockage
 * - La dérivation sécurisée de la clé maître depuis un mot de passe
 * - Le stockage dans un KeyStore protégé
 * - La gestion des métadonnées des clés
 * 
 * Architecture de sécurité :
 * 1. L'utilisateur fournit un mot de passe maître
 * 2. Le mot de passe est dérivé en clé maître via PBKDF2 (KeyDerivationService)
 * 3. Chaque clé sensible est chiffrée avec la clé maître via AES-GCM (KeyEncryptionService)
 * 4. Les clés chiffrées sont stockées dans un KeyStore PKCS12 (KeyStoreService)
 * 5. Le KeyStore lui-même est protégé par un mot de passe
 */
public class SecureKeyStorage {
    
    private static final Logger logger = LoggerFactory.getLogger(SecureKeyStorage.class);
    
    /**
     * Préfixe pour les alias de clés dans le KeyStore
     */
    private static final String KEY_ALIAS_PREFIX = "key_";
    
    /**
     * Alias spécial pour stocker le salt de dérivation de la clé maître
     */
    private static final String MASTER_SALT_ALIAS = "master_key_salt";
    
    /**
     * Algorithme par défaut pour les métadonnées
     */
    private static final String METADATA_ALGORITHM = "metadata";
    
    /**
     * Préfixe des entrées contenant les métadonnées chiffrées d'une clé.
     * Les métadonnées sont chiffrées par la KEK (AES-256-GCM) puis rangées
     * dans le même KeyStore : elles survivent au redémarrage et sont
     * incluses dans les sauvegardes.
     */
    private static final String META_ALIAS_PREFIX = "meta_";
    
    /**
     * Préfixe des enregistrements chiffrés génériques (ex. "rec_user_alice").
     */
    private static final String RECORD_ALIAS_PREFIX = "rec_";
    
    private final KeyStoreService keyStoreService;
    private final KeyEncryptionService encryptionService;
    private final KeyDerivationService derivationService;
    private final SecretKey masterKey;
    private final Map<String, KeyMetadata> metadataCache;
    private final char[] metadataEntryPassword;
    
    /**
     * Constructeur - Initialise le stockage sécurisé avec un mot de passe maître
     * 
     * @param keystorePath Chemin vers le fichier KeyStore
     * @param keystorePassword Mot de passe du KeyStore
     * @param masterPassword Mot de passe maître pour dériver la clé de chiffrement
     * @throws KeyStorageException Si l'initialisation échoue
     */
    public SecureKeyStorage(Path keystorePath, char[] keystorePassword, char[] masterPassword) 
            throws KeyStorageException {
        Objects.requireNonNull(keystorePath, "Le chemin du KeyStore ne peut pas être null");
        Objects.requireNonNull(keystorePassword, "Le mot de passe du KeyStore ne peut pas être null");
        Objects.requireNonNull(masterPassword, "Le mot de passe maître ne peut pas être null");
        
        try {
            // Initialiser les services
            this.keyStoreService = new KeyStoreService(keystorePath, keystorePassword);
            this.encryptionService = new KeyEncryptionService();
            this.derivationService = new KeyDerivationService();
            this.metadataCache = new HashMap<>();
            this.metadataEntryPassword = keystorePassword.clone();
            
            // Dériver ou récupérer la clé maître
            this.masterKey = initializeMasterKey(masterPassword);
            
            // Recharger les métadonnées persistées
            loadAllMetadata();
            
            logger.info("SecureKeyStorage initialisé avec succès");
            
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de l'initialisation du stockage sécurisé", e);
        }
    }
    
    /**
     * Initialise la clé maître depuis le mot de passe
     * Si un salt existe déjà dans le KeyStore, il est réutilisé.
     * Sinon, un nouveau salt est généré et stocké.
     * 
     * @param masterPassword Mot de passe maître
     * @return Clé maître dérivée
     * @throws KeyStorageException Si l'initialisation échoue
     */
    private SecretKey initializeMasterKey(char[] masterPassword) throws KeyStorageException {
        try {
            byte[] salt;
            
            // Vérifier si un salt existe déjà
            if (keyStoreService.containsAlias(MASTER_SALT_ALIAS)) {
                // Récupérer le salt existant
                SecretKey saltKey = keyStoreService.getSecretKey(MASTER_SALT_ALIAS, masterPassword);
                byte[] paddedSalt = saltKey.getEncoded();
                // Extraire le salt original (32 bytes)
                salt = new byte[32];
                System.arraycopy(paddedSalt, 0, salt, 0, 32);
                logger.debug("Salt maître existant récupéré");
            } else {
                // Générer un nouveau salt
                salt = derivationService.generateSalt();
                
                // Stocker le salt dans le KeyStore
                // Créer une clé AES valide de 32 bytes pour stocker le salt
                byte[] paddedSalt = new byte[32]; // AES-256 nécessite 32 bytes
                System.arraycopy(salt, 0, paddedSalt, 0, salt.length);
                
                javax.crypto.spec.SecretKeySpec saltKey = 
                    new javax.crypto.spec.SecretKeySpec(paddedSalt, "AES");
                keyStoreService.storeSecretKey(MASTER_SALT_ALIAS, saltKey, masterPassword);
                
                logger.debug("Nouveau salt maître généré et stocké");
            }
            
            // Dériver la clé maître depuis le mot de passe et le salt
            byte[] derivedKeyBytes = derivationService.deriveKey(masterPassword, salt);
            SecretKey masterKey = encryptionService.createKeyFromDerived(derivedKeyBytes);
            
            // Effacer les données sensibles
            Arrays.fill(derivedKeyBytes, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            
            logger.info("Clé maître initialisée avec succès");
            return masterKey;
            
        } catch (KeyStoreException | KeyDerivationException | EncryptionException e) {
            throw new KeyStorageException("Échec de l'initialisation de la clé maître", e);
        }
    }
    
    /**
     * Stocke une clé cryptographique de manière sécurisée
     * 
     * @param key Métadonnées de la clé à stocker
     * @param secretKey La clé secrète à protéger
     * @param keyPassword Mot de passe pour protéger cette clé spécifique
     * @throws KeyStorageException Si le stockage échoue
     */
    public void storeKey(CryptographicKey key, SecretKey secretKey, char[] keyPassword) 
            throws KeyStorageException {
        storeKey(key, secretKey, keyPassword, null);
    }
    
    /**
     * Stocke une clé et, pour une paire asymétrique, sa clé publique.
     * La clé publique n'est pas secrète : elle est conservée (encodage X.509)
     * dans les métadonnées chiffrées afin de pouvoir vérifier des signatures,
     * chiffrer pour le propriétaire ou l'exporter sans déchiffrer la clé privée.
     *
     * @param publicKey clé publique de la paire, ou null pour une clé symétrique
     */
    public void storeKey(CryptographicKey key, SecretKey secretKey, char[] keyPassword,
                         PublicKey publicKey) throws KeyStorageException {
        Objects.requireNonNull(key, "La clé ne peut pas être null");
        Objects.requireNonNull(secretKey, "La clé secrète ne peut pas être null");
        Objects.requireNonNull(keyPassword, "Le mot de passe de la clé ne peut pas être null");
        
        try {
            // Générer l'alias pour cette clé
            String alias = generateAlias(key.getId());
            
            // Vérifier si la clé existe déjà
            if (keyStoreService.containsAlias(alias)) {
                throw new KeyStorageException("Une clé avec l'ID " + key.getId() + " existe déjà");
            }
            
            // Chiffrer la clé avec la clé maître
            KeyEncryptionService.EncryptedData encryptedKey = 
                encryptionService.encryptKey(secretKey, masterKey);
            
            // Convertir les données chiffrées en SecretKey pour stockage dans le KeyStore
            byte[] combinedData = encryptedKey.toCombinedArray();
            
            // Stocker la taille originale dans les 4 premiers bytes
            byte[] sizeHeader = new byte[4];
            sizeHeader[0] = (byte) (combinedData.length >>> 24);
            sizeHeader[1] = (byte) (combinedData.length >>> 16);
            sizeHeader[2] = (byte) (combinedData.length >>> 8);
            sizeHeader[3] = (byte) combinedData.length;
            
            // Créer le payload avec header + données + padding pour AES
            byte[] payload = new byte[sizeHeader.length + combinedData.length];
            System.arraycopy(sizeHeader, 0, payload, 0, sizeHeader.length);
            System.arraycopy(combinedData, 0, payload, sizeHeader.length, combinedData.length);
            
            // Padder à une taille AES valide (multiple de 32)
            int paddedSize = ((payload.length + 31) / 32) * 32;
            byte[] paddedData = new byte[paddedSize];
            System.arraycopy(payload, 0, paddedData, 0, payload.length);
            
            javax.crypto.spec.SecretKeySpec wrappedKey = 
                new javax.crypto.spec.SecretKeySpec(paddedData, "AES");
            
            // Stocker dans le KeyStore
            keyStoreService.storeSecretKey(alias, wrappedKey, keyPassword);
            
            // Construire et persister les métadonnées (chiffrées par la KEK)
            KeyMetadata metadata = KeyMetadata.from(key,
                publicKey != null ? publicKey.getEncoded() : null);
            try {
                persistMetadata(metadata);
            } catch (KeyStorageException e) {
                // Annuler : pas de clé sans métadonnées
                keyStoreService.deleteEntry(alias);
                throw e;
            }
            metadataCache.put(key.getId(), metadata);
            
            // Nettoyer les données sensibles
            encryptedKey.clear();
            Arrays.fill(combinedData, (byte) 0);
            Arrays.fill(paddedData, (byte) 0);
            
            logger.info("Clé stockée avec succès : {}", key.getId());
            
        } catch (KeyStoreException | EncryptionException e) {
            throw new KeyStorageException("Échec du stockage de la clé : " + key.getId(), e);
        }
    }
    
    /**
     * Récupère une clé cryptographique depuis le stockage sécurisé
     * 
     * @param keyId ID de la clé à récupérer
     * @param keyPassword Mot de passe de protection de la clé
     * @return La clé déchiffrée
     * @throws KeyStorageException Si la récupération échoue
     */
    public SecretKey retrieveKey(String keyId, char[] keyPassword) throws KeyStorageException {
        Objects.requireNonNull(keyId, "L'ID de la clé ne peut pas être null");
        Objects.requireNonNull(keyPassword, "Le mot de passe de la clé ne peut pas être null");
        
        try {
            String alias = generateAlias(keyId);
            
            // Vérifier que la clé existe
            if (!keyStoreService.containsAlias(alias)) {
                throw new KeyStorageException("Aucune clé trouvée avec l'ID : " + keyId);
            }
            
            // Récupérer la clé chiffrée depuis le KeyStore
            SecretKey wrappedKey = keyStoreService.getSecretKey(alias, keyPassword);
            byte[] paddedData = wrappedKey.getEncoded();
            
            // Récupérer la taille originale depuis l'header
            int originalSize = ((paddedData[0] & 0xFF) << 24) |
                              ((paddedData[1] & 0xFF) << 16) |
                              ((paddedData[2] & 0xFF) << 8) |
                              (paddedData[3] & 0xFF);
            
            // Extraire les données originales (skip header de 4 bytes)
            byte[] combinedData = new byte[originalSize];
            System.arraycopy(paddedData, 4, combinedData, 0, originalSize);
            
            // Reconstruire les données chiffrées
            KeyEncryptionService.EncryptedData encryptedData = 
                KeyEncryptionService.EncryptedData.fromCombinedArray(combinedData);
            
            // Récupérer les métadonnées
            KeyMetadata metadata = metadataCache.get(keyId);
            if (metadata == null) {
                throw new KeyStorageException("Métadonnées introuvables pour la clé : " + keyId);
            }
            
            // Déchiffrer la clé
            SecretKey secretKey = encryptionService.decryptKey(
                encryptedData, 
                masterKey, 
                metadata.getJcaAlgorithmName()
            );
            
            // Nettoyer les données sensibles
            encryptedData.clear();
            Arrays.fill(combinedData, (byte) 0);
            Arrays.fill(paddedData, (byte) 0);
            
            logger.debug("Clé récupérée avec succès : {}", keyId);
            return secretKey;
            
        } catch (KeyStoreException | EncryptionException e) {
            throw new KeyStorageException("Échec de la récupération de la clé : " + keyId, e);
        }
    }
    
    /**
     * Vérifie si une clé existe dans le stockage
     * 
     * @param keyId ID de la clé à vérifier
     * @return true si la clé existe
     * @throws KeyStorageException Si la vérification échoue
     */
    public boolean keyExists(String keyId) throws KeyStorageException {
        Objects.requireNonNull(keyId, "L'ID de la clé ne peut pas être null");
        
        try {
            String alias = generateAlias(keyId);
            return keyStoreService.containsAlias(alias);
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la vérification de l'existence de la clé", e);
        }
    }
    
    /**
     * Supprime une clé du stockage
     * 
     * @param keyId ID de la clé à supprimer
     * @throws KeyStorageException Si la suppression échoue
     */
    public void deleteKey(String keyId) throws KeyStorageException {
        Objects.requireNonNull(keyId, "L'ID de la clé ne peut pas être null");
        
        try {
            String alias = generateAlias(keyId);
            
            if (!keyStoreService.containsAlias(alias)) {
                throw new KeyStorageException("Aucune clé trouvée avec l'ID : " + keyId);
            }
            
            keyStoreService.deleteEntry(alias);
            String metaAlias = META_ALIAS_PREFIX + keyId;
            if (keyStoreService.containsAlias(metaAlias)) {
                keyStoreService.deleteEntry(metaAlias);
            }
            metadataCache.remove(keyId);
            
            logger.info("Clé supprimée : {}", keyId);
            
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la suppression de la clé : " + keyId, e);
        }
    }
    
    /**
     * Liste tous les ID de clés stockées
     * 
     * @return Liste des ID de clés
     * @throws KeyStorageException Si la liste ne peut pas être obtenue
     */
    public List<String> listKeyIds() throws KeyStorageException {
        try {
            List<String> allAliases = keyStoreService.listAliases();
            List<String> keyIds = new ArrayList<>();
            
            for (String alias : allAliases) {
                // Filtrer uniquement les alias de clés (pas le salt maître)
                if (alias.startsWith(KEY_ALIAS_PREFIX)) {
                    String keyId = alias.substring(KEY_ALIAS_PREFIX.length());
                    keyIds.add(keyId);
                }
            }
            
            return keyIds;
            
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la liste des clés", e);
        }
    }
    
    /**
     * Obtient les métadonnées d'une clé sans la déchiffrer
     * 
     * @param keyId ID de la clé
     * @return Métadonnées de la clé
     * @throws KeyStorageException Si les métadonnées sont introuvables
     */
    public KeyMetadata getKeyMetadata(String keyId) throws KeyStorageException {
        Objects.requireNonNull(keyId, "L'ID de la clé ne peut pas être null");
        
        KeyMetadata metadata = metadataCache.get(keyId);
        if (metadata == null) {
            throw new KeyStorageException("Métadonnées introuvables pour la clé : " + keyId);
        }
        
        return metadata;
    }
    
    /**
     * Vérifie l'intégrité du KeyStore
     * 
     * @return true si le KeyStore est intègre
     */
    public boolean verifyIntegrity() {
        return keyStoreService.verifyIntegrity();
    }
    
    /**
     * Crée une sauvegarde du KeyStore
     * 
     * @param backupPath Chemin de la sauvegarde
     * @throws KeyStorageException Si la sauvegarde échoue
     */
    public void backup(Path backupPath) throws KeyStorageException {
        try {
            keyStoreService.backup(backupPath);
            logger.info("Sauvegarde créée : {}", backupPath);
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la sauvegarde", e);
        }
    }
    
    /**
     * Restaure le KeyStore depuis une sauvegarde
     * 
     * @param backupPath Chemin de la sauvegarde
     * @throws KeyStorageException Si la restauration échoue
     */
    public void restore(Path backupPath) throws KeyStorageException {
        try {
            keyStoreService.restore(backupPath);
            // Recharger les métadonnées de la sauvegarde
            metadataCache.clear();
            loadAllMetadata();
            logger.info("Restauration effectuée depuis : {}", backupPath);
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la restauration", e);
        }
    }
    
    /**
     * Obtient le nombre de clés stockées
     * 
     * @return Nombre de clés
     * @throws KeyStorageException Si le comptage échoue
     */
    public int getKeyCount() throws KeyStorageException {
        // Seules les entrées "key_" sont des clés utilisateur
        // (le salt maître et les entrées "meta_" sont exclus)
        return listKeyIds().size();
    }
    
    /**
     * Génère un alias pour le KeyStore à partir d'un ID de clé
     * 
     * @param keyId ID de la clé
     * @return Alias pour le KeyStore
     */
    private String generateAlias(String keyId) {
        return KEY_ALIAS_PREFIX + keyId;
    }
    
    /**
     * Chiffre les métadonnées avec la KEK et les range dans le KeyStore.
     */
    private void persistMetadata(KeyMetadata metadata) throws KeyStorageException {
        byte[] plain = metadata.serialize();
        try {
            storeEncryptedEntry(META_ALIAS_PREFIX + metadata.getKeyId(), plain);
        } catch (KeyStorageException e) {
            throw new KeyStorageException("Échec de l'enregistrement des métadonnées : "
                + metadata.getKeyId(), e);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }
    
    /**
     * Recharge en mémoire toutes les métadonnées présentes dans le KeyStore.
     * Une entrée illisible est ignorée (journalisée) sans bloquer le démarrage.
     */
    private void loadAllMetadata() throws KeyStorageException {
        for (Map.Entry<String, byte[]> e : readEncryptedEntries(META_ALIAS_PREFIX).entrySet()) {
            try {
                KeyMetadata metadata = KeyMetadata.deserialize(e.getValue());
                metadataCache.put(metadata.getKeyId(), metadata);
            } catch (Exception ex) {
                logger.warn("Métadonnées illisibles pour l'entrée {} : {}", e.getKey(), ex.getMessage());
            } finally {
                Arrays.fill(e.getValue(), (byte) 0);
            }
        }
        logger.info("{} fiche(s) de métadonnées rechargée(s)", metadataCache.size());
    }
    
    /**
     * Remplace les métadonnées d'une clé existante (ex. changement de statut).
     * La clé elle-même n'est pas modifiée.
     */
    public void updateMetadata(KeyMetadata metadata) throws KeyStorageException {
        if (metadata == null || !keyExists(metadata.getKeyId())) {
            throw new KeyStorageException("Clé introuvable : "
                + (metadata != null ? metadata.getKeyId() : null));
        }
        persistMetadata(metadata);
        metadataCache.put(metadata.getKeyId(), metadata);
    }
    
    // ------------------------------------------------------------------
    // Enregistrements chiffrés génériques (ex. comptes utilisateurs)
    // ------------------------------------------------------------------
    
    /**
     * Enregistre (ou remplace) un enregistrement chiffré par la KEK.
     *
     * @param category catégorie (ex. "user"), lettres minuscules uniquement
     * @param id       identifiant dans la catégorie
     * @param data     contenu en clair (non modifié par cette méthode)
     */
    public void storeRecord(String category, String id, byte[] data) throws KeyStorageException {
        Objects.requireNonNull(data, "Les données ne peuvent pas être null");
        storeEncryptedEntry(recordAlias(category, id), data);
    }
    
    /**
     * Lit tous les enregistrements d'une catégorie (contenu déchiffré).
     *
     * @return identifiant -> contenu en clair
     */
    public Map<String, byte[]> loadRecords(String category) throws KeyStorageException {
        String prefix = recordAlias(category, "");
        Map<String, byte[]> result = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> e : readEncryptedEntries(prefix).entrySet()) {
            result.put(e.getKey().substring(prefix.length()), e.getValue());
        }
        return result;
    }
    
    /** Supprime un enregistrement s'il existe. */
    public void deleteRecord(String category, String id) throws KeyStorageException {
        try {
            String alias = recordAlias(category, id);
            if (keyStoreService.containsAlias(alias)) {
                keyStoreService.deleteEntry(alias);
            }
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la suppression de l'enregistrement", e);
        }
    }
    
    private static String recordAlias(String category, String id) {
        Objects.requireNonNull(category, "La catégorie ne peut pas être null");
        Objects.requireNonNull(id, "L'identifiant ne peut pas être null");
        if (!category.matches("[a-z]+")) {
            throw new IllegalArgumentException("Catégorie invalide : " + category);
        }
        // Les alias PKCS#12 sont insensibles à la casse : on travaille en minuscules
        return RECORD_ALIAS_PREFIX + category + "_" + id.toLowerCase();
    }
    
    /** Chiffre (AES-256-GCM, KEK) puis range une entrée dans le KeyStore. */
    private void storeEncryptedEntry(String alias, byte[] plain) throws KeyStorageException {
        try {
            KeyEncryptionService.EncryptedData encrypted = encryptionService.encrypt(plain, masterKey);
            byte[] combined = encrypted.toCombinedArray();
            byte[] padded = pack(combined);
            if (keyStoreService.containsAlias(alias)) {
                keyStoreService.deleteEntry(alias);
            }
            keyStoreService.storeSecretKey(alias,
                new javax.crypto.spec.SecretKeySpec(padded, "AES"), metadataEntryPassword);
            encrypted.clear();
            Arrays.fill(combined, (byte) 0);
            Arrays.fill(padded, (byte) 0);
        } catch (KeyStoreException | EncryptionException e) {
            throw new KeyStorageException("Échec de l'enregistrement chiffré : " + alias, e);
        }
    }
    
    /** Lit et déchiffre toutes les entrées dont l'alias commence par le préfixe. */
    private Map<String, byte[]> readEncryptedEntries(String prefix) throws KeyStorageException {
        Map<String, byte[]> result = new LinkedHashMap<>();
        try {
            for (String alias : keyStoreService.listAliases()) {
                if (!alias.startsWith(prefix)) {
                    continue;
                }
                try {
                    byte[] padded = keyStoreService.getSecretKey(alias, metadataEntryPassword).getEncoded();
                    byte[] combined = unpack(padded);
                    KeyEncryptionService.EncryptedData encrypted =
                        KeyEncryptionService.EncryptedData.fromCombinedArray(combined);
                    result.put(alias, encryptionService.decrypt(encrypted, masterKey));
                    Arrays.fill(padded, (byte) 0);
                } catch (Exception e) {
                    logger.warn("Entrée chiffrée illisible {} : {}", alias, e.getMessage());
                }
            }
            return result;
        } catch (KeyStoreException e) {
            throw new KeyStorageException("Échec de la lecture des entrées chiffrées", e);
        }
    }
    
    /** En-tête de 4 octets (taille) + données, complété à un multiple de 32 octets. */
    private static byte[] pack(byte[] data) {
        int paddedSize = ((data.length + 4 + 31) / 32) * 32;
        byte[] out = new byte[paddedSize];
        out[0] = (byte) (data.length >>> 24);
        out[1] = (byte) (data.length >>> 16);
        out[2] = (byte) (data.length >>> 8);
        out[3] = (byte) data.length;
        System.arraycopy(data, 0, out, 4, data.length);
        return out;
    }
    
    private static byte[] unpack(byte[] padded) {
        int size = ((padded[0] & 0xFF) << 24) | ((padded[1] & 0xFF) << 16)
                 | ((padded[2] & 0xFF) << 8) | (padded[3] & 0xFF);
        return Arrays.copyOfRange(padded, 4, 4 + size);
    }
    
    /**
     * Nettoie les ressources et efface les données sensibles
     */
    public void close() {
        keyStoreService.close();
        metadataCache.clear();
        Arrays.fill(metadataEntryPassword, '\0');
        logger.debug("SecureKeyStorage fermé");
    }
    
    /**
     * Métadonnées d'une clé (jamais le matériel secret).
     * Sérialisées au format Properties (UTF-8) avant chiffrement.
     */
    public static class KeyMetadata {
        private final String keyId;
        private final String algorithm;
        private final KeyType keyType;
        private final LocalDateTime createdAt;
        private final String description;
        private final String alias;
        private final Integer keySize;
        private final String owner;
        private final KeyStatus status;
        private final LocalDateTime expiresAt;
        private final Set<KeyUsage> allowedUsages;
        private final byte[] publicKey;
        // Module 8 : dernier changement de statut et lien de remplacement
        private LocalDateTime statusChangedAt;
        private String statusChangedBy;
        private String statusReason;
        private String replacedBy;
        private String replaces;
        
        public KeyMetadata(String keyId, String algorithm, KeyType keyType,
                           LocalDateTime createdAt, String description) {
            this(keyId, algorithm, keyType, createdAt, description,
                 null, null, null, KeyStatus.ACTIVE, null, Collections.emptySet(), null);
        }
        
        public KeyMetadata(String keyId, String algorithm, KeyType keyType,
                           LocalDateTime createdAt, String description,
                           String alias, Integer keySize, String owner, KeyStatus status,
                           LocalDateTime expiresAt, Set<KeyUsage> allowedUsages, byte[] publicKey) {
            this.keyId = keyId;
            this.algorithm = algorithm;
            this.keyType = keyType;
            this.createdAt = createdAt;
            this.description = description;
            this.alias = alias;
            this.keySize = keySize;
            this.owner = owner;
            this.status = status != null ? status : KeyStatus.ACTIVE;
            this.expiresAt = expiresAt;
            EnumSet<KeyUsage> usages = EnumSet.noneOf(KeyUsage.class);
            if (allowedUsages != null) {
                usages.addAll(allowedUsages);
            }
            this.allowedUsages = Collections.unmodifiableSet(usages);
            this.publicKey = publicKey != null ? publicKey.clone() : null;
        }
        
        static KeyMetadata from(CryptographicKey key, byte[] publicKey) {
            return new KeyMetadata(
                key.getId(),
                key.getAlgorithm().name(),
                key.getKeyType(),
                key.getCreatedAt(),
                key.getDescription(),
                key.getAlias(),
                key.getKeySize() != null ? key.getKeySize() : key.getAlgorithm().getKeySize(),
                key.getOwner(),
                key.getStatus(),
                key.getExpiresAt(),
                key.getAllowedUsages(),
                publicKey
            );
        }
        
        byte[] serialize() {
            Properties p = new Properties();
            put(p, "keyId", keyId);
            put(p, "algorithm", algorithm);
            put(p, "keyType", keyType != null ? keyType.name() : null);
            put(p, "createdAt", createdAt != null ? createdAt.toString() : null);
            put(p, "description", description);
            put(p, "alias", alias);
            put(p, "keySize", keySize != null ? keySize.toString() : null);
            put(p, "owner", owner);
            put(p, "status", status.name());
            put(p, "expiresAt", expiresAt != null ? expiresAt.toString() : null);
            StringJoiner usages = new StringJoiner(",");
            allowedUsages.forEach(u -> usages.add(u.name()));
            put(p, "allowedUsages", usages.toString());
            put(p, "publicKey", publicKey != null ? Base64.getEncoder().encodeToString(publicKey) : null);
            put(p, "statusChangedAt", statusChangedAt != null ? statusChangedAt.toString() : null);
            put(p, "statusChangedBy", statusChangedBy);
            put(p, "statusReason", statusReason);
            put(p, "replacedBy", replacedBy);
            put(p, "replaces", replaces);
            try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                p.store(new java.io.OutputStreamWriter(out, StandardCharsets.UTF_8), null);
                return out.toByteArray();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        
        static KeyMetadata deserialize(byte[] data) throws IOException {
            Properties p = new Properties();
            p.load(new java.io.InputStreamReader(new ByteArrayInputStream(data), StandardCharsets.UTF_8));
            Set<KeyUsage> usages = EnumSet.noneOf(KeyUsage.class);
            String u = p.getProperty("allowedUsages", "");
            for (String name : u.split(",")) {
                if (!name.isBlank()) {
                    usages.add(KeyUsage.valueOf(name.trim()));
                }
            }
            String pk = p.getProperty("publicKey");
            KeyMetadata m = new KeyMetadata(
                p.getProperty("keyId"),
                p.getProperty("algorithm"),
                p.getProperty("keyType") != null ? KeyType.valueOf(p.getProperty("keyType")) : null,
                p.getProperty("createdAt") != null ? LocalDateTime.parse(p.getProperty("createdAt")) : null,
                p.getProperty("description"),
                p.getProperty("alias"),
                p.getProperty("keySize") != null ? Integer.valueOf(p.getProperty("keySize")) : null,
                p.getProperty("owner"),
                p.getProperty("status") != null ? KeyStatus.valueOf(p.getProperty("status")) : null,
                p.getProperty("expiresAt") != null ? LocalDateTime.parse(p.getProperty("expiresAt")) : null,
                usages,
                pk != null ? Base64.getDecoder().decode(pk) : null
            );
            String changedAt = p.getProperty("statusChangedAt");
            m.statusChangedAt = changedAt != null ? LocalDateTime.parse(changedAt) : null;
            m.statusChangedBy = p.getProperty("statusChangedBy");
            m.statusReason = p.getProperty("statusReason");
            m.replacedBy = p.getProperty("replacedBy");
            m.replaces = p.getProperty("replaces");
            return m;
        }
        
        private static void put(Properties p, String k, String v) {
            if (v != null) {
                p.setProperty(k, v);
            }
        }
        
        /**
         * Nom JCA de l'algorithme (ex. "AES", "RSA", "EC") à partir du nom
         * de l'énumération stocké (ex. "AES_256").
         */
        public String getJcaAlgorithmName() {
            try {
                return Algorithm.valueOf(algorithm).getAlgorithmName();
            } catch (IllegalArgumentException | NullPointerException e) {
                return algorithm;
            }
        }
        
        public String getKeyId() { return keyId; }
        public String getAlgorithm() { return algorithm; }
        public KeyType getKeyType() { return keyType; }
        public LocalDateTime getCreatedAt() { return createdAt; }
        public String getDescription() { return description; }
        public String getAlias() { return alias; }
        public Integer getKeySize() { return keySize; }
        public String getOwner() { return owner; }
        public KeyStatus getStatus() { return status; }
        public LocalDateTime getExpiresAt() { return expiresAt; }
        public Set<KeyUsage> getAllowedUsages() { return allowedUsages; }
        
        /** Clé publique encodée X.509 (SubjectPublicKeyInfo), ou null. */
        public byte[] getPublicKey() { return publicKey != null ? publicKey.clone() : null; }
        public boolean hasPublicKey() { return publicKey != null; }
        
        /** Date du dernier changement de statut (ex. date de compromission). */
        public LocalDateTime getStatusChangedAt() { return statusChangedAt; }
        /** Utilisateur ayant réalisé le dernier changement de statut. */
        public String getStatusChangedBy() { return statusChangedBy; }
        /** Motif du dernier changement de statut. */
        public String getStatusReason() { return statusReason; }
        /** Identifiant de la clé qui remplace celle-ci. */
        public String getReplacedBy() { return replacedBy; }
        /** Identifiant de la clé que celle-ci remplace. */
        public String getReplaces() { return replaces; }
        
        /** La date d'expiration est-elle dépassée ? */
        public boolean isPastExpiry(LocalDateTime now) {
            return expiresAt != null && now.isAfter(expiresAt);
        }
        
        /** Copie avec un nouveau statut, sa date, son auteur et son motif. */
        public KeyMetadata withStatus(KeyStatus newStatus, LocalDateTime at, String by, String reason) {
            KeyMetadata m = copy(newStatus);
            m.statusChangedAt = at;
            m.statusChangedBy = by;
            m.statusReason = reason;
            return m;
        }
        
        /** Copie avec le lien vers la clé de remplacement. */
        public KeyMetadata withReplacedBy(String newKeyId) {
            KeyMetadata m = copy(status);
            m.replacedBy = newKeyId;
            return m;
        }
        
        /** Copie avec le lien vers la clé remplacée. */
        public KeyMetadata withReplaces(String oldKeyId) {
            KeyMetadata m = copy(status);
            m.replaces = oldKeyId;
            return m;
        }
        
        private KeyMetadata copy(KeyStatus newStatus) {
            KeyMetadata m = new KeyMetadata(keyId, algorithm, keyType, createdAt, description,
                alias, keySize, owner, newStatus, expiresAt, allowedUsages, publicKey);
            m.statusChangedAt = statusChangedAt;
            m.statusChangedBy = statusChangedBy;
            m.statusReason = statusReason;
            m.replacedBy = replacedBy;
            m.replaces = replaces;
            return m;
        }
        
        @Override
        public String toString() {
            return "KeyMetadata{" +
                    "keyId='" + keyId + '\'' +
                    ", alias='" + alias + '\'' +
                    ", algorithm='" + algorithm + '\'' +
                    ", keyType=" + keyType +
                    ", status=" + status +
                    ", createdAt=" + createdAt +
                    ", expiresAt=" + expiresAt +
                    '}';
        }
    }
}
