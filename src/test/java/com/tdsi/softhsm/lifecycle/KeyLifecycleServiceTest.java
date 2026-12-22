package com.tdsi.softhsm.lifecycle;

import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.core.KeyGenerationRequest;
import com.tdsi.softhsm.core.KeyGenerationResult;
import com.tdsi.softhsm.core.KeyGenerator;
import com.tdsi.softhsm.model.CryptographicKey;
import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.operations.KeyOperationException;
import com.tdsi.softhsm.operations.KeyOperationException.Reason;
import com.tdsi.softhsm.operations.KeyOperationService;
import com.tdsi.softhsm.operations.OperationResult;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.security.PasswordHasher;
import com.tdsi.softhsm.storage.InMemoryUserAccountStore;
import com.tdsi.softhsm.storage.SecureKeyStorage;
import com.tdsi.softhsm.storage.SecureKeyStorage.KeyMetadata;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class KeyLifecycleServiceTest {

    private static final char[] KEY_PWD = "Cle_Secrete#2026".toCharArray();
    private static final char[] KS_PWD = "KeyStore_P@ss2026!".toCharArray();
    private static final char[] MASTER = "Master_P@ss2026!".toCharArray();
    private static final byte[] MESSAGE = "Contrat signé le 22/12".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path tempDir;

    private Path keystore;
    private Path auditLog;
    private SecureKeyStorage storage;
    private KeyAccessControl ac;
    private AuthenticationService auth;
    private KeyOperationService ops;
    private KeyLifecycleService lifecycle;
    private KeyGenerator generator;
    private Session admin;
    private Session oscar;   // opérateur
    private Session alice;   // utilisatrice, propriétaire des clés de test
    private Session bob;     // utilisateur
    private Session gaston;  // invité

    @BeforeEach
    void setUp() throws Exception {
        keystore = tempDir.resolve("cycle.p12");
        auditLog = tempDir.resolve("audit.log");
        storage = new SecureKeyStorage(keystore, KS_PWD.clone(), MASTER.clone());
        ac = new KeyAccessControl(true, auditLog);
        auth = new AuthenticationService(new InMemoryUserAccountStore(), new PasswordHasher(100_000),
            ac, java.time.Clock.systemDefaultZone(), 5, Duration.ofMinutes(15), Duration.ofMinutes(15));
        ops = new KeyOperationService(storage, ac, auth);
        generator = new KeyGenerator();
        generator.initializeSecurity(storage, ac);
        lifecycle = new KeyLifecycleService(storage, new KeyHistory(storage), ac, auth, generator);

        auth.createInitialAdmin("chef", "Chef_Racine#2026".toCharArray());
        admin = auth.login("chef", "Chef_Racine#2026".toCharArray());
        auth.createUser(admin, "oscar", "Oscar_Ops#2026x".toCharArray(), UserRole.OPERATOR);
        auth.createUser(admin, "alice", "Alice_Use#2026x".toCharArray(), UserRole.USER);
        auth.createUser(admin, "bob", "Bob_Usage#2026x".toCharArray(), UserRole.USER);
        auth.createUser(admin, "gaston", "Gaston_Vue#2026x".toCharArray(), UserRole.GUEST);
        oscar = auth.login("oscar", "Oscar_Ops#2026x".toCharArray());
        alice = auth.login("alice", "Alice_Use#2026x".toCharArray());
        bob = auth.login("bob", "Bob_Usage#2026x".toCharArray());
        gaston = auth.login("gaston", "Gaston_Vue#2026x".toCharArray());
    }

    @AfterEach
    void tearDown() {
        storage.close();
    }

    private String store(Algorithm algo, String alias, LocalDateTime createdAt, LocalDateTime expiresAt)
            throws Exception {
        KeyGenerationResult r = generator.generateKey(KeyGenerationRequest.builder()
            .alias(alias).algorithm(algo).owner("alice").build());
        CryptographicKey meta = r.getMetadata();
        if (createdAt != null) meta.setCreatedAt(createdAt);
        meta.setExpiresAt(expiresAt);
        if (r.isSymmetric()) {
            storage.storeKey(meta, r.getSecretKey(), KEY_PWD.clone());
        } else {
            SecretKey wrapped = new SecretKeySpec(r.getKeyPair().getPrivate().getEncoded(), algo.getAlgorithmName());
            storage.storeKey(meta, wrapped, KEY_PWD.clone(), r.getKeyPair().getPublic());
        }
        return meta.getId();
    }

    private String store(Algorithm algo, String alias) throws Exception {
        return store(algo, alias, null, null);
    }

    // ---------------- Compromission ----------------

    @Test
    @DisplayName("Compromission : blocage immédiat, date, motif et auteur enregistrés")
    void compromiseBlocksImmediately() throws Exception {
        String id = store(Algorithm.AES_256, "aes-paie");
        byte[] ct = ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE).getOutput();

        KeyMetadata m = lifecycle.declareCompromised(oscar, id, "Portable volé le 21/12");
        assertEquals(KeyStatus.COMPROMISED, m.getStatus());
        assertEquals("oscar", m.getStatusChangedBy());
        assertEquals("Portable volé le 21/12", m.getStatusReason());
        assertNotNull(m.getStatusChangedAt());
        assertEquals(KeyStatus.COMPROMISED, storage.getKeyMetadata(id).getStatus());

        for (var action : List.<org.junit.jupiter.api.function.Executable>of(
                () -> ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE),
                () -> ops.decrypt(alice, id, KEY_PWD.clone(), ct))) {
            KeyOperationException e = assertThrows(KeyOperationException.class, action);
            assertEquals(Reason.KEY_NOT_USABLE, e.getReason());
            assertTrue(e.getMessage().contains("Compromise"));
        }
    }

    @ParameterizedTest(name = "{0} est définitif")
    @EnumSource(value = KeyStatus.class, names = {"COMPROMISED", "LOST", "UNUSABLE"})
    void terminalStatusesCannotChange(KeyStatus terminal) throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        lifecycle.changeStatus(oscar, id, terminal, "incident");
        for (KeyStatus target : List.of(KeyStatus.ACTIVE, KeyStatus.DISABLED, KeyStatus.ARCHIVED)) {
            KeyOperationException e = assertThrows(KeyOperationException.class,
                () -> lifecycle.changeStatus(admin, id, target, "tentative"));
            assertEquals(Reason.INVALID_TRANSITION, e.getReason());
            assertTrue(e.getMessage().contains("définitif"));
        }
        assertEquals(terminal, storage.getKeyMetadata(id).getStatus());
    }

    // ---------------- Désactivation / réactivation ----------------

    @Test
    @DisplayName("Désactiver bloque, réactiver débloque ; l'historique garde les deux")
    void deactivateThenReactivate() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        lifecycle.deactivate(oscar, id, "Audit en cours");
        assertThrows(KeyOperationException.class, () -> ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE));

        lifecycle.reactivate(oscar, id, "Audit terminé");
        assertNotNull(ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE).getOutput());

        List<StatusChange> h = lifecycle.history(alice, id);
        assertEquals(2, h.size());
        assertEquals(KeyStatus.ACTIVE, h.get(0).getFrom());
        assertEquals(KeyStatus.DISABLED, h.get(0).getTo());
        assertEquals("Audit en cours", h.get(0).getReason());
        assertEquals(KeyStatus.ACTIVE, h.get(1).getTo());
        assertEquals("oscar", h.get(1).getUser());
    }

    @Test
    @DisplayName("Une clé dont la date est dépassée ne peut pas être réactivée")
    void cannotReactivateExpiredKey() throws Exception {
        String id = store(Algorithm.AES_256, "aes", LocalDateTime.now().minusDays(40),
            LocalDateTime.now().minusDays(1));
        lifecycle.deactivate(oscar, id, "pause");
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.reactivate(oscar, id, "reprise"));
        assertEquals(Reason.INVALID_TRANSITION, e.getReason());
        assertTrue(e.getMessage().contains("expiré"));
    }

    @Test
    @DisplayName("Le motif est obligatoire et nettoyé (une ligne)")
    void reasonIsMandatory() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.deactivate(oscar, id, "   "));
        assertEquals(Reason.INVALID_DATA, e.getReason());
        assertEquals(KeyStatus.ACTIVE, storage.getKeyMetadata(id).getStatus());

        KeyMetadata m = lifecycle.deactivate(oscar, id, "ligne 1\nligne 2\tfin");
        assertEquals("ligne 1 ligne 2 fin", m.getStatusReason());
    }

    // ---------------- Droits ----------------

    @Test
    @DisplayName("Droits : l'opérateur change tout ; le propriétaire peut seulement signaler")
    void permissions() throws Exception {
        String id = store(Algorithm.AES_256, "aes");

        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.deactivate(alice, id, "je veux"));
        assertEquals(Reason.ACCESS_DENIED, e.getReason());

        e = assertThrows(KeyOperationException.class,
            () -> lifecycle.declareCompromised(bob, id, "pas ma clé"));
        assertEquals(Reason.ACCESS_DENIED, e.getReason());

        e = assertThrows(KeyOperationException.class,
            () -> lifecycle.declareCompromised(gaston, id, "invité"));
        assertEquals(Reason.ACCESS_DENIED, e.getReason());
        assertEquals(KeyStatus.ACTIVE, storage.getKeyMetadata(id).getStatus());

        // alice est propriétaire : elle peut signaler la compromission de SA clé
        assertEquals(KeyStatus.COMPROMISED,
            lifecycle.declareCompromised(alice, id, "Mot de passe envoyé par erreur").getStatus());
    }

    @Test
    @DisplayName("La suppression ne passe pas par ce service (Module 10)")
    void deletedNotAllowedHere() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.changeStatus(admin, id, KeyStatus.DELETED, "ménage"));
        assertEquals(Reason.INVALID_TRANSITION, e.getReason());
    }

    // ---------------- Clés expirées : lecture seule ----------------

    @Test
    @DisplayName("Date dépassée : ne chiffre plus, mais déchiffre encore avec un avertissement")
    void expiredDateIsReadOnly() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        byte[] ct = ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE).getOutput();
        assertNull(ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE).getWarning());

        // la clé expire
        KeyMetadata m = storage.getKeyMetadata(id);
        storage.updateMetadata(new KeyMetadata(m.getKeyId(), m.getAlgorithm(), m.getKeyType(),
            m.getCreatedAt(), m.getDescription(), m.getAlias(), m.getKeySize(), m.getOwner(),
            m.getStatus(), LocalDateTime.now().minusMinutes(1), m.getAllowedUsages(), m.getPublicKey()));

        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.encrypt(alice, id, KEY_PWD.clone(), MESSAGE));
        assertTrue(e.getMessage().contains("ne peut plus chiffrer"));

        OperationResult dec = ops.decrypt(alice, id, KEY_PWD.clone(), ct);
        assertArrayEquals(MESSAGE, dec.getOutput());
        assertNotNull(dec.getWarning());
        assertTrue(dec.getWarning().contains("expirée"));
    }

    @Test
    @DisplayName("Statut « expirée » : signature refusée, vérification acceptée")
    void expiredStatusVerifiesOnly() throws Exception {
        String id = store(Algorithm.ED25519, "ed");
        byte[] sig = ops.sign(alice, id, KEY_PWD.clone(), MESSAGE).getOutput();
        lifecycle.changeStatus(oscar, id, KeyStatus.EXPIRED, "Fin du contrat");

        assertThrows(KeyOperationException.class, () -> ops.sign(alice, id, KEY_PWD.clone(), MESSAGE));
        OperationResult v = ops.verify(alice, id, MESSAGE, sig);
        assertTrue(v.isSignatureValid());
        assertNotNull(v.getWarning());
    }

    // ---------------- Remplacement ----------------

    @Test
    @DisplayName("Remplacement : nouvelle clé liée, ancienne « remplacée » mais lisible")
    void replacement() throws Exception {
        String old = store(Algorithm.AES_256, "aes-paie", LocalDateTime.now().minusDays(10),
            LocalDateTime.now().plusDays(80));
        byte[] ancien = ops.encrypt(alice, old, KEY_PWD.clone(), MESSAGE).getOutput();

        KeyMetadata neu = lifecycle.generateReplacement(oscar, old, null, "Nouvelle_Cle#2026".toCharArray());
        KeyMetadata oldMeta = storage.getKeyMetadata(old);

        assertEquals("aes-paie-v2", neu.getAlias());
        assertEquals("AES_256", neu.getAlgorithm());
        assertEquals("alice", neu.getOwner());
        assertEquals(oldMeta.getAllowedUsages(), neu.getAllowedUsages());
        assertEquals(old, neu.getReplaces());
        assertEquals(neu.getKeyId(), oldMeta.getReplacedBy());
        assertEquals(KeyStatus.REPLACED, oldMeta.getStatus());
        // même durée de validité (90 jours) à partir d'aujourd'hui
        long jours = Duration.between(LocalDateTime.now(), neu.getExpiresAt()).toDays();
        assertTrue(jours >= 89 && jours <= 90, "durée conservée : " + jours);

        // ancienne : lecture seule ; nouvelle : utilisable
        assertArrayEquals(MESSAGE, ops.decrypt(alice, old, KEY_PWD.clone(), ancien).getOutput());
        assertThrows(KeyOperationException.class, () -> ops.encrypt(alice, old, KEY_PWD.clone(), MESSAGE));
        assertNotNull(ops.encrypt(alice, neu.getKeyId(), "Nouvelle_Cle#2026".toCharArray(), MESSAGE).getOutput());

        // historique des deux côtés
        assertEquals(StatusChange.Type.STATUS_CHANGE, lifecycle.history(alice, old).get(0).getType());
        assertEquals(KeyStatus.REPLACED, lifecycle.history(alice, old).get(0).getTo());
        assertEquals(StatusChange.Type.CREATED_AS_REPLACEMENT, lifecycle.history(alice, neu.getKeyId()).get(0).getType());

        // pas de second remplacement
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.generateReplacement(oscar, old, "autre", "Nouvelle_Cle#2026".toCharArray()));
        assertEquals(Reason.INVALID_TRANSITION, e.getReason());
    }

    @Test
    @DisplayName("Remplacer une clé compromise : elle reste compromise")
    void replacementOfCompromisedKey() throws Exception {
        String old = store(Algorithm.ED25519, "ed-signature-v2");
        lifecycle.declareCompromised(oscar, old, "Fuite");
        KeyMetadata neu = lifecycle.generateReplacement(oscar, old, null, "Nouvelle_Cle#2026".toCharArray());
        assertEquals("ed-signature-v3", neu.getAlias());
        assertEquals(KeyStatus.COMPROMISED, storage.getKeyMetadata(old).getStatus());
        assertEquals(neu.getKeyId(), storage.getKeyMetadata(old).getReplacedBy());
        assertEquals(StatusChange.Type.REPLACEMENT_LINKED, lifecycle.history(oscar, old).get(1).getType());
    }

    @Test
    @DisplayName("Un utilisateur ne peut pas générer la clé de remplacement")
    void userCannotGenerateReplacement() throws Exception {
        String old = store(Algorithm.AES_256, "aes");
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.generateReplacement(alice, old, null, "Nouvelle_Cle#2026".toCharArray()));
        assertEquals(Reason.ACCESS_DENIED, e.getReason());
        assertNull(storage.getKeyMetadata(old).getReplacedBy());
        assertEquals(KeyStatus.ACTIVE, storage.getKeyMetadata(old).getStatus());
    }

    // ---------------- Persistance et audit ----------------

    @Test
    @DisplayName("Statut et historique survivent au redémarrage, chiffrés dans le KeyStore")
    void persistsEncrypted() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        lifecycle.declareCompromised(oscar, id, "Fuite-sur-GitHub-XYZ");
        storage.close();

        String brut = new String(Files.readAllBytes(keystore), StandardCharsets.ISO_8859_1);
        assertFalse(brut.contains("Fuite-sur-GitHub-XYZ"), "le motif n'apparaît pas en clair");

        storage = new SecureKeyStorage(keystore, KS_PWD.clone(), MASTER.clone());
        KeyMetadata m = storage.getKeyMetadata(id);
        assertEquals(KeyStatus.COMPROMISED, m.getStatus());
        assertEquals("Fuite-sur-GitHub-XYZ", m.getStatusReason());
        assertEquals("oscar", m.getStatusChangedBy());
        List<StatusChange> h = new KeyHistory(storage).forKey(id);
        assertEquals(1, h.size());
        assertEquals("Fuite-sur-GitHub-XYZ", h.get(0).getReason());
    }

    @Test
    @DisplayName("Changements et refus sont dans le journal d'audit")
    void audited() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        lifecycle.declareCompromised(oscar, id, "Fuite");
        assertThrows(KeyOperationException.class, () -> lifecycle.reactivate(oscar, id, "oups"));
        String log = Files.readString(auditLog, StandardCharsets.UTF_8);
        assertTrue(log.contains("KEY_STATUS_CHANGE: ACTIVE -> COMPROMISED"));
        assertTrue(log.contains("KEY_STATUS_CHANGE_REFUSED: COMPROMISED -> ACTIVE"));
        assertFalse(log.contains(new String(KEY_PWD)));
    }

    @Test
    @DisplayName("Session fermée : refus")
    void needsSession() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        auth.logout(oscar);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> lifecycle.deactivate(oscar, id, "x"));
        assertEquals(Reason.SESSION_INVALID, e.getReason());
    }

    // ---------------- Règles de transition ----------------

    @ParameterizedTest(name = "{0} -> {1} : {2}")
    @CsvSource({
        "ACTIVE, DISABLED, true", "ACTIVE, COMPROMISED, true", "ACTIVE, EXPIRED, true",
        "ACTIVE, REPLACED, true", "ACTIVE, ARCHIVED, true", "ACTIVE, DELETED, false",
        "DISABLED, ACTIVE, true", "ARCHIVED, ACTIVE, true", "EXPIRED, ACTIVE, false",
        "REPLACED, ACTIVE, false", "EXPIRED, ARCHIVED, true", "EXPIRED, LOST, true",
        "COMPROMISED, ACTIVE, false", "LOST, DISABLED, false", "UNUSABLE, ARCHIVED, false",
        "ACTIVE, ACTIVE, false"
    })
    void transitions(KeyStatus from, KeyStatus to, boolean allowed) {
        assertEquals(allowed, from.canTransitionTo(to));
    }

    @Test
    void suggestedAliases() throws Exception {
        assertEquals("aes-v2", KeyLifecycleService.suggestAlias(storage.getKeyMetadata(store(Algorithm.AES_128, "aes"))));
        assertEquals("rsa-prod-v4", KeyLifecycleService.suggestAlias(storage.getKeyMetadata(store(Algorithm.AES_128, "rsa-prod-v3"))));
    }
}
