package com.tdsi.softhsm.operations;

import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.core.KeyGenerationRequest;
import com.tdsi.softhsm.core.KeyGenerationResult;
import com.tdsi.softhsm.core.KeyGenerator;
import com.tdsi.softhsm.model.CryptographicKey;
import com.tdsi.softhsm.model.enums.Algorithm;
import com.tdsi.softhsm.model.enums.KeyStatus;
import com.tdsi.softhsm.model.enums.KeyUsage;
import com.tdsi.softhsm.model.enums.UserRole;
import com.tdsi.softhsm.operations.KeyOperationException.Reason;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.security.PasswordHasher;
import com.tdsi.softhsm.storage.InMemoryUserAccountStore;
import com.tdsi.softhsm.storage.SecureKeyStorage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class KeyOperationServiceTest {

    private static final char[] KEY_PWD = "Cle_Secrete#2026".toCharArray();
    private static final byte[] MESSAGE = "Bonjour LACGAA, message confidentiel é à ç".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path tempDir;

    private SecureKeyStorage storage;
    private KeyAccessControl accessControl;
    private AuthenticationService auth;
    private KeyOperationService ops;
    private Path auditLog;
    private Session operator;
    private Session user;
    private Session guest;

    @BeforeEach
    void setUp() throws Exception {
        storage = new SecureKeyStorage(tempDir.resolve("ops.p12"),
            "KeyStore_P@ss2026!".toCharArray(), "Master_P@ss2026!".toCharArray());
        auditLog = tempDir.resolve("audit.log");
        accessControl = new KeyAccessControl(true, auditLog);
        auth = new AuthenticationService(new InMemoryUserAccountStore(), new PasswordHasher(100_000),
            accessControl, java.time.Clock.systemDefaultZone(), 5, Duration.ofMinutes(15), Duration.ofMinutes(15));
        ops = new KeyOperationService(storage, accessControl, auth);

        auth.createInitialAdmin("chef", "Chef_Racine#2026".toCharArray());
        Session admin = auth.login("chef", "Chef_Racine#2026".toCharArray());
        auth.createUser(admin, "oscar", "Oscar_Ops#2026x".toCharArray(), UserRole.OPERATOR);
        auth.createUser(admin, "ursula", "Ursula_Use#2026x".toCharArray(), UserRole.USER);
        auth.createUser(admin, "gaston", "Gaston_Vue#2026x".toCharArray(), UserRole.GUEST);
        operator = auth.login("oscar", "Oscar_Ops#2026x".toCharArray());
        user = auth.login("ursula", "Ursula_Use#2026x".toCharArray());
        guest = auth.login("gaston", "Gaston_Vue#2026x".toCharArray());
    }

    @AfterEach
    void tearDown() {
        storage.close();
    }

    /** Génère et stocke une clé, avec un statut et une expiration au choix. */
    private String store(Algorithm algo, KeyStatus status, LocalDateTime expiresAt) throws Exception {
        KeyGenerationResult r = new KeyGenerator().generateKey(KeyGenerationRequest.builder()
            .alias("test-" + algo.name().toLowerCase()).algorithm(algo).owner("oscar").build());
        CryptographicKey meta = r.getMetadata();
        meta.setStatus(status);
        meta.setExpiresAt(expiresAt);
        if (r.isSymmetric()) {
            storage.storeKey(meta, r.getSecretKey(), KEY_PWD.clone());
        } else {
            SecretKey wrapped = new SecretKeySpec(r.getKeyPair().getPrivate().getEncoded(), algo.getAlgorithmName());
            storage.storeKey(meta, wrapped, KEY_PWD.clone(), r.getKeyPair().getPublic());
        }
        return meta.getId();
    }

    private String store(Algorithm algo) throws Exception {
        return store(algo, KeyStatus.ACTIVE, null);
    }

    // ---------------- Chiffrement ----------------

    @ParameterizedTest(name = "{0} : chiffrer puis déchiffrer redonne le message")
    @EnumSource(value = Algorithm.class, names = {"AES_128", "AES_192", "AES_256", "CHACHA20", "RSA_2048"})
    void encryptDecryptRoundTrip(Algorithm algo) throws Exception {
        String id = store(algo);
        OperationResult enc = ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE);
        assertFalse(Arrays.equals(MESSAGE, enc.getOutput()));
        OperationResult dec = ops.decrypt(user, id, KEY_PWD.clone(), enc.getOutput());
        assertArrayEquals(MESSAGE, dec.getOutput());
        assertTrue(enc.getDurationMicros() >= 0);
        assertNotNull(enc.getMechanism());
    }

    @Test
    @DisplayName("AES-GCM : deux chiffrements du même message diffèrent (IV aléatoire)")
    void aesUsesFreshIv() throws Exception {
        String id = store(Algorithm.AES_256);
        byte[] a = ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE).getOutput();
        byte[] b = ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE).getOutput();
        assertFalse(Arrays.equals(a, b));
        assertEquals(12 + MESSAGE.length + 16, a.length, "IV 12 octets + chiffré + tag 16 octets");
    }

    @Test
    @DisplayName("AES-GCM : un seul bit modifié fait échouer le déchiffrement")
    void aesDetectsTampering() throws Exception {
        String id = store(Algorithm.AES_256);
        byte[] ct = ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE).getOutput();
        ct[20] ^= 0x01;
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.decrypt(user, id, KEY_PWD.clone(), ct));
        assertEquals(Reason.INVALID_DATA, e.getReason());
        assertTrue(e.getMessage().contains("modifiées"));
    }

    @Test
    @DisplayName("ChaCha20-Poly1305 : une falsification est détectée")
    void chachaDetectsTampering() throws Exception {
        String id = store(Algorithm.CHACHA20);
        byte[] ct = ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE).getOutput();
        ct[ct.length - 1] ^= 0x01;
        assertThrows(KeyOperationException.class, () -> ops.decrypt(user, id, KEY_PWD.clone(), ct));
    }

    @Test
    @DisplayName("RSA-OAEP : le chiffrement n'a besoin que de la clé publique (pas de mot de passe)")
    void rsaEncryptWithPublicKeyOnly() throws Exception {
        String id = store(Algorithm.RSA_2048);
        byte[] ct = ops.encrypt(user, id, null, MESSAGE).getOutput();
        assertEquals(256, ct.length);
        assertArrayEquals(MESSAGE, ops.decrypt(user, id, KEY_PWD.clone(), ct).getOutput());
    }

    @Test
    @DisplayName("RSA-OAEP : un message trop long est refusé avec une explication")
    void rsaRejectsTooLongMessage() throws Exception {
        String id = store(Algorithm.RSA_2048);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, id, null, new byte[300]));
        assertEquals(Reason.INVALID_DATA, e.getReason());
        assertTrue(e.getMessage().contains("190"));
    }

    @Test
    @DisplayName("Un mauvais mot de passe de clé est refusé")
    void wrongKeyPassword() throws Exception {
        String id = store(Algorithm.AES_256);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, id, "Mauvais_Mdp#2026".toCharArray(), MESSAGE));
        assertEquals(Reason.WRONG_KEY_PASSWORD, e.getReason());
    }

    // ---------------- Signature ----------------

    @ParameterizedTest(name = "{0} : signer puis vérifier")
    @EnumSource(value = Algorithm.class, names = {"RSA_2048", "ECC_P256", "ECC_P384", "ECC_P521", "ED25519"})
    void signVerify(Algorithm algo) throws Exception {
        String id = store(algo);
        byte[] sig = ops.sign(user, id, KEY_PWD.clone(), MESSAGE).getOutput();
        assertTrue(ops.verify(user, id, MESSAGE, sig).isSignatureValid());

        byte[] modified = MESSAGE.clone();
        modified[0] ^= 0x01;
        assertFalse(ops.verify(user, id, modified, sig).isSignatureValid(), "message modifié");

        byte[] badSig = sig.clone();
        badSig[badSig.length / 2] ^= 0x01;
        assertFalse(ops.verify(user, id, MESSAGE, badSig).isSignatureValid(), "signature modifiée");
    }

    @Test
    @DisplayName("Une signature d'une autre clé est refusée")
    void signatureFromOtherKeyIsInvalid() throws Exception {
        String a = store(Algorithm.ED25519);
        String b = store(Algorithm.ED25519);
        byte[] sig = ops.sign(user, a, KEY_PWD.clone(), MESSAGE).getOutput();
        assertFalse(ops.verify(user, b, MESSAGE, sig).isSignatureValid());
    }

    @Test
    @DisplayName("Une signature mal formée est simplement invalide")
    void garbageSignatureIsInvalid() throws Exception {
        String id = store(Algorithm.ECC_P256);
        assertFalse(ops.verify(user, id, MESSAGE, new byte[] {1, 2, 3}).isSignatureValid());
    }

    // ---------------- Échange de clés ----------------

    @ParameterizedTest(name = "{0} : les deux parties obtiennent le même secret")
    @EnumSource(value = Algorithm.class, names = {"ECC_P256", "ECC_P384", "X25519"})
    void keyAgreementIsSymmetric(Algorithm algo) throws Exception {
        String alice = store(algo);
        String bob = store(algo);
        byte[] pubAlice = ops.getPublicKey(user, alice);
        byte[] pubBob = ops.getPublicKey(user, bob);
        byte[] k1 = ops.keyAgreement(user, alice, KEY_PWD.clone(), pubBob).getOutput();
        byte[] k2 = ops.keyAgreement(user, bob, KEY_PWD.clone(), pubAlice).getOutput();
        assertArrayEquals(k1, k2);
        assertEquals(32, k1.length, "clé de session AES-256");
    }

    @Test
    @DisplayName("Échange de clés entre courbes différentes refusé")
    void keyAgreementRejectsOtherCurve() throws Exception {
        String p256 = store(Algorithm.ECC_P256);
        String p384 = store(Algorithm.ECC_P384);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.keyAgreement(user, p256, KEY_PWD.clone(), ops.getPublicKey(user, p384)));
        assertEquals(Reason.INVALID_DATA, e.getReason());
    }

    // ---------------- Contrôles ----------------

    @Test
    @DisplayName("Usage non autorisé : signer avec X25519, chiffrer avec Ed25519 ou ECC")
    void usageNotAllowed() throws Exception {
        String x = store(Algorithm.X25519);
        String ed = store(Algorithm.ED25519);
        String ec = store(Algorithm.ECC_P256);
        assertEquals(Reason.USAGE_NOT_ALLOWED, assertThrows(KeyOperationException.class,
            () -> ops.sign(user, x, KEY_PWD.clone(), MESSAGE)).getReason());
        assertEquals(Reason.USAGE_NOT_ALLOWED, assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, ed, KEY_PWD.clone(), MESSAGE)).getReason());
        assertEquals(Reason.USAGE_NOT_ALLOWED, assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, ec, KEY_PWD.clone(), MESSAGE)).getReason());
        assertEquals(Reason.USAGE_NOT_ALLOWED, assertThrows(KeyOperationException.class,
            () -> ops.keyAgreement(user, ed, KEY_PWD.clone(), new byte[10])).getReason());
    }

    @ParameterizedTest(name = "Statut {0} : clé refusée")
    @EnumSource(value = KeyStatus.class, names = {"DISABLED", "COMPROMISED", "EXPIRED", "DELETED"})
    void unusableStatusIsRejected(KeyStatus status) throws Exception {
        String id = store(Algorithm.AES_256, status, null);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE));
        assertEquals(Reason.KEY_NOT_USABLE, e.getReason());
    }

    @Test
    @DisplayName("Une clé dont la date d'expiration est passée est refusée")
    void expiredDateIsRejected() throws Exception {
        String id = store(Algorithm.AES_256, KeyStatus.ACTIVE, LocalDateTime.now().minusDays(1));
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE));
        assertEquals(Reason.KEY_NOT_USABLE, e.getReason());
        assertTrue(e.getMessage().contains("expiré"));
    }

    @Test
    @DisplayName("Une clé archivée sert seulement à déchiffrer et vérifier")
    void archivedKeyOnlyDecryptsAndVerifies() throws Exception {
        String aes = store(Algorithm.AES_256, KeyStatus.ARCHIVED, null);
        assertEquals(Reason.KEY_NOT_USABLE, assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, aes, KEY_PWD.clone(), MESSAGE)).getReason());

        String ed = store(Algorithm.ED25519, KeyStatus.ARCHIVED, null);
        assertEquals(Reason.KEY_NOT_USABLE, assertThrows(KeyOperationException.class,
            () -> ops.sign(user, ed, KEY_PWD.clone(), MESSAGE)).getReason());
        assertFalse(ops.verify(user, ed, MESSAGE, new byte[64]).isSignatureValid());
    }

    @Test
    @DisplayName("Un invité ne peut pas utiliser les clés")
    void guestCannotUseKeys() throws Exception {
        String id = store(Algorithm.AES_256);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> ops.encrypt(guest, id, KEY_PWD.clone(), MESSAGE));
        assertEquals(Reason.ACCESS_DENIED, e.getReason());
    }

    @Test
    @DisplayName("Une session fermée ne peut plus rien faire")
    void closedSessionRejected() throws Exception {
        String id = store(Algorithm.AES_256);
        auth.logout(user);
        assertEquals(Reason.SESSION_INVALID, assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, id, KEY_PWD.clone(), MESSAGE)).getReason());
    }

    @Test
    @DisplayName("Clé inconnue refusée")
    void unknownKey() {
        assertEquals(Reason.KEY_NOT_FOUND, assertThrows(KeyOperationException.class,
            () -> ops.encrypt(user, "inexistante", KEY_PWD.clone(), MESSAGE)).getReason());
    }

    @Test
    @DisplayName("Le journal trace les opérations sans données, clés ni mots de passe")
    void operationsAreAuditedWithoutSecrets() throws Exception {
        String id = store(Algorithm.AES_256);
        ops.encrypt(operator, id, KEY_PWD.clone(), MESSAGE);
        assertThrows(KeyOperationException.class, () -> ops.sign(operator, id, KEY_PWD.clone(), MESSAGE));
        String log = Files.readString(auditLog, StandardCharsets.UTF_8);
        assertTrue(log.contains("KEY_OPERATION: ENCRYPT OK"));
        assertTrue(log.contains("KEY_OPERATION_REFUSED: SIGN"));
        assertFalse(log.contains("Bonjour LACGAA"));
        assertFalse(log.contains(new String(KEY_PWD)));
    }

    @Test
    @DisplayName("Les nouvelles clés ECC permettent l'échange de clés, pas le chiffrement direct")
    void eccDefaultUsages() {
        CryptographicKey ec = new KeyGenerator().generateKey(KeyGenerationRequest.builder()
            .alias("ec").algorithm(Algorithm.ECC_P256).owner("x").build()).getMetadata();
        assertEquals(Set.of(KeyUsage.SIGNING, KeyUsage.VERIFICATION, KeyUsage.KEY_AGREEMENT),
            ec.getAllowedUsages());
    }
}
