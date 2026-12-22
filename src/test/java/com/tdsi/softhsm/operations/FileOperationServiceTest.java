package com.tdsi.softhsm.operations;

import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.core.KeyGenerationRequest;
import com.tdsi.softhsm.core.KeyGenerationResult;
import com.tdsi.softhsm.core.KeyGenerator;
import com.tdsi.softhsm.model.CryptographicKey;
import com.tdsi.softhsm.model.enums.Algorithm;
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

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FileOperationServiceTest {

    private static final char[] KEY_PWD = "Cle_Secrete#2026".toCharArray();
    private static final char[] KS_PWD = "KeyStore_P@ss2026!".toCharArray();
    private static final char[] MASTER = "Master_P@ss2026!".toCharArray();
    private static final String CONTENU = "Rapport confidentiel : budget 2027, é à ç";

    @TempDir
    Path tempDir;

    private Path keystore;
    private Path workDir;
    private SecureKeyStorage storage;
    private AuthenticationService auth;
    private FileOperationService files;
    private Session admin;
    private Session alice;
    private Session bob;
    private Path rapport;

    @BeforeEach
    void setUp() throws Exception {
        keystore = tempDir.resolve("files.p12");
        workDir = tempDir.resolve("fichiers");
        storage = new SecureKeyStorage(keystore, KS_PWD.clone(), MASTER.clone());
        KeyAccessControl ac = new KeyAccessControl(true, tempDir.resolve("audit.log"));
        auth = new AuthenticationService(new InMemoryUserAccountStore(), new PasswordHasher(100_000),
            ac, java.time.Clock.systemDefaultZone(), 5, Duration.ofMinutes(15), Duration.ofMinutes(15));
        KeyOperationService ops = new KeyOperationService(storage, ac, auth);
        files = new FileOperationService(ops, new FileRegistry(storage), storage, auth, workDir);

        auth.createInitialAdmin("chef", "Chef_Racine#2026".toCharArray());
        admin = auth.login("chef", "Chef_Racine#2026".toCharArray());
        auth.createUser(admin, "alice", "Alice_Use#2026x".toCharArray(), UserRole.USER);
        auth.createUser(admin, "bob", "Bob_Usage#2026x".toCharArray(), UserRole.USER);
        alice = auth.login("alice", "Alice_Use#2026x".toCharArray());
        bob = auth.login("bob", "Bob_Usage#2026x".toCharArray());

        rapport = tempDir.resolve("rapport.txt");
        Files.writeString(rapport, CONTENU, StandardCharsets.UTF_8);
    }

    @AfterEach
    void tearDown() {
        storage.close();
    }

    private String store(Algorithm algo, String alias) throws Exception {
        KeyGenerationResult r = new KeyGenerator().generateKey(KeyGenerationRequest.builder()
            .alias(alias).algorithm(algo).owner("alice").build());
        CryptographicKey meta = r.getMetadata();
        if (r.isSymmetric()) {
            storage.storeKey(meta, r.getSecretKey(), KEY_PWD.clone());
        } else {
            SecretKey wrapped = new SecretKeySpec(r.getKeyPair().getPrivate().getEncoded(), algo.getAlgorithmName());
            storage.storeKey(meta, wrapped, KEY_PWD.clone(), r.getKeyPair().getPublic());
        }
        return meta.getId();
    }

    @Test
    @DisplayName("Chiffrer puis déchiffrer : fichiers rangés dans le dossier de travail et listés")
    void encryptDecryptAreListed() throws Exception {
        String id = store(Algorithm.AES_256, "aes-rapport");

        FileRecord enc = files.encryptFile(alice, id, KEY_PWD.clone(), rapport).record();
        assertEquals(workDir.toAbsolutePath().normalize().resolve("rapport.txt.enc"), enc.getFile());
        assertEquals(FileRecord.Kind.ENCRYPTED, enc.getKind());
        assertEquals("aes-rapport", enc.getKeyAlias());
        assertEquals("alice", enc.getOwner());
        assertTrue(enc.exists());
        assertNotEquals(CONTENU, Files.readString(enc.getFile(), StandardCharsets.ISO_8859_1));

        FileRecord dec = files.decryptFile(alice, id, KEY_PWD.clone(), enc.getFile()).record();
        assertEquals("rapport.txt", dec.getFile().getFileName().toString());
        assertEquals(CONTENU, Files.readString(dec.getFile(), StandardCharsets.UTF_8));

        List<FileRecord> liste = files.listFiles(alice);
        assertEquals(2, liste.size());
        assertEquals(FileRecord.Kind.ENCRYPTED, liste.get(0).getKind());
        assertEquals(FileRecord.Kind.DECRYPTED, liste.get(1).getKind());
    }

    @Test
    @DisplayName("Un fichier existant n'est jamais écrasé")
    void neverOverwrites() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        Path a = files.encryptFile(alice, id, KEY_PWD.clone(), rapport).record().getFile();
        Path b = files.encryptFile(alice, id, KEY_PWD.clone(), rapport).record().getFile();
        assertNotEquals(a, b);
        assertEquals("rapport (1).txt.enc", b.getFileName().toString());
        assertTrue(Files.exists(a) && Files.exists(b));
    }

    @Test
    @DisplayName("Signer un fichier puis vérifier depuis la liste ; un fichier modifié est détecté")
    void signThenVerify() throws Exception {
        String id = store(Algorithm.ED25519, "ed-signature");
        FileRecord sig = files.signFile(alice, id, KEY_PWD.clone(), rapport).record();
        assertEquals("rapport.txt.sig", sig.getFile().getFileName().toString());
        assertEquals(rapport.toAbsolutePath().normalize(), sig.getSource());

        assertTrue(files.verifyFile(alice, sig.getKeyId(), sig.getSource(), sig.getFile()).isSignatureValid());

        Files.writeString(rapport, CONTENU + " (modifié)", StandardCharsets.UTF_8);
        assertFalse(files.verifyFile(alice, sig.getKeyId(), sig.getSource(), sig.getFile()).isSignatureValid());
    }

    @Test
    @DisplayName("Chacun ne voit que ses fichiers ; l'administrateur voit tout")
    void eachUserSeesOwnFiles() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        files.encryptFile(alice, id, KEY_PWD.clone(), rapport);
        files.encryptFile(bob, id, KEY_PWD.clone(), rapport);

        assertEquals(1, files.listFiles(alice).size());
        assertEquals("alice", files.listFiles(alice).get(0).getOwner());
        assertEquals(1, files.listFiles(bob).size());
        assertEquals(2, files.listFiles(admin).size());

        FileRecord deBob = files.listFiles(bob).get(0);
        KeyOperationException e = assertThrows(KeyOperationException.class,
            () -> files.forget(alice, deBob, true));
        assertEquals(Reason.ACCESS_DENIED, e.getReason());
        assertTrue(Files.exists(deBob.getFile()), "le fichier de Bob n'a pas été supprimé");
    }

    @Test
    @DisplayName("Retirer de la liste garde le fichier ; supprimer l'efface du disque")
    void forgetAndDelete() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        FileRecord a = files.encryptFile(alice, id, KEY_PWD.clone(), rapport).record();
        FileRecord b = files.signFile(alice, store(Algorithm.ED25519, "ed"), KEY_PWD.clone(), rapport).record();

        files.forget(alice, a, false);
        assertTrue(Files.exists(a.getFile()));
        files.forget(alice, b, true);
        assertFalse(Files.exists(b.getFile()));
        assertTrue(files.listFiles(alice).isEmpty());
    }

    @Test
    @DisplayName("Le registre survit au redémarrage et il est chiffré dans le KeyStore")
    void registryPersistsEncrypted() throws Exception {
        String id = store(Algorithm.AES_256, "aes-persistant");
        files.encryptFile(alice, id, KEY_PWD.clone(), rapport);
        storage.close();

        byte[] brut = Files.readAllBytes(keystore);
        String texte = new String(brut, StandardCharsets.ISO_8859_1);
        assertFalse(texte.contains("rapport.txt"), "le nom du fichier n'apparaît pas en clair");
        assertFalse(texte.contains("aes-persistant"));

        storage = new SecureKeyStorage(keystore, KS_PWD.clone(), MASTER.clone());
        FileRegistry relu = new FileRegistry(storage);
        assertEquals(1, relu.all().size());
        FileRecord r = relu.all().get(0);
        assertEquals("rapport.txt.enc", r.getFile().getFileName().toString());
        assertEquals("aes-persistant", r.getKeyAlias());
        assertEquals("alice", r.getOwner());
    }

    @Test
    @DisplayName("Opération refusée : aucun fichier écrit, rien dans la liste")
    void refusedOperationLeavesNothing() throws Exception {
        String id = store(Algorithm.AES_256, "aes");
        assertThrows(KeyOperationException.class,
            () -> files.encryptFile(alice, id, "Mauvais_mdp#2026".toCharArray(), rapport));
        assertThrows(KeyOperationException.class,
            () -> files.encryptFile(alice, id, KEY_PWD.clone(), tempDir.resolve("absent.txt")));
        assertTrue(files.listFiles(alice).isEmpty());
        assertFalse(Files.exists(workDir.resolve("rapport.txt.enc")));
    }

    @Test
    @DisplayName("Session fermée : la liste est refusée")
    void listNeedsSession() throws Exception {
        auth.logout(alice);
        KeyOperationException e = assertThrows(KeyOperationException.class, () -> files.listFiles(alice));
        assertEquals(Reason.SESSION_INVALID, e.getReason());
    }
}
