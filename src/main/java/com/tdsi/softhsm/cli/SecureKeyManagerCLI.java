package com.tdsi.softhsm.cli;

import com.tdsi.softhsm.auth.AuthenticationException;
import com.tdsi.softhsm.auth.AuthenticationService;
import com.tdsi.softhsm.auth.Session;
import com.tdsi.softhsm.core.KeyGenerationRequest;
import com.tdsi.softhsm.core.KeyGenerationResult;
import com.tdsi.softhsm.core.KeyGenerator;
import com.tdsi.softhsm.model.CryptographicKey;
import com.tdsi.softhsm.model.User;
import com.tdsi.softhsm.model.UserAccount;
import com.tdsi.softhsm.model.enums.*;
import com.tdsi.softhsm.operations.FileOperationService;
import com.tdsi.softhsm.operations.FileRecord;
import com.tdsi.softhsm.operations.FileRegistry;
import com.tdsi.softhsm.operations.KeyOperationException;
import com.tdsi.softhsm.operations.KeyOperationService;
import com.tdsi.softhsm.operations.OperationResult;
import com.tdsi.softhsm.security.KeyAccessControl;
import com.tdsi.softhsm.security.PasswordValidator;
import com.tdsi.softhsm.storage.KeyStorageException;
import com.tdsi.softhsm.storage.KeyStoreUserAccountStore;
import com.tdsi.softhsm.storage.SecureKeyStorage;

import javax.crypto.SecretKey;
import java.io.Console;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Scanner;

/**
 * Interface en ligne de commande pour le gestionnaire de clés sécurisé.
 * Intègre les Modules 1, 2, 6 et 11 : génération de clés, stockage sécurisé,
 * utilisation des clés et authentification par mot de passe.
 */
public class SecureKeyManagerCLI {
    
    private static final Scanner scanner = new Scanner(System.in);
    private static final KeyGenerator keyGenerator = new KeyGenerator();
    private static final PasswordValidator passwordValidator = new PasswordValidator();
    private static final DateTimeFormatter DATE_FORMATTER = 
        DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss");
    
    private static SecureKeyStorage secureStorage;
    private static KeyAccessControl accessControl;
    private static AuthenticationService authService;
    private static KeyOperationService operationService;
    private static FileOperationService fileService;
    private static Session session;
    private static User currentUser;
    
    /** Nombre de tentatives de connexion avant de quitter le programme. */
    private static final int MAX_LOGIN_PROMPTS = 3;
    
    public static void main(String[] args) {
        printBanner();
        
        try {
            // Initialiser le système de sécurité
            if (!initialiserSystemeSecurite()) {
                System.out.println("\n Impossible d'initialiser le système de sécurité.");
                return;
            }
            
            // Authentification de l'utilisateur
            if (!authentifierUtilisateur()) {
                System.out.println("\n Authentification échouée.");
                return;
            }
            
            // Boucle principale
            boolean continuer = true;
            while (continuer) {
                try {
                    afficherMenuPrincipal();
                    int choix = lireEntier("Votre choix: ");
                    
                    // Toute action exige une session encore valide
                    if (choix != 0 && !verifierSession()) {
                        continuer = false;
                        continue;
                    }
                    
                    switch (choix) {
                        case 1 -> genererEtStockerCle();
                        case 2 -> listerCles();
                        case 3 -> consulterCle();
                        case 4 -> supprimerCle();
                        case 5 -> sauvegarderKeyStore();
                        case 6 -> afficherLogsAudit();
                        case 7 -> continuer = changerUtilisateur();
                        case 8 -> changerMotDePasse();
                        case 9 -> gererComptes();
                        case 10 -> utiliserCle();
                        case 0 -> {
                            authService.logout(session);
                            System.out.println("\n Au revoir !");
                            continuer = false;
                        }
                        default -> System.out.println(" Choix invalide !");
                    }
                    
                } catch (Exception e) {
                    System.err.println(" Erreur: " + e.getMessage());
                    if (e.getMessage() == null || e.getMessage().isEmpty()) {
                        e.printStackTrace();
                    }
                }
                
                if (continuer) {
                    System.out.println("\nAppuyez sur Entrée pour continuer...");
                    scanner.nextLine();
                }
            }
            
        } finally {
            // Nettoyer les ressources
            if (secureStorage != null) {
                secureStorage.close();
            }
            scanner.close();
        }
    }
    
    private static void printBanner() {
        System.out.println("""
            ╔═══════════════════════════════════════════════════════╗
            ║                                                       ║
            ║        SoftHSM - Gestionnaire de Clés                 ║
            ║                                                       ║
            ║ Modules 1, 2, 6 & 11 : Génération, Stockage,          ║
            ║              Utilisation, Accès                       ║
            ║              TDSI L3 - 2026                           ║
            ║                                                       ║
            ╚═══════════════════════════════════════════════════════╝
            """);
    }
    
    private static boolean initialiserSystemeSecurite() {
        System.out.println("\n INITIALISATION DU SYSTÈME DE SÉCURITÉ");
        System.out.println("═".repeat(60));
        
        try {
            // Demander le mot de passe maître du KeyStore
            System.out.println("\n Configuration du KeyStore PKCS12");
            System.out.println("Le mot de passe maître protège l'ensemble du magasin de clés.");
            
            char[] masterPassword = lireMotDePasse(
                "\nEntrez le mot de passe maître du KeyStore: ");
            
            if (masterPassword.length == 0) {
                System.out.println(" Le mot de passe ne peut pas être vide.");
                return false;
            }
            
            System.out.println(" Mot de passe saisi (" + masterPassword.length + " caractères)");
            
            // Vérifier la robustesse du mot de passe (pour nouveau KeyStore)
            PasswordValidator.ValidationResult validation = 
                passwordValidator.validate(masterPassword);
            
            if (!validation.isValid()) {
                System.out.println("\n ATTENTION : " + validation.getMessage());
                if (!lireOuiNon("Continuer quand même ? (o/n): ")) {
                    Arrays.fill(masterPassword, ' ');
                    return false;
                }
            }
            
            // Créer les répertoires nécessaires
            Path keystoreDir = Paths.get("keystore");
            Path logsDir = Paths.get("logs");
            
            try {
                Files.createDirectories(keystoreDir);
                Files.createDirectories(logsDir);
                System.out.println(" Répertoires créés avec succès");
            } catch (Exception e) {
                System.err.println(" Impossible de créer les répertoires: " + e.getMessage());
                Arrays.fill(masterPassword, ' ');
                return false;
            }
            
            System.out.println("   Initialisation du stockage sécurisé...");
            System.out.println("   Chemin KeyStore: " + keystoreDir.resolve("softhsm.p12"));
            System.out.println("   Longueur mot de passe: " + masterPassword.length + " caractères");
            
            // Initialiser le stockage sécurisé
            secureStorage = new SecureKeyStorage(
                keystoreDir.resolve("softhsm.p12"),
                masterPassword,
                masterPassword
            );
            
            // Initialiser le contrôle d'accès
            accessControl = new KeyAccessControl();
            
            // Comptes utilisateurs : chiffrés par la KEK dans le même KeyStore
            authService = new AuthenticationService(
                new KeyStoreUserAccountStore(secureStorage), accessControl);
            
            // Utilisation des clés (Module 6)
            operationService = new KeyOperationService(secureStorage, accessControl, authService);
            
            // Fichiers produits : dossier de travail + registre chiffré par la KEK
            fileService = new FileOperationService(operationService, new FileRegistry(secureStorage),
                secureStorage, authService, Paths.get("fichiers"));
            
            // Initialiser le générateur de clés avec le système de sécurité
            keyGenerator.initializeSecurity(secureStorage, accessControl);
            
            // Effacer le mot de passe de la mémoire
            Arrays.fill(masterPassword, ' ');
            
            System.out.println("\n Système de sécurité initialisé avec succès !");
            System.out.println("    KeyStore: keystore/softhsm.p12");
            System.out.println("    Logs d'audit: logs/access_audit.log");
            
            return true;
            
        } catch (KeyStorageException e) {
            System.err.println("\n  Erreur lors de l'initialisation: " + e.getMessage());
            if (e.getCause() != null) {
                System.err.println("   Cause: " + e.getCause().getClass().getSimpleName() + " - " + e.getCause().getMessage());
            }
            return false;
        } catch (Exception e) {
            System.err.println("\n Erreur inattendue: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
    
    /**
     * Premier démarrage : création de l'administrateur, puis connexion.
     */
    private static boolean authentifierUtilisateur() {
        try {
            if (authService.needsInitialAdmin() && !creerAdministrateurInitial()) {
                return false;
            }
            return seConnecter();
        } catch (KeyStorageException e) {
            System.err.println(" Erreur d'accès aux comptes : " + e.getMessage());
            return false;
        }
    }
    
    private static boolean creerAdministrateurInitial() throws KeyStorageException {
        System.out.println("\n PREMIER DÉMARRAGE : CRÉATION DU COMPTE ADMINISTRATEUR");
        System.out.println("═".repeat(60));
        System.out.println("Aucun compte n'existe encore. Créez le compte administrateur.");
        System.out.println("Il pourra ensuite créer les autres comptes et leur attribuer un rôle.");
        
        for (int essai = 0; essai < 3; essai++) {
            String username = lireChaine("\nNom d'utilisateur administrateur: ");
            char[] password = lireNouveauMotDePasse();
            try {
                UserAccount admin = authService.createInitialAdmin(username, password);
                System.out.println("\n Compte administrateur '" + admin.getUsername() + "' créé.");
                return true;
            } catch (AuthenticationException e) {
                System.out.println(" " + e.getMessage());
            } finally {
                Arrays.fill(password, ' ');
            }
        }
        System.out.println(" Création du compte administrateur abandonnée.");
        return false;
    }
    
    private static boolean seConnecter() throws KeyStorageException {
        System.out.println("\n CONNEXION");
        System.out.println("═".repeat(60));
        
        for (int essai = 1; essai <= MAX_LOGIN_PROMPTS; essai++) {
            String username = lireChaine("Nom d'utilisateur: ");
            char[] password = lireMotDePasse("Mot de passe: ");
            try {
                session = authService.login(username, password);
                currentUser = session.getUser();
                System.out.println("\n Connecté en tant que : " + currentUser.getUsername()
                    + " (Rôle: " + currentUser.getRole().getDescription() + ")");
                System.out.println(" La session expire après "
                    + authService.getSessionTimeout().toMinutes() + " minutes d'inactivité.");
                return true;
            } catch (AuthenticationException e) {
                System.out.println(" " + e.getMessage());
                if (e.getReason() == AuthenticationException.Reason.ACCOUNT_LOCKED) {
                    return false;
                }
                if (essai < MAX_LOGIN_PROMPTS) {
                    System.out.println(" Nouvel essai (" + (essai + 1) + "/" + MAX_LOGIN_PROMPTS + ")\n");
                }
            } finally {
                Arrays.fill(password, ' ');
            }
        }
        return false;
    }
    
    /**
     * Vérifie la session avant une action ; propose de se reconnecter si elle a expiré.
     *
     * @return false si l'utilisateur n'a pas pu se reconnecter
     */
    private static boolean verifierSession() {
        try {
            authService.validateSession(session);
            return true;
        } catch (AuthenticationException e) {
            System.out.println("\n " + e.getMessage());
            try {
                return seConnecter();
            } catch (KeyStorageException ex) {
                System.err.println(" Erreur d'accès aux comptes : " + ex.getMessage());
                return false;
            }
        } catch (KeyStorageException e) {
            System.err.println(" Erreur d'accès aux comptes : " + e.getMessage());
            return false;
        }
    }
    
    private static void afficherMenuPrincipal() {
        System.out.println("\n" + "═".repeat(60));
        System.out.println("         MENU PRINCIPAL - " + currentUser.getUsername() + 
                         " (" + currentUser.getRole().getDescription() + ")");
        System.out.println("═".repeat(60));
        System.out.println("1.  Générer et stocker une nouvelle clé");
        System.out.println("2.  Lister toutes les clés");
        System.out.println("3.  Consulter une clé spécifique");
        System.out.println("4.  Supprimer une clé");
        System.out.println("5.  Sauvegarder le KeyStore");
        System.out.println("6.  Afficher les logs d'audit");
        System.out.println("7.  Se déconnecter / changer d'utilisateur");
        System.out.println("8.  Changer mon mot de passe");
        if (accessControl.hasPermission(currentUser, KeyOperation.MANAGE_USERS)) {
            System.out.println("9.  Gérer les comptes utilisateurs");
        }
        System.out.println("10. Utiliser une clé (chiffrer, signer, échanger)");
        System.out.println("0.  Quitter");
        System.out.println("═".repeat(60));
    }
    
    private static void genererEtStockerCle() {
        System.out.println("\n GÉNÉRATION ET STOCKAGE SÉCURISÉ DE CLÉ");
        System.out.println("═".repeat(60));
        
        try {
            // Vérifier les permissions
            if (!accessControl.hasPermission(currentUser, KeyOperation.GENERATE)) {
                System.out.println(" Vous n'avez pas la permission de générer des clés.");
                System.out.println("   Rôle requis: " + KeyOperation.GENERATE.getRequiredRole().getDescription());
                return;
            }
            
            // Sélection du type de clé
            System.out.println("\nType de clé:");
            System.out.println("1. Clé symétrique (AES, ChaCha20)");
            System.out.println("2. Paire de clés asymétriques (RSA, ECC, Ed25519)");
            
            int typeChoix = lireEntier("Type (1-2): ");
            
            if (typeChoix == 1) {
                genererCleSymetriqueSecurisee();
            } else if (typeChoix == 2) {
                genererCleAsymetriqueSecurisee();
            } else {
                System.out.println(" Choix invalide");
            }
            
        } catch (Exception e) {
            System.err.println(" Erreur: " + e.getMessage());
        }
    }
    
    private static void genererCleSymetriqueSecurisee() {
        System.out.println("\n CLÉS SYMÉTRIQUES");
        
        // Sélection de l'algorithme
        System.out.println("\nAlgorithmes disponibles:");
        System.out.println("1. AES-128");
        System.out.println("2. AES-192");
        System.out.println("3. AES-256 (recommandé)");
        System.out.println("4. ChaCha20");
        
        int algoChoix = lireEntier("Algorithme (1-4): ");
        
        Algorithm algorithm = switch (algoChoix) {
            case 1 -> Algorithm.AES_128;
            case 2 -> Algorithm.AES_192;
            case 3 -> Algorithm.AES_256;
            case 4 -> Algorithm.CHACHA20;
            default -> throw new IllegalArgumentException("Algorithme invalide");
        };
        
        // Paramètres de la clé
        String alias = lireChaine("Alias de la clé (ex: aes-prod-001): ");
        String description = lireChaine("Description (optionnelle): ");
        
        boolean avecExpiration = lireOuiNon("Définir une date d'expiration? (o/n): ");
        LocalDateTime expiration = null;
        if (avecExpiration) {
            int jours = lireEntier("Nombre de jours avant expiration: ");
            expiration = LocalDateTime.now().plusDays(jours);
        }
        
        // Mot de passe de protection de la clé
        char[] keyPassword = lireMotDePasseAvecConfirmation();
        
        try {
            // Créer la requête
            KeyGenerationRequest request = KeyGenerationRequest.builder()
                .alias(alias)
                .algorithm(algorithm)
                .owner(currentUser.getUsername())
                .description(description.isEmpty() ? null : description)
                .expirationDate(expiration)
                .allowedUsages(KeyUsage.getSymmetricKeyUsages())
                .build();
            
            // Générer et stocker
            System.out.println("\n Génération et chiffrement en cours...");
            KeyGenerationResult result = keyGenerator.generateAndStoreKey(
                request, currentUser, keyPassword);
            
            if (result.isSuccess()) {
                System.out.println("\n[OK] " + result.getMessage());
                afficherMetadonneesCle(result.getMetadata());
                System.out.printf("\n  Temps de génération: %d ms%n", result.getGenerationTimeMs());
            } else {
                System.out.println("\n Échec: " + result.getMessage());
            }
            
        } catch (Exception e) {
            System.err.println("\n Erreur: " + e.getMessage());
        } finally {
            Arrays.fill(keyPassword, ' ');
        }
    }
    
    private static void genererCleAsymetriqueSecurisee() {
        System.out.println("\n CLÉS ASYMÉTRIQUES");
        
        // Sélection de l'algorithme
        System.out.println("\nAlgorithmes disponibles:");
        System.out.println("1. RSA-2048");
        System.out.println("2. RSA-3072");
        System.out.println("3. RSA-4096 (recommandé pour signatures)");
        System.out.println("4. ECC P-256 (recommandé général)");
        System.out.println("5. ECC P-384");
        System.out.println("6. ECC P-521");
        System.out.println("7. Ed25519 (recommandé pour signatures)");
        System.out.println("8. X25519 (pour échange de clés)");
        
        int algoChoix = lireEntier("Algorithme (1-8): ");
        
        Algorithm algorithm = switch (algoChoix) {
            case 1 -> Algorithm.RSA_2048;
            case 2 -> Algorithm.RSA_3072;
            case 3 -> Algorithm.RSA_4096;
            case 4 -> Algorithm.ECC_P256;
            case 5 -> Algorithm.ECC_P384;
            case 6 -> Algorithm.ECC_P521;
            case 7 -> Algorithm.ED25519;
            case 8 -> Algorithm.X25519;
            default -> throw new IllegalArgumentException("Algorithme invalide");
        };
        
        // Paramètres de la clé
        String alias = lireChaine("Alias de la clé (ex: rsa-prod-001): ");
        String description = lireChaine("Description (optionnelle): ");
        
        boolean avecExpiration = lireOuiNon("Définir une date d'expiration? (o/n): ");
        LocalDateTime expiration = null;
        if (avecExpiration) {
            int jours = lireEntier("Nombre de jours avant expiration: ");
            expiration = LocalDateTime.now().plusDays(jours);
        }
        
        // Mot de passe de protection de la clé
        char[] keyPassword = lireMotDePasseAvecConfirmation();
        
        try {
            // Créer la requête
            KeyGenerationRequest request = KeyGenerationRequest.builder()
                .alias(alias)
                .algorithm(algorithm)
                .owner(currentUser.getUsername())
                .description(description.isEmpty() ? null : description)
                .expirationDate(expiration)
                .build();
            
            // Générer et stocker
            System.out.println("\n Génération et chiffrement en cours...");
            KeyGenerationResult result = keyGenerator.generateAndStoreKey(
                request, currentUser, keyPassword);
            
            if (result.isSuccess()) {
                System.out.println("\n[OK] " + result.getMessage());
                afficherMetadonneesCle(result.getMetadata());
                System.out.printf("\n Temps de génération: %d ms%n", result.getGenerationTimeMs());
            } else {
                System.out.println("\n Échec: " + result.getMessage());
            }
            
        } catch (Exception e) {
            System.err.println("\n Erreur: " + e.getMessage());
        } finally {
            Arrays.fill(keyPassword, ' ');
        }
    }
    
    private static void listerCles() {
        System.out.println("\n LISTE DES CLÉS STOCKÉES");
        System.out.println("═".repeat(60));
        
        try {
            // Vérifier les permissions
            if (!accessControl.hasPermission(currentUser, KeyOperation.VIEW_METADATA)) {
                System.out.println(" Vous n'avez pas la permission de consulter les clés.");
                return;
            }
            
            List<String> keyIds = secureStorage.listKeyIds();
            
            if (keyIds.isEmpty()) {
                System.out.println("\n Aucune clé stockée.");
                return;
            }
            
            System.out.printf("\n%d clé(s) trouvée(s):%n%n", keyIds.size());
            
            for (String keyId : keyIds) {
                try {
                    SecureKeyStorage.KeyMetadata metadata = secureStorage.getKeyMetadata(keyId);
                    System.out.printf(" %s%s%n", keyId,
                        metadata.getAlias() != null ? "  (" + metadata.getAlias() + ")" : "");
                    System.out.printf("   Algorithme: %s | Type: %s | Créée: %s%n",
                        metadata.getAlgorithm(),
                        metadata.getKeyType().getDisplayName(),
                        metadata.getCreatedAt().format(DATE_FORMATTER));
                    if (metadata.getDescription() != null && !metadata.getDescription().isEmpty()) {
                        System.out.printf("   Description: %s%n", metadata.getDescription());
                    }
                    System.out.println();
                } catch (KeyStorageException e) {
                    System.out.printf("  %s (métadonnées inaccessibles)%n%n", keyId);
                }
            }
            
        } catch (Exception e) {
            System.err.println(" Erreur: " + e.getMessage());
        }
    }
    
    private static void consulterCle() {
        System.out.println("\n CONSULTATION D'UNE CLÉ");
        System.out.println("═".repeat(60));
        
        try {
            // Vérifier les permissions
            if (!accessControl.hasPermission(currentUser, KeyOperation.VIEW_METADATA)) {
                System.out.println(" Vous n'avez pas la permission de consulter les clés.");
                return;
            }
            
            String keyId = lireChaine("ID de la clé: ");
            
            if (!secureStorage.keyExists(keyId)) {
                System.out.println(" Aucune clé trouvée avec cet ID.");
                return;
            }
            
            SecureKeyStorage.KeyMetadata metadata = secureStorage.getKeyMetadata(keyId);
            
            System.out.println("\n DÉTAILS DE LA CLÉ");
            System.out.println("─".repeat(60));
            System.out.printf("ID               : %s%n", keyId);
            System.out.printf("Algorithme       : %s%n", metadata.getAlgorithm());
            System.out.printf("Type             : %s%n", metadata.getKeyType().getDisplayName());
            System.out.printf("Date de création : %s%n", 
                metadata.getCreatedAt().format(DATE_FORMATTER));
            
            if (metadata.getAlias() != null) {
                System.out.printf("Alias            : %s%n", metadata.getAlias());
            }
            if (metadata.getKeySize() != null) {
                System.out.printf("Taille           : %d bits%n", metadata.getKeySize());
            }
            if (metadata.getOwner() != null) {
                System.out.printf("Propriétaire     : %s%n", metadata.getOwner());
            }
            System.out.printf("Statut           : %s%n", metadata.getStatus().getDisplayName());
            System.out.printf("Expiration       : %s%n", metadata.getExpiresAt() != null
                ? metadata.getExpiresAt().format(DATE_FORMATTER) : "aucune");
            if (!metadata.getAllowedUsages().isEmpty()) {
                System.out.printf("Usages autorisés : %s%n", metadata.getAllowedUsages());
            }
            if (metadata.getDescription() != null && !metadata.getDescription().isEmpty()) {
                System.out.printf("Description      : %s%n", metadata.getDescription());
            }
            if (metadata.hasPublicKey()) {
                String pub = java.util.Base64.getEncoder().encodeToString(metadata.getPublicKey());
                System.out.printf("Clé publique     : %s...%n", pub.substring(0, Math.min(48, pub.length())));
            }
            
            System.out.println("\n La clé elle-même est chiffrée et stockée en toute sécurité.");
            System.out.println("   Elle ne peut être déchiffrée qu'avec le mot de passe correct.");
            
        } catch (Exception e) {
            System.err.println(" Erreur: " + e.getMessage());
        }
    }
    
    private static void supprimerCle() {
        System.out.println("\n  SUPPRESSION D'UNE CLÉ");
        System.out.println("═".repeat(60));
        
        try {
            // Vérifier les permissions
            if (!accessControl.hasPermission(currentUser, KeyOperation.DELETE)) {
                System.out.println(" Vous n'avez pas la permission de supprimer des clés.");
                System.out.println("   Rôle requis: " + KeyOperation.DELETE.getRequiredRole().getDescription());
                return;
            }
            
            String keyId = lireChaine("ID de la clé à supprimer: ");
            
            if (!secureStorage.keyExists(keyId)) {
                System.out.println(" Aucune clé trouvée avec cet ID.");
                return;
            }
            
            // Afficher les détails avant suppression
            SecureKeyStorage.KeyMetadata metadata = secureStorage.getKeyMetadata(keyId);
            System.out.println("\n CLÉ À SUPPRIMER:");
            System.out.printf("   ID: %s%n", keyId);
            System.out.printf("   Algorithme: %s%n", metadata.getAlgorithm());
            System.out.printf("   Type: %s%n", metadata.getKeyType().getDisplayName());
            
            // Confirmation
            if (!lireOuiNon("\n  Confirmer la suppression? Cette action est IRRÉVERSIBLE! (o/n): ")) {
                System.out.println(" Suppression annulée.");
                return;
            }
            
            // Supprimer
            secureStorage.deleteKey(keyId);
            System.out.println("\n Clé supprimée avec succès.");
            
        } catch (Exception e) {
            System.err.println(" Erreur: " + e.getMessage());
        }
    }
    
    private static void sauvegarderKeyStore() {
        System.out.println("\n SAUVEGARDE DU KEYSTORE");
        System.out.println("═".repeat(60));
        
        try {
            // Vérifier les permissions
            if (!accessControl.hasPermission(currentUser, KeyOperation.MANAGE_KEYSTORE)) {
                System.out.println(" Vous n'avez pas la permission de gérer le KeyStore.");
                System.out.println("   Rôle requis: " + KeyOperation.MANAGE_KEYSTORE.getRequiredRole().getDescription());
                return;
            }
            
            String backupName = lireChaine("Nom de la sauvegarde (sans extension): ");
            String backupPath = String.format("keystore/backups/%s_%s.p12", 
                backupName, 
                LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss")));
            
            System.out.println("\n Création de la sauvegarde...");
            secureStorage.backup(Paths.get(backupPath));
            
            System.out.println("\n Sauvegarde créée avec succès !");
            System.out.println("   Emplacement: " + backupPath);
            
        } catch (Exception e) {
            System.err.println(" Erreur: " + e.getMessage());
        }
    }
    
    private static void afficherLogsAudit() {
        System.out.println("\n LOGS D'AUDIT");
        System.out.println("═".repeat(60));
        
        try {
            // Vérifier les permissions
            if (!accessControl.hasPermission(currentUser, KeyOperation.AUDIT)) {
                System.out.println(" Vous n'avez pas la permission de consulter les logs.");
                System.out.println("   Rôle requis: " + KeyOperation.AUDIT.getRequiredRole().getDescription());
                return;
            }
            
            int maxLines = lireEntier("Nombre de lignes à afficher (max 100): ");
            maxLines = Math.min(maxLines, 100);
            
            List<String> logs = accessControl.readAuditLog(maxLines);
            
            if (logs.isEmpty()) {
                System.out.println("\n Aucun log disponible.");
                return;
            }
            
            System.out.println("\n Dernières entrées:");
            System.out.println("─".repeat(60));
            for (String log : logs) {
                System.out.println(log);
            }
            
        } catch (Exception e) {
            System.err.println(" Erreur: " + e.getMessage());
        }
    }
    
    /**
     * Déconnexion puis nouvelle connexion.
     *
     * @return false si personne ne se reconnecte (fin du programme)
     */
    private static boolean changerUtilisateur() {
        authService.logout(session);
        System.out.println("\n Déconnecté.");
        try {
            return seConnecter();
        } catch (KeyStorageException e) {
            System.err.println(" Erreur d'accès aux comptes : " + e.getMessage());
            return false;
        }
    }
    
    private static void changerMotDePasse() {
        System.out.println("\n CHANGEMENT DE MOT DE PASSE");
        System.out.println("═".repeat(60));
        char[] ancien = lireMotDePasse("Mot de passe actuel: ");
        char[] nouveau = lireNouveauMotDePasse();
        try {
            authService.changePassword(session, ancien, nouveau);
            System.out.println("\n Mot de passe modifié.");
        } catch (AuthenticationException | KeyStorageException e) {
            System.out.println(" " + e.getMessage());
        } finally {
            Arrays.fill(ancien, ' ');
            Arrays.fill(nouveau, ' ');
        }
    }
    
    private static void gererComptes() {
        if (!accessControl.hasPermission(currentUser, KeyOperation.MANAGE_USERS)) {
            System.out.println(" Action réservée aux administrateurs.");
            accessControl.logSecurityEvent(currentUser.getUsername(),
                "ACCESS_DENIED: menu de gestion des comptes");
            return;
        }
        System.out.println("\n GESTION DES COMPTES UTILISATEURS");
        System.out.println("═".repeat(60));
        System.out.println("1. Lister les comptes");
        System.out.println("2. Créer un compte");
        System.out.println("3. Débloquer un compte");
        System.out.println("4. Désactiver un compte");
        System.out.println("5. Réactiver un compte");
        System.out.println("6. Réinitialiser le mot de passe d'un compte");
        System.out.println("0. Retour");
        int choix = lireEntier("Votre choix: ");
        
        try {
            switch (choix) {
                case 1 -> listerComptes();
                case 2 -> {
                    String username = lireChaine("Nom d'utilisateur (a-z, 0-9, . - _): ");
                    UserRole role = choisirRole();
                    char[] password = lireNouveauMotDePasse();
                    try {
                        UserAccount account = authService.createUser(session, username, password, role);
                        System.out.println("\n Compte '" + account.getUsername() + "' créé avec le rôle "
                            + role.getDescription() + ".");
                    } finally {
                        Arrays.fill(password, ' ');
                    }
                }
                case 3 -> {
                    String username = lireChaine("Compte à débloquer: ");
                    authService.unlockUser(session, username);
                    System.out.println(" Compte débloqué.");
                }
                case 4 -> {
                    String username = lireChaine("Compte à désactiver: ");
                    authService.setUserEnabled(session, username, false);
                    System.out.println(" Compte désactivé.");
                }
                case 5 -> {
                    String username = lireChaine("Compte à réactiver: ");
                    authService.setUserEnabled(session, username, true);
                    System.out.println(" Compte réactivé.");
                }
                case 6 -> {
                    String username = lireChaine("Compte concerné: ");
                    char[] password = lireNouveauMotDePasse();
                    try {
                        authService.resetPassword(session, username, password);
                        System.out.println(" Mot de passe réinitialisé (compte débloqué).");
                    } finally {
                        Arrays.fill(password, ' ');
                    }
                }
                case 0 -> { }
                default -> System.out.println(" Choix invalide !");
            }
        } catch (AuthenticationException | KeyStorageException e) {
            System.out.println(" " + e.getMessage());
        }
    }
    
    private static void listerComptes() throws AuthenticationException, KeyStorageException {
        List<UserAccount> comptes = authService.listUsers(session);
        LocalDateTime now = LocalDateTime.now();
        System.out.printf("%n%-20s %-10s %-12s %-20s%n", "Utilisateur", "Rôle", "État", "Dernière connexion");
        System.out.println("─".repeat(66));
        for (UserAccount c : comptes) {
            String etat = !c.isEnabled() ? "désactivé" : c.isLocked(now) ? "bloqué" : "actif";
            String derniere = c.getLastLoginAt() != null ? c.getLastLoginAt().format(DATE_FORMATTER) : "jamais";
            System.out.printf("%-20s %-10s %-12s %-20s%n", c.getUsername(), c.getRole().name(), etat, derniere);
        }
    }
    
    private static UserRole choisirRole() {
        System.out.println("\nRôle du compte:");
        System.out.println("1. ADMIN    - Administrateur système");
        System.out.println("2. OPERATOR - Gestionnaire de clés");
        System.out.println("3. USER     - Utilisateur standard");
        System.out.println("4. AUDITOR  - Auditeur (lecture des journaux)");
        System.out.println("5. GUEST    - Invité (consultation)");
        int choix = lireEntier("Rôle (1-5): ");
        return switch (choix) {
            case 1 -> UserRole.ADMIN;
            case 2 -> UserRole.OPERATOR;
            case 4 -> UserRole.AUDITOR;
            case 5 -> UserRole.GUEST;
            default -> UserRole.USER;
        };
    }
    
    /** Saisie d'un nouveau mot de passe avec confirmation. */
    private static char[] lireNouveauMotDePasse() {
        System.out.println(" (12 caractères minimum, majuscule, minuscule, chiffre et caractère spécial)");
        while (true) {
            char[] p1 = lireMotDePasse("Nouveau mot de passe: ");
            char[] p2 = lireMotDePasse("Confirmation: ");
            if (Arrays.equals(p1, p2)) {
                Arrays.fill(p2, ' ');
                return p1;
            }
            System.out.println(" Les mots de passe ne correspondent pas.");
            Arrays.fill(p1, ' ');
            Arrays.fill(p2, ' ');
        }
    }
    
    // ------------------------------------------------------------------
    // Module 6 : utilisation des clés
    // ------------------------------------------------------------------
    
    private static void utiliserCle() {
        System.out.println("\n UTILISATION D'UNE CLÉ");
        System.out.println("═".repeat(60));
        System.out.println("1. Chiffrer            (AES, ChaCha20, RSA)");
        System.out.println("2. Déchiffrer          (AES, ChaCha20, RSA)");
        System.out.println("3. Signer              (RSA, ECC, Ed25519)");
        System.out.println("4. Vérifier une signature");
        System.out.println("5. Échange de clés     (ECDH, X25519)");
        System.out.println("6. Afficher la clé publique d'une clé");
        System.out.println("7. Mes fichiers (chiffrés, déchiffrés, signés)");
        System.out.println("0. Retour");
        int choix = lireEntier("Votre choix: ");
        
        try {
            switch (choix) {
                case 1 -> operationChiffrer();
                case 2 -> operationDechiffrer();
                case 3 -> operationSigner();
                case 4 -> operationVerifier();
                case 5 -> operationEchangeCles();
                case 6 -> afficherClePublique();
                case 7 -> mesFichiers();
                case 0 -> { }
                default -> System.out.println(" Choix invalide !");
            }
        } catch (KeyOperationException e) {
            System.out.println("\n Refusé : " + e.getMessage());
        } catch (Exception e) {
            System.out.println("\n Erreur : " + e.getMessage());
        }
    }
    
    private static void operationChiffrer() throws Exception {
        String keyId = lireChaine("ID de la clé: ");
        Donnees entree = lireDonnees("Données à chiffrer");
        if (entree == null) return;
        char[] pwd = clePubliqueSuffit(keyId) ? null : lireMotDePasse("Mot de passe de la clé: ");
        try {
            if (entree.fichier() != null) {
                FileOperationService.FileResult fr = fileService.encryptFile(session, keyId, pwd, entree.fichier());
                afficherResultat(fr.operation());
                afficherFichierCree(fr.record());
                return;
            }
            OperationResult r = operationService.encrypt(session, keyId, pwd, entree.octets());
            afficherResultat(r);
            ecrireSortie(r.getOutput(), entree, ".enc", "Données chiffrées (Base64)");
        } finally {
            effacer(pwd);
        }
    }
    
    private static void operationDechiffrer() throws Exception {
        String keyId = lireChaine("ID de la clé: ");
        Donnees entree = lireDonneesBinaires("Données chiffrées");
        if (entree == null) return;
        char[] pwd = lireMotDePasse("Mot de passe de la clé: ");
        try {
            if (entree.fichier() != null) {
                FileOperationService.FileResult fr = fileService.decryptFile(session, keyId, pwd, entree.fichier());
                afficherResultat(fr.operation());
                afficherFichierCree(fr.record());
                return;
            }
            OperationResult r = operationService.decrypt(session, keyId, pwd, entree.octets());
            afficherResultat(r);
            {
                System.out.println("\n Texte déchiffré :");
                System.out.println(" " + new String(r.getOutput(), StandardCharsets.UTF_8));
            }
        } finally {
            effacer(pwd);
        }
    }
    
    private static void operationSigner() throws Exception {
        String keyId = lireChaine("ID de la clé: ");
        Donnees entree = lireDonnees("Données à signer");
        if (entree == null) return;
        char[] pwd = lireMotDePasse("Mot de passe de la clé: ");
        try {
            if (entree.fichier() != null) {
                FileOperationService.FileResult fr = fileService.signFile(session, keyId, pwd, entree.fichier());
                afficherResultat(fr.operation());
                afficherFichierCree(fr.record());
                return;
            }
            OperationResult r = operationService.sign(session, keyId, pwd, entree.octets());
            afficherResultat(r);
            ecrireSortie(r.getOutput(), entree, ".sig", "Signature (Base64)");
        } finally {
            effacer(pwd);
        }
    }
    
    private static void operationVerifier() throws Exception {
        String keyId = lireChaine("ID de la clé: ");
        Donnees donnees = lireDonnees("Données signées");
        if (donnees == null) return;
        Donnees signature = lireDonneesBinaires("Signature");
        if (signature == null) return;
        System.out.println(" (La vérification utilise la clé publique : aucun mot de passe nécessaire.)");
        OperationResult r = operationService.verify(session, keyId, donnees.octets(), signature.octets());
        afficherVerification(r);
    }
    
    private static void afficherVerification(OperationResult r) {
        afficherResultat(r);
        System.out.println(r.isSignatureValid()
            ? "\n [OK] SIGNATURE VALIDE : les données sont intactes et viennent du détenteur de la clé."
            : "\n [ECHEC] SIGNATURE INVALIDE : données modifiées, mauvaise clé ou signature falsifiée.");
    }
    
    private static void operationEchangeCles() throws Exception {
        String keyId = lireChaine("ID de VOTRE clé (ECC ou X25519): ");
        System.out.println("\nClé publique du correspondant :");
        System.out.println("1. Une autre clé stockée dans SoftHSM (saisir son ID)");
        System.out.println("2. Coller une clé publique en Base64");
        int choix = lireEntier("Choix (1-2): ");
        byte[] pairPublic;
        if (choix == 2) {
            pairPublic = decoderBase64(lireChaine("Clé publique (Base64): "));
            if (pairPublic == null) return;
        } else {
            pairPublic = operationService.getPublicKey(session, lireChaine("ID de la clé du correspondant: "));
        }
        char[] pwd = lireMotDePasse("Mot de passe de VOTRE clé: ");
        try {
            OperationResult r = operationService.keyAgreement(session, keyId, pwd, pairPublic);
            afficherResultat(r);
            System.out.println("\n Clé de session partagée (AES-256, Base64) :");
            System.out.println(" " + r.getOutputBase64());
            System.out.println(" Le correspondant obtient exactement la même valeur avec SA clé privée");
            System.out.println(" et VOTRE clé publique, sans que le secret ait circulé.");
        } finally {
            effacer(pwd);
        }
    }
    
    private static void afficherClePublique() throws Exception {
        String keyId = lireChaine("ID de la clé: ");
        byte[] pub = operationService.getPublicKey(session, keyId);
        System.out.println("\n Clé publique (X.509, Base64) — peut être transmise librement :");
        System.out.println(" " + Base64.getEncoder().encodeToString(pub));
    }
    
    /** Affiche le fichier produit et rappelle la liste « Mes fichiers ». */
    private static void afficherFichierCree(FileRecord record) {
        System.out.println("\n Fichier créé : " + record.getFile());
        System.out.println(" (Retrouvez-le dans le menu 10 > 7. Mes fichiers)");
    }
    
    /** Menu « Mes fichiers » : liste numérotée et actions sur un fichier. */
    private static void mesFichiers() throws Exception {
        List<FileRecord> fichiers = fileService.listFiles(session);
        boolean admin = currentUser.getRole() == UserRole.ADMIN;
        
        System.out.println("\n MES FICHIERS" + (admin ? " (administrateur : tous les utilisateurs)" : ""));
        System.out.println(" Dossier de travail : " + fileService.getWorkDir());
        System.out.println("─".repeat(96));
        if (fichiers.isEmpty()) {
            System.out.println(" Aucun fichier pour l'instant.");
            System.out.println(" Chiffrez ou signez un fichier (choix « 2. Lire un fichier ») pour le voir ici.");
            return;
        }
        System.out.printf(" %-3s %-28s %-10s %-16s %-10s %-17s %s%n",
            "N°", "Fichier", "Type", "Clé", "Par", "Date", "Taille");
        System.out.println("─".repeat(96));
        for (int i = 0; i < fichiers.size(); i++) {
            FileRecord f = fichiers.get(i);
            String nom = tronquer(f.getFile().getFileName().toString(), 28);
            String cle = tronquer(f.getKeyAlias() != null ? f.getKeyAlias() : f.getKeyId(), 16);
            String taille = f.exists() ? formaterTaille(f.getSize()) : "ABSENT";
            System.out.printf(" %-3d %-28s %-10s %-16s %-10s %-17s %s%n", i + 1, nom,
                f.getKind().getLabel(), cle, tronquer(f.getOwner(), 10),
                f.getCreatedAt().format(DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm")), taille);
        }
        
        int n = lireEntierOuZero("\nNuméro du fichier (0 = retour): ");
        if (n < 1 || n > fichiers.size()) {
            return;
        }
        actionSurFichier(fichiers.get(n - 1));
    }
    
    private static void actionSurFichier(FileRecord f) throws Exception {
        System.out.println("\n " + f.getFile());
        if (f.getSource() != null) {
            System.out.println(" Fichier d'origine : " + f.getSource());
        }
        if (!f.exists()) {
            System.out.println(" Ce fichier n'existe plus sur le disque.");
        }
        String action = switch (f.getKind()) {
            case ENCRYPTED -> "Déchiffrer ce fichier";
            case SIGNATURE -> "Vérifier cette signature";
            case DECRYPTED -> "Afficher le contenu";
        };
        System.out.println("\n1. " + action);
        System.out.println("2. Retirer de la liste (le fichier reste sur le disque)");
        System.out.println("3. Supprimer le fichier du disque");
        System.out.println("0. Retour");
        int choix = lireEntierOuZero("Votre choix: ");
        
        switch (choix) {
            case 1 -> {
                if (!f.exists()) {
                    System.out.println(" Impossible : le fichier n'existe plus.");
                    return;
                }
                switch (f.getKind()) {
                    case ENCRYPTED -> {
                        System.out.println(" Clé utilisée : " + (f.getKeyAlias() != null ? f.getKeyAlias() : f.getKeyId()));
                        char[] pwd = lireMotDePasse("Mot de passe de la clé: ");
                        try {
                            FileOperationService.FileResult fr =
                                fileService.decryptFile(session, f.getKeyId(), pwd, f.getFile());
                            afficherResultat(fr.operation());
                            afficherFichierCree(fr.record());
                        } finally {
                            effacer(pwd);
                        }
                    }
                    case SIGNATURE -> {
                        Path donnees = f.getSource();
                        if (donnees == null || !Files.isRegularFile(donnees)) {
                            System.out.println(" Fichier signé introuvable : " + donnees);
                            Donnees autre = lireFichier();
                            if (autre == null) return;
                            donnees = autre.fichier();
                        }
                        System.out.println(" Vérification de " + donnees.getFileName()
                            + " avec la clé publique de " + f.getKeyAlias());
                        afficherVerification(fileService.verifyFile(session, f.getKeyId(), donnees, f.getFile()));
                    }
                    case DECRYPTED -> {
                        byte[] contenu = Files.readAllBytes(f.getFile());
                        String texte = new String(contenu, StandardCharsets.UTF_8);
                        System.out.println("\n Contenu (" + contenu.length + " octets) :");
                        System.out.println("─".repeat(60));
                        System.out.println(texte.length() > 2000 ? texte.substring(0, 2000) + "\n[...]" : texte);
                    }
                }
            }
            case 2 -> {
                fileService.forget(session, f, false);
                System.out.println(" Retiré de la liste.");
            }
            case 3 -> {
                if (lireOuiNon(" Supprimer définitivement " + f.getFile().getFileName() + " ? (o/n): ")) {
                    fileService.forget(session, f, true);
                    System.out.println(" Fichier supprimé.");
                } else {
                    System.out.println(" Suppression annulée.");
                }
            }
            default -> { }
        }
    }
    
    /** Comme lireEntier, mais une saisie vide ou invalide vaut 0 (retour). */
    private static int lireEntierOuZero(String prompt) {
        String s = lireChaine(prompt);
        try {
            return s.isEmpty() ? 0 : Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return 0;
        }
    }
    
    private static String tronquer(String s, int max) {
        if (s == null) return "-";
        return s.length() <= max ? s : s.substring(0, max - 1) + "…";
    }
    
    private static String formaterTaille(long octets) {
        if (octets < 1024) return octets + " o";
        if (octets < 1024 * 1024) return String.format("%.1f Ko", octets / 1024.0);
        return String.format("%.1f Mo", octets / (1024.0 * 1024));
    }
    
    /** RSA : le chiffrement n'utilise que la clé publique. */
    private static boolean clePubliqueSuffit(String keyId) {
        try {
            return secureStorage.getKeyMetadata(keyId).getAlgorithm().startsWith("RSA");
        } catch (Exception e) {
            return false;
        }
    }
    
    private static void afficherResultat(OperationResult r) {
        System.out.println("\n RÉSULTAT");
        System.out.println("─".repeat(60));
        System.out.printf("  Mécanisme : %s%n", r.getMechanism());
        System.out.printf("  Durée     : %.2f ms%n", r.getDurationMillis());
        if (r.getOutput() != null) {
            System.out.printf("  Taille    : %d octets%n", r.getOutput().length);
        }
    }
    
    /** Données lues, et le fichier d'origine s'il y en a un. */
    private record Donnees(byte[] octets, Path fichier) { }
    
    /** Texte saisi (UTF-8) ou contenu d'un fichier. */
    private static Donnees lireDonnees(String quoi) throws Exception {
        System.out.println("\n" + quoi + " :");
        System.out.println("1. Saisir un texte");
        System.out.println("2. Lire un fichier");
        int choix = lireEntier("Choix (1-2): ");
        if (choix == 2) {
            return lireFichier();
        }
        String texte = lireChaine("Texte: ");
        return new Donnees(texte.getBytes(StandardCharsets.UTF_8), null);
    }
    
    /** Base64 collé ou contenu brut d'un fichier (chiffré, signature). */
    private static Donnees lireDonneesBinaires(String quoi) throws Exception {
        System.out.println("\n" + quoi + " :");
        System.out.println("1. Coller la valeur en Base64");
        System.out.println("2. Lire un fichier");
        int choix = lireEntier("Choix (1-2): ");
        if (choix == 2) {
            return lireFichier();
        }
        byte[] octets = decoderBase64(lireChaine("Valeur (Base64): "));
        return octets != null ? new Donnees(octets, null) : null;
    }
    
    private static Donnees lireFichier() throws Exception {
        Path chemin = Paths.get(lireChaine("Chemin du fichier: ").replace("\"", ""));
        if (!Files.isRegularFile(chemin)) {
            System.out.println(" Fichier introuvable : " + chemin.toAbsolutePath());
            return null;
        }
        return new Donnees(Files.readAllBytes(chemin), chemin);
    }
    
    private static byte[] decoderBase64(String valeur) {
        try {
            return Base64.getDecoder().decode(valeur.replaceAll("\\s", ""));
        } catch (IllegalArgumentException e) {
            System.out.println(" Valeur Base64 invalide.");
            return null;
        }
    }
    
    /** Affiche le résultat en Base64 et, pour un fichier, l'écrit à côté. */
    private static void ecrireSortie(byte[] octets, Donnees entree, String extension, String libelle)
            throws Exception {
        if (entree.fichier() != null) {
            Path sortie = Paths.get(entree.fichier().toString() + extension);
            Files.write(sortie, octets);
            System.out.println(" Résultat écrit dans : " + sortie.toAbsolutePath());
        } else {
            System.out.println("\n " + libelle + " :");
            System.out.println(" " + Base64.getEncoder().encodeToString(octets));
        }
    }
    
    private static void effacer(char[] motDePasse) {
        if (motDePasse != null) {
            Arrays.fill(motDePasse, ' ');
        }
    }
    
    private static void afficherMetadonneesCle(CryptographicKey key) {
        System.out.println("\n MÉTADONNÉES DE LA CLÉ:");
        System.out.println("─".repeat(60));
        System.out.printf("  ID               : %s%n", key.getId());
        System.out.printf("  Alias            : %s%n", key.getAlias());
        System.out.printf("  Algorithme       : %s%n", key.getAlgorithm().getDisplayName());
        System.out.printf("  Type             : %s%n", key.getKeyType().getDisplayName());
        System.out.printf("  Taille           : %d bits%n", key.getKeySize());
        System.out.printf("  Statut           : %s%n", key.getStatus().getDisplayName());
        System.out.printf("  Propriétaire     : %s%n", key.getOwner());
        System.out.printf("  Date de création : %s%n", 
            key.getCreatedAt().format(DATE_FORMATTER));
        
        if (key.getExpiresAt() != null) {
            System.out.printf("  Date d'expiration: %s%n", 
                key.getExpiresAt().format(DATE_FORMATTER));
        }
        
        if (key.getDescription() != null && !key.getDescription().isEmpty()) {
            System.out.printf("  Description      : %s%n", key.getDescription());
        }
    }
    
    // Méthodes utilitaires
    
    private static String lireChaine(String prompt) {
        System.out.print(prompt);
        try {
            if (scanner.hasNextLine()) {
                return scanner.nextLine().trim();
            } else {
                // Plus d'input disponible - utiliser valeur par défaut
                System.out.println("\n Plus d'entrée disponible - utilisation de valeur par défaut");
                return "";
            }
        } catch (Exception e) {
            System.err.println("Erreur lors de la lecture: " + e.getMessage());
            return "";
        }
    }
    
    private static int lireEntier(String prompt) {
        int tentatives = 0;
        while (tentatives < 3) {
            try {
                System.out.print(prompt);
                if (scanner.hasNextLine()) {
                    String line = scanner.nextLine().trim();
                    if (line.isEmpty()) {
                        System.out.println(" Plus d'entrée disponible - utilisation de valeur par défaut");
                        return 1; // Valeur par défaut: ADMIN
                    }
                    return Integer.parseInt(line);
                } else {
                    System.out.println(" Plus d'entrée disponible - utilisation de valeur par défaut");
                    return 1; // Valeur par défaut: ADMIN
                }
            } catch (NumberFormatException e) {
                System.out.println(" Veuillez entrer un nombre valide.");
                tentatives++;
            }
        }
        System.out.println("Trop de tentatives - utilisation de valeur par défaut: 1");
        return 1;
    }
    
    private static boolean lireOuiNon(String prompt) {
        int tentatives = 0;
        while (tentatives < 3) {
            String reponse = lireChaine(prompt).toLowerCase();
            if (reponse.equals("o") || reponse.equals("oui")) {
                return true;
            } else if (reponse.equals("n") || reponse.equals("non")) {
                return false;
            } else if (reponse.isEmpty()) {
                // Pas de réponse - utiliser "non" par défaut pour sécurité
                System.out.println("Aucune réponse - choix par défaut: NON");
                return false;
            } else {
                System.out.println(" Veuillez répondre par 'o' (oui) ou 'n' (non).");
                tentatives++;
            }
        }
        // Après 3 tentatives, utiliser "non" par défaut
        System.out.println("Trop de tentatives - choix par défaut: NON");
        return false;
    }
    
    private static char[] lireMotDePasse(String prompt) {
        System.out.print(prompt);
        
        // Utiliser Console.readPassword() pour masquer la saisie
        Console console = System.console();
        if (console != null) {
            char[] password = console.readPassword();
            if (password == null) {
                // L'utilisateur a appuyé Ctrl+C ou EOF
                return new char[0];
            }
            return password;
        } else {
            // Fallback pour environnements sans console (IDE)
            System.out.print("(ATTENTION: saisie visible) ");
            try {
                String password = scanner.nextLine();
                if (password == null) {
                    return new char[0];
                }
                return password.toCharArray();
            } catch (Exception e) {
                System.err.println("Erreur lors de la saisie: " + e.getMessage());
                return new char[0];
            }
        }
    }
    
    private static char[] lireMotDePasseAvecConfirmation() {
        while (true) {
            System.out.println("\n Protection de la clé par mot de passe");
            char[] password1 = lireMotDePasse("Mot de passe: ");
            char[] password2 = lireMotDePasse("Confirmation: ");
            
            if (Arrays.equals(password1, password2)) {
                Arrays.fill(password2, ' ');
                return password1;
            }
            
            System.out.println(" Les mots de passe ne correspondent pas.");
            Arrays.fill(password1, ' ');
            Arrays.fill(password2, ' ');
        }
    }
}
