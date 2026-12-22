package com.tdsi.softhsm.model.enums;

/**
 * Statut du cycle de vie d'une clé cryptographique
 */
public enum KeyStatus {
    /**
     * Clé active et utilisable
     */
    ACTIVE("Active", "Active", "La clé est active et peut être utilisée"),
    
    /**
     * Clé expirée (date de validité dépassée)
     */
    EXPIRED("Expired", "Expirée", "La clé a dépassé sa date d'expiration"),
    
    /**
     * Clé désactivée temporairement
     */
    DISABLED("Disabled", "Désactivée", "La clé a été désactivée temporairement"),
    
    /**
     * Clé archivée (conservation pour accès historique uniquement)
     */
    ARCHIVED("Archived", "Archivée", "La clé est archivée pour consultation historique"),
    
    /**
     * Clé compromise (sécurité compromise)
     */
    COMPROMISED("Compromised", "Compromise", "La clé a été compromise et ne doit plus être utilisée"),
    
    /**
     * Clé supprimée (marquée pour suppression)
     */
    DELETED("Deleted", "Supprimée", "La clé a été marquée comme supprimée"),
    
    /**
     * Clé perdue (support ou mot de passe perdu) : on ne peut plus garantir son contrôle
     */
    LOST("Lost", "Perdue", "La clé a été perdue et ne doit plus être utilisée"),
    
    /**
     * Clé remplacée par une nouvelle clé (renouvellement)
     */
    REPLACED("Replaced", "Remplacée", "La clé a été remplacée par une nouvelle clé"),
    
    /**
     * Clé déclarée inutilisable (défaut, algorithme jugé trop faible...)
     */
    UNUSABLE("Unusable", "Inutilisable", "La clé a été déclarée inutilisable");

    private final String displayName;
    private final String label;
    private final String description;

    KeyStatus(String displayName, String label, String description) {
        this.displayName = displayName;
        this.label = label;
        this.description = description;
    }
    
    /** Libellé français affiché dans la CLI. */
    public String getLabel() {
        return label;
    }
    
    /**
     * Statuts « en lecture seule » : la clé ne protège plus de nouvelles données
     * (pas de chiffrement ni de signature) mais peut encore déchiffrer d'anciennes
     * données et vérifier d'anciennes signatures (NIST SP 800-57, période de traitement).
     */
    public boolean isReadOnly() {
        return this == ARCHIVED || this == EXPIRED || this == REPLACED;
    }
    
    /**
     * Statuts définitifs : la clé n'est plus digne de confiance, aucun retour
     * en arrière n'est possible.
     */
    public boolean isTerminal() {
        return this == COMPROMISED || this == LOST || this == UNUSABLE || this == DELETED;
    }
    
    /**
     * Transitions autorisées du cycle de vie (Module 8).
     * <ul>
     *   <li>un statut définitif (compromise, perdue, inutilisable, supprimée) ne change plus ;</li>
     *   <li>compromise, perdue, inutilisable : depuis tout statut non définitif ;</li>
     *   <li>désactivée : depuis active ; réactivation (active) depuis désactivée ou archivée ;</li>
     *   <li>expirée, remplacée : depuis active ou désactivée ;</li>
     *   <li>archivée : depuis active, désactivée, expirée ou remplacée ;</li>
     *   <li>supprimée : réservée au module de suppression (Module 10).</li>
     * </ul>
     */
    public boolean canTransitionTo(KeyStatus target) {
        if (target == null || target == this || isTerminal()) {
            return false;
        }
        return switch (target) {
            case COMPROMISED, LOST, UNUSABLE -> true;
            case DISABLED -> this == ACTIVE;
            case ACTIVE -> this == DISABLED || this == ARCHIVED;
            case EXPIRED, REPLACED -> this == ACTIVE || this == DISABLED;
            case ARCHIVED -> this == ACTIVE || this == DISABLED || this == EXPIRED || this == REPLACED;
            case DELETED -> false;
        };
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getDescription() {
        return description;
    }

    /**
     * Vérifie si la clé peut être utilisée pour des opérations cryptographiques
     */
    public boolean isUsable() {
        return this == ACTIVE;
    }

    /**
     * Vérifie si la clé peut être consultée (même si non utilisable)
     */
    public boolean isViewable() {
        return this != DELETED;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
