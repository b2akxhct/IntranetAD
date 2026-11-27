using System.DirectoryServices.Protocols;

namespace IntranetAD.Infrastructure.Ldap;

/// <summary>Traduit les erreurs LDAP/AD en messages compréhensibles (sans fuite de détails internes).</summary>
public static class DirectoryErrors
{
    public static string Describe(DirectoryOperationException ex)
    {
        var code = ex.Response?.ResultCode;
        var msg = ex.Response?.ErrorMessage ?? ex.Message ?? "";

        // Codes Win32 renvoyés par AD dans le message
        if (msg.Contains("0000052D", StringComparison.OrdinalIgnoreCase))
            return "Le mot de passe ne respecte pas la stratégie du domaine (longueur, complexité, historique ou âge minimum).";
        if (msg.Contains("00000056", StringComparison.OrdinalIgnoreCase))
            return "Mot de passe actuel incorrect.";
        if (msg.Contains("00000524", StringComparison.OrdinalIgnoreCase))
            return "Un objet avec ce nom ou cet identifiant existe déjà.";

        return code switch
        {
            ResultCode.InsufficientAccessRights => "Droits insuffisants pour le compte de service (ou objet protégé contre la suppression).",
            ResultCode.EntryAlreadyExists => "Un objet portant ce nom existe déjà à cet emplacement.",
            ResultCode.NoSuchObject => "Objet introuvable dans l'annuaire.",
            ResultCode.NotAllowedOnNonLeaf => "Cet objet contient encore des éléments : videz-le d'abord.",
            ResultCode.AttributeOrValueExists => "Valeur déjà présente (ex. déjà membre du groupe).",
            ResultCode.NoSuchAttribute => "Valeur absente (ex. pas membre du groupe).",
            ResultCode.ConstraintViolation => "Contrainte de l'annuaire non respectée (valeur trop longue ou interdite).",
            ResultCode.UnwillingToPerform => "L'annuaire a refusé l'opération (mot de passe non conforme ou opération interdite).",
            ResultCode.ObjectClassViolation => "Attribut non autorisé pour ce type d'objet.",
            ResultCode.InvalidDNSyntax => "DN invalide.",
            ResultCode.InvalidAttributeSyntax => "Format de valeur invalide.",
            ResultCode.SizeLimitExceeded => "Trop de résultats : affinez la recherche.",
            _ => $"Erreur de l'annuaire ({code})."
        };
    }

    public static string Describe(LdapException ex) => ex.ErrorCode switch
    {
        49 => "Le compte de service a été refusé par l'annuaire (identifiants invalides).",
        81 => "Annuaire injoignable (serveur, port 636 ou certificat LDAPS).",
        85 => "L'annuaire n'a pas répondu à temps.",
        91 => "Connexion à l'annuaire impossible.",
        _ => $"Erreur de connexion à l'annuaire (code {ex.ErrorCode})."
    };
}
