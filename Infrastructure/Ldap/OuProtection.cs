using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace IntranetAD.Infrastructure.Ldap;

/// <summary>
/// "Protéger contre la suppression accidentelle" = ACE explicite Deny (Delete + Delete Subtree) pour Tout le monde,
/// exactement ce que pose la console Utilisateurs et ordinateurs AD sur l'objet.
/// Les API de descripteurs de sécurité n'existent que sous Windows (cible de production).
/// </summary>
[SupportedOSPlatform("windows")]
public static class OuProtection
{
    private const int DeleteMask = 0x00010000 /* DELETE */ | 0x00000040 /* ADS_RIGHT_DS_DELETE_TREE */;
    private static readonly SecurityIdentifier Everyone = new("S-1-1-0");

    public static bool IsProtected(byte[] securityDescriptor)
    {
        var sd = new RawSecurityDescriptor(securityDescriptor, 0);
        return sd.DiscretionaryAcl is { } dacl && dacl.Cast<GenericAce>().Any(IsProtectionAce);
    }

    /// <summary>Retourne le nouveau descripteur, ou null si rien ne change.</summary>
    public static byte[]? Apply(byte[] securityDescriptor, bool protect)
    {
        var sd = new RawSecurityDescriptor(securityDescriptor, 0);
        var dacl = sd.DiscretionaryAcl ?? throw new DirectoryOperationFailedException("Descripteur de sécurité sans DACL : opération annulée.");

        var present = dacl.Cast<GenericAce>().Any(IsProtectionAce);
        if (present == protect) return null;

        if (protect)
        {
            // Les refus explicites passent en tête (ordre canonique).
            dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, DeleteMask, Everyone, false, null));
        }
        else
        {
            for (var i = dacl.Count - 1; i >= 0; i--)
            {
                if (!IsProtectionAce(dacl[i])) continue;
                var ace = (CommonAce)dacl[i];
                if ((ace.AccessMask & ~DeleteMask) == 0)
                    dacl.RemoveAce(i);
                else
                    ace.AccessMask &= ~DeleteMask;
            }
        }

        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static bool IsProtectionAce(GenericAce ace) =>
        ace is CommonAce ca
        && ca.AceQualifier == AceQualifier.AccessDenied
        && (ca.AceFlags & AceFlags.Inherited) == 0
        && ca.SecurityIdentifier == Everyone
        && (ca.AccessMask & DeleteMask) == DeleteMask;
}
