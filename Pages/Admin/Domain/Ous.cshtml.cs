using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Domain;

public sealed class OusModel(DirectoryService directory, AdminGuard guard, AuditLog audit) : AppPageModel
{
    public IReadOnlyList<AdContainer> Containers { get; private set; } = [];
    public string ManagedBase => directory.Options.ManagedBaseDn;

    public void OnGet()
    {
        try
        {
            Containers = directory.ListContainers(includeProtection: true);
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }
    }

    public IActionResult OnPostCreate(string? parentDn, string? name, string? description, bool protect)
    {
        var ouName = name?.Trim() ?? "";
        try
        {
            if (!InputRules.IsValidOuName(ouName))
                throw new DirectoryOperationFailedException("Nom d'OU invalide : 1 à 64 caractères, sans , = + < > # ; \" \\");
            if (description is { Length: > 1024 }) throw new DirectoryOperationFailedException("Description trop longue (1024 max).");

            var parent = guard.RequireManagedContainer(parentDn);
            var dn = directory.CreateOu(parent, ouName, description, protect);
            audit.Success("ou.create", dn, protect ? "protégée" : null);
            FlashOk($"OU {ouName} créée.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("ou.create", ouName, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }

    public IActionResult OnPostUpdate(string? dn, string? newName, string? newParentDn, string? description, bool clearDescription, string? protect)
    {
        try
        {
            var ou = guard.RequireManagedOu(dn);

            var renamed = string.IsNullOrWhiteSpace(newName) ? null : newName.Trim();
            if (renamed is not null && !InputRules.IsValidOuName(renamed))
                throw new DirectoryOperationFailedException("Nouveau nom d'OU invalide.");

            string? parent = null;
            if (!string.IsNullOrWhiteSpace(newParentDn))
            {
                parent = guard.RequireManagedContainer(newParentDn);
                if (LdapSyntax.IsSameOrUnder(parent, ou.Dn))
                    throw new DirectoryOperationFailedException("Impossible de déplacer une OU dans elle-même ou dans une de ses sous-OU.");
            }

            string? desc = clearDescription ? "" : string.IsNullOrWhiteSpace(description) ? null : description.Trim();
            if (desc is { Length: > 1024 }) throw new DirectoryOperationFailedException("Description trop longue (1024 max).");

            bool? protection = protect switch { "1" => true, "0" => false, _ => null };

            if (renamed is null && parent is null && desc is null && protection is null)
            {
                FlashOk("Aucune modification demandée.");
                return RedirectToPage();
            }

            var newDn = directory.UpdateOu(new UpdateOuRequest(ou.Dn, renamed, parent, desc, protection));
            audit.Success("ou.update", ou.Dn, newDn == ou.Dn ? null : $"→ {newDn}");
            FlashOk("OU mise à jour.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("ou.update", dn ?? "", ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }

    public IActionResult OnPostDelete(string? dn)
    {
        try
        {
            var ou = guard.RequireManagedOu(dn);
            if (ou.IsProtected == true)
                throw new DirectoryOperationFailedException("Cette OU est protégée contre la suppression : retirez d'abord la protection.");
            directory.Delete(ou.Dn);
            audit.Success("ou.delete", ou.Dn);
            FlashOk($"OU {ou.Name} supprimée.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("ou.delete", dn ?? "", ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }
}
