using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace IntranetAD.Pages.Admin.Domain;

public sealed class GroupsModel(
    DirectoryService directory,
    AdminGuard guard,
    AuditLog audit,
    IOptions<PortalOptions> portal) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;

    public PagedResult<AdGroup>? Result { get; private set; }
    public IReadOnlyList<AdContainer> Containers { get; private set; } = [];
    public string ManagedBase => directory.Options.ManagedBaseDn;

    public void OnGet()
    {
        try
        {
            Containers = directory.ListContainers(includeProtection: false);
            // Un champ vide arrive en null : on se fie à la présence du paramètre (= "tout").
            if (Q is not null || Request.Query.ContainsKey("q"))
                Result = directory.SearchGroups(Q, directory.Options.EffectiveGroupBase, PageNumber, portal.Value.AdminPageSize);
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }
    }

    public IActionResult OnPostCreate(string? containerDn, string? cn, string? sam, string? description, GroupScope scope, bool security)
    {
        var name = cn?.Trim() ?? "";
        try
        {
            if (!InputRules.IsValidName(name)) throw new DirectoryOperationFailedException("Nom du groupe invalide (1 à 64 caractères).");
            var samValue = string.IsNullOrWhiteSpace(sam) ? name : sam.Trim();
            if (!InputRules.IsValidGroupSam(samValue))
                throw new DirectoryOperationFailedException("Nom pré-Windows 2000 invalide : lettres, chiffres, espace, . _ - (64 max).");
            if (description is { Length: > 1024 }) throw new DirectoryOperationFailedException("Description trop longue (1024 max).");

            var container = guard.RequireManagedContainer(containerDn);
            var dn = directory.CreateGroup(container, name, samValue, description, scope, security);
            audit.Success("group.create", dn);
            FlashOk($"Groupe {name} créé.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("group.create", name, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage(new { q = name.Length > 0 ? name : "*" });
    }

    public IActionResult OnPostDelete(string? dn)
    {
        try
        {
            var group = guard.RequireGroupForDeletion(dn);
            directory.Delete(group.Dn);
            audit.Success("group.delete", group.Dn);
            FlashOk($"Groupe {group.Cn} supprimé.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("group.delete", dn ?? "", ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage(new { q = Q ?? "*", p = PageNumber });
    }
}
