using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace IntranetAD.Pages.Admin.Domain;

/// <summary>
/// Fiche d'un groupe : informations, nature (intégré, système, privilégié) et membres.
/// Les membres incluent les comptes dont c'est le groupe principal (ex. « Utilisateurs du domaine »),
/// absents de l'attribut member.
/// </summary>
public sealed class GroupModel(
    DirectoryService directory,
    AdminGuard guard,
    AuditLog audit,
    IOptions<PortalOptions> portal) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string Dn { get; set; } = "";
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;

    public AdGroup? Group { get; private set; }
    public PagedResult<AdMember>? Members { get; private set; }
    public int PrimaryMemberCount { get; private set; }

    /// <summary>Raison pour laquelle les membres ne sont pas modifiables (null = modifiables).</summary>
    public string? ReadOnlyReason { get; private set; }

    public IActionResult OnGet()
    {
        try
        {
            Group = directory.GetGroupByDn(Dn);
            if (Group is null)
            {
                FlashErr("Groupe introuvable.");
                return RedirectToPage("Groups");
            }

            try { guard.RequireGroupForMembership(Group.Dn, User); }
            catch (DirectoryOperationFailedException ex) { ReadOnlyReason = ex.Message; }

            Members = directory.GetGroupMembers(Group, Q, PageNumber, portal.Value.AdminPageSize);
            PrimaryMemberCount = Members.Items.Count(m => m.ViaPrimaryGroup);
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
            return RedirectToPage("Groups");
        }
        return Page();
    }

    public IActionResult OnPostAddMember(string? sam)
    {
        try
        {
            var g = guard.RequireGroupForMembership(Dn, User);
            var u = guard.RequireManageableUser(sam?.Trim(), User);
            if (u.IsMemberOf(g.Dn))
                throw new DirectoryOperationFailedException(u.IsPrimaryGroup(g.Dn)
                    ? $"{g.Cn} est déjà le groupe principal de {u.Sam}."
                    : $"{u.Sam} est déjà membre de {g.Cn}.");

            directory.AddMember(g.Dn, u.Dn);
            audit.Success("group.member.add", g.Dn, $"membre={u.Dn}");
            FlashOk($"{u.Sam} ajouté à {g.Cn}.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("group.member.add", Dn, ex.Message);
            FlashErr(ex.Message);
        }
        return Back();
    }

    public IActionResult OnPostRemoveMember(string? memberDn)
    {
        try
        {
            var g = guard.RequireGroupForMembership(Dn, User);
            var u = directory.GetUserByDn(memberDn)
                    ?? throw new DirectoryOperationFailedException("Seuls les comptes utilisateurs peuvent être retirés depuis le portail.");
            guard.EnsureManageable(u, User);
            if (u.IsPrimaryGroup(g.Dn))
                throw new DirectoryOperationFailedException(
                    $"{g.Cn} est le groupe principal de {u.Sam} : changez d'abord son groupe principal depuis sa fiche.");

            directory.RemoveMember(g.Dn, u.Dn);
            audit.Success("group.member.remove", g.Dn, $"membre={u.Dn}");
            FlashOk($"{u.Sam} retiré de {g.Cn}.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("group.member.remove", Dn, ex.Message);
            FlashErr(ex.Message);
        }
        return Back();
    }

    private IActionResult Back() => RedirectToPage(new { dn = Dn, q = Q, p = PageNumber });
}
