using System.Security.Claims;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IntranetAD.Pages;

/// <summary>Base commune : messages flash (PRG) et identité de l'acteur.</summary>
public abstract class AppPageModel : PageModel
{
    public const string FlashOkKey = "Flash.Ok";
    public const string FlashErrKey = "Flash.Err";

    protected void FlashOk(string message) => TempData[FlashOkKey] = message;
    protected void FlashErr(string message) => TempData[FlashErrKey] = message;

    /// <summary>DN de l'utilisateur connecté (issu de la session, jamais d'un formulaire).</summary>
    protected string ActorDn => User.FindFirstValue(AppClaims.Dn) ?? "";

    protected string ClientIp => HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    protected IEnumerable<string> ActorGroupCns => User.FindAll(AppClaims.Group).Select(c => c.Value);
}

/// <summary>Modèle de la liste déroulante d'OU / conteneurs.</summary>
public sealed record ContainerSelectModel(
    string Name,
    IReadOnlyList<AdContainer> Options,
    string? Selected = null,
    bool Required = true,
    string? Placeholder = "— Choisir —",
    bool OnlyOus = false,
    string? Id = null);
