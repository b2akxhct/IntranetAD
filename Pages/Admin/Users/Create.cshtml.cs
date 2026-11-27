using System.ComponentModel.DataAnnotations;
using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Users;

public sealed class CreateModel(
    DirectoryService directory,
    AdminGuard guard,
    AuditLog audit,
    PortalClock clock) : AppPageModel
{
    public sealed class InputModel
    {
        [Required(ErrorMessage = "Emplacement requis.")]
        public string ContainerDn { get; set; } = "";

        [Required(ErrorMessage = "Identifiant requis."), StringLength(20)]
        [RegularExpression(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$", ErrorMessage = "Identifiant : lettres, chiffres, . _ - (20 max).")]
        public string Sam { get; set; } = "";

        [StringLength(64)] public string? GivenName { get; set; }
        [StringLength(64)] public string? Sn { get; set; }

        [Display(Name = "Nom complet (CN)"), StringLength(64)]
        public string? Cn { get; set; }

        [StringLength(256)] public string? Upn { get; set; }

        [EmailAddress(ErrorMessage = "Email invalide."), StringLength(256)]
        public string? Mail { get; set; }

        [StringLength(1024)] public string? Description { get; set; }

        [Required(ErrorMessage = "Mot de passe requis."), DataType(DataType.Password)]
        public string Password { get; set; } = "";

        [Compare(nameof(Password), ErrorMessage = "La confirmation ne correspond pas."), DataType(DataType.Password)]
        public string? ConfirmPassword { get; set; }

        public bool Enabled { get; set; } = true;
        public bool MustChangePassword { get; set; } = true;
        public bool ExpNever { get; set; } = true;
        public string? ExpDate { get; set; }
        public string? ExpTime { get; set; }
    }

    [BindProperty] public InputModel Input { get; set; } = new();

    public IReadOnlyList<AdContainer> Containers { get; private set; } = [];
    public string? UpnSuffix => directory.Options.DefaultUpnSuffix;

    public IActionResult OnGet()
    {
        if (!LoadContainers()) return RedirectToPage("Index");
        Input.ContainerDn = directory.Options.ManagedBaseDn;
        return Page();
    }

    public IActionResult OnPost()
    {
        var sam = Input.Sam.Trim();
        var cn = string.IsNullOrWhiteSpace(Input.Cn) ? $"{Input.GivenName} {Input.Sn}".Trim() : Input.Cn.Trim();
        if (cn.Length == 0) cn = sam;
        var upn = string.IsNullOrWhiteSpace(Input.Upn)
            ? (string.IsNullOrWhiteSpace(UpnSuffix) ? "" : $"{sam}@{UpnSuffix}")
            : Input.Upn.Trim();

        if (!InputRules.IsValidName(cn)) ModelState.AddModelError("Input.Cn", "Nom complet invalide (1 à 64 caractères).");
        if (!InputRules.IsValidUpn(upn)) ModelState.AddModelError("Input.Upn", "UPN invalide (ex. prenom.nom@domaine).");

        DateTimeOffset? expires = null;
        if (!Input.ExpNever && !string.IsNullOrWhiteSpace(Input.ExpDate))
        {
            if (clock.TryParseLocal(Input.ExpDate, Input.ExpTime, out var e)) expires = e;
            else ModelState.AddModelError("Input.ExpDate", "Date ou heure d'expiration invalide.");
        }

        if (!ModelState.IsValid)
        {
            LoadContainers();
            return Page();
        }

        try
        {
            var container = guard.RequireManagedContainer(Input.ContainerDn);
            if (directory.FindUserBySam(sam) is not null)
                throw new DirectoryOperationFailedException($"L'identifiant {sam} est déjà utilisé.");

            var dn = directory.CreateUser(new NewUserRequest(
                container, cn, sam, upn,
                Input.GivenName, Input.Sn, Input.Mail, Input.Description,
                Input.Password, Input.Enabled, Input.MustChangePassword, expires));

            audit.Success("user.create", dn);
            FlashOk($"Utilisateur {sam} créé.");
            return RedirectToPage("Details", new { sam });
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("user.create", sam, ex.Message);
            ModelState.AddModelError(string.Empty, ex.Message);
            LoadContainers();
            return Page();
        }
    }

    private bool LoadContainers()
    {
        try
        {
            Containers = directory.ListContainers(includeProtection: false);
            return true;
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
            return false;
        }
    }
}
