using System.ComponentModel.DataAnnotations;
using IntranetAD.Infrastructure;
using IntranetAD.Services;
using IntranetAD.Services.Monitoring;
using IntranetAD.Services.Tools;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin;

public sealed class ToolsModel(ToolRepository tools, AuditLog audit, ServiceStatusStore statuses) : AppPageModel
{
    public ServiceStatus? Status(Tool t) => statuses.Get(ServiceStatusStore.ToolKey(t.Id));

    public sealed class InputModel
    {
        public long Id { get; set; }

        [Required(ErrorMessage = "Titre requis."), StringLength(100)]
        public string Title { get; set; } = "";

        [StringLength(500)] public string? Description { get; set; }

        [Required(ErrorMessage = "URL requise."), StringLength(2048)]
        public string Url { get; set; } = "";

        [StringLength(2048)] public string? Icon { get; set; }

        /// <summary>CN séparés par des virgules ; vide = tout le monde.</summary>
        [StringLength(1024)] public string? Groups { get; set; }

        [Range(0, 100000)] public int SortOrder { get; set; } = 1000;
        [StringLength(2000)] public string? Instructions { get; set; }
        [StringLength(100)] public string? LoginHintPrefix { get; set; }
        [StringLength(100)] public string? LoginHintSuffix { get; set; }
        public bool ShowLoginHint { get; set; }
        public bool Enabled { get; set; } = true;
        public bool Monitor { get; set; } = true;
        [StringLength(2048)] public string? CheckUrl { get; set; }
    }

    [BindProperty] public InputModel Input { get; set; } = new();
    public IReadOnlyList<Tool> All { get; private set; } = [];
    public bool Editing => Input.Id > 0;

    public IActionResult OnGet(long? id)
    {
        All = tools.All();
        if (id is > 0)
        {
            var t = tools.Find(id.Value);
            if (t is null)
            {
                FlashErr("Outil introuvable.");
                return RedirectToPage();
            }
            Input = new InputModel
            {
                Id = t.Id,
                Title = t.Title,
                Description = t.Description,
                Url = t.Url,
                Icon = t.Icon,
                Groups = string.Join(", ", t.GroupCns),
                SortOrder = t.SortOrder,
                Instructions = t.Instructions,
                LoginHintPrefix = t.LoginHintPrefix,
                LoginHintSuffix = t.LoginHintSuffix,
                ShowLoginHint = t.ShowLoginHint,
                Enabled = t.Enabled,
                Monitor = t.Monitor,
                CheckUrl = t.CheckUrl,
            };
        }
        return Page();
    }

    public IActionResult OnPostSave()
    {
        // Seules les URL http(s) sont acceptées : pas de javascript:, data:, file:...
        if (!InputRules.IsHttpUrl(Input.Url?.Trim()))
            ModelState.AddModelError("Input.Url", "URL http(s) complète attendue.");
        var icon = Input.Icon?.Trim() ?? "";
        if (icon.Length > 0 && !InputRules.IsHttpUrl(icon) && !(icon.StartsWith('/') && !icon.StartsWith("//", StringComparison.Ordinal)))
            ModelState.AddModelError("Input.Icon", "Icône : URL http(s) ou chemin local commençant par /.");

        var checkUrl = Input.CheckUrl?.Trim() ?? "";
        if (checkUrl.Length > 0 && !InputRules.IsHttpUrl(checkUrl))
            ModelState.AddModelError("Input.CheckUrl", "URL http(s) complète attendue.");

        var groups = (Input.Groups ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (groups.Any(g => !InputRules.IsValidName(g)))
            ModelState.AddModelError("Input.Groups", "Groupes : noms (CN) séparés par des virgules.");

        if (!ModelState.IsValid)
        {
            All = tools.All();
            return Page();
        }

        var tool = new Tool
        {
            Id = Input.Id,
            Title = Input.Title.Trim(),
            Description = Input.Description?.Trim() ?? "",
            Url = (Input.Url ?? "").Trim(),
            Icon = icon,
            GroupCns = groups,
            SortOrder = Input.SortOrder,
            Instructions = Input.Instructions?.Trim() ?? "",
            LoginHintPrefix = Input.LoginHintPrefix?.Trim() ?? "",
            LoginHintSuffix = Input.LoginHintSuffix?.Trim() ?? "",
            ShowLoginHint = Input.ShowLoginHint,
            Enabled = Input.Enabled,
            Monitor = Input.Monitor,
            CheckUrl = checkUrl,
        };

        if (tool.Id > 0 && tools.Find(tool.Id) is null)
        {
            FlashErr("Outil introuvable.");
            return RedirectToPage();
        }

        var id = tools.Save(tool);
        audit.Success(Input.Id > 0 ? "tool.update" : "tool.create", $"tool:{id}", tool.Title);
        FlashOk(Input.Id > 0 ? "Outil mis à jour." : "Outil ajouté.");
        return RedirectToPage();
    }

    public IActionResult OnPostDelete(long id)
    {
        var t = tools.Find(id);
        if (t is null)
        {
            FlashErr("Outil introuvable.");
            return RedirectToPage();
        }
        tools.Delete(id);
        audit.Success("tool.delete", $"tool:{id}", t.Title);
        FlashOk($"Outil « {t.Title} » supprimé.");
        return RedirectToPage();
    }

    public IActionResult OnPostMove(long id, string? dir)
    {
        tools.Move(id, up: dir == "up");
        return RedirectToPage();
    }
}
