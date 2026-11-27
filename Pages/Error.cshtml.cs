using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages;

/// <summary>
/// Page d'erreur : exceptions (500) et codes HTTP sans contenu (400, 403, 404...) rejoués par
/// UseStatusCodePagesWithReExecute.
/// </summary>
[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
[IgnoreAntiforgeryToken]
public sealed class ErrorModel : AppPageModel
{
    public string? RequestId { get; private set; }
    public int Code { get; private set; } = 500;

    public string Heading => Code switch
    {
        400 => "Formulaire expiré",
        403 => "Accès refusé",
        404 => "Page introuvable",
        405 => "Action non autorisée",
        _ => "Une erreur est survenue",
    };

    public string Explanation => Code switch
    {
        400 => "Le formulaire a expiré ou a été envoyé deux fois (double clic, retour arrière). Rechargez la page et recommencez.",
        403 => "Votre compte n'a pas les droits nécessaires pour cette action.",
        404 => "Cette adresse n'existe pas, ou l'élément a été supprimé.",
        405 => "Cette action ne peut pas être faite de cette façon. Revenez à la page précédente.",
        _ => "L'incident a été journalisé. Réessayez dans un instant.",
    };

    public void OnGet(int? code)
    {
        Code = code is >= 400 and <= 599 ? code.Value : 500;
        RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;
    }

    // Le gestionnaire d'erreurs rejoue la requête avec sa méthode d'origine.
    public void OnPost(int? code) => OnGet(code);
}
