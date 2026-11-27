using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages;

public sealed class IndexModel : AppPageModel
{
    public IActionResult OnGet() => RedirectToPage("/Profile");
}
