using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace IntranetAD.Pages.Admin.Machines;

/// <summary>Ordinateurs du domaine, par OU, avec leur attribution (« Géré par »).</summary>
public sealed class IndexModel(
    DirectoryService directory,
    AdminGuard guard,
    IOptions<PortalOptions> portal,
    IOptions<DashboardOptions> dashboard) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    [BindProperty(SupportsGet = true)] public string? Ou { get; set; }
    [BindProperty(SupportsGet = true)] public ComputerStateFilter State { get; set; } = ComputerStateFilter.All;
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;

    public PagedResult<AdComputer>? Result { get; private set; }
    public IReadOnlyList<string> Containers { get; private set; } = [];
    public IReadOnlyDictionary<string, AdUserRef> Owners { get; private set; } = new Dictionary<string, AdUserRef>();
    public string ManagedBase => directory.Options.ManagedBaseDn;
    public int InactiveDays => dashboard.Value.InactiveDays;
    public AdminGuard Guard => guard;

    public void OnGet()
    {
        try
        {
            Containers = directory.ListComputerContainers();
            var ou = Containers.FirstOrDefault(c => LdapSyntax.SameDn(c, Ou));
            Result = directory.SearchComputers(Q, ou, State, InactiveDays, PageNumber, portal.Value.AdminPageSize);
            Owners = directory.GetUserRefs(Result.Items.Select(c => c.ManagedBy));
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }
    }
}
