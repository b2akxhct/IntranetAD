using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Services;

namespace IntranetAD.Pages;

/// <summary>« Mes machines » : ordinateurs dont l'utilisateur est le gestionnaire (« Géré par »).</summary>
public sealed class MachinesModel(MyMachines myMachines, PortalClock clock) : AppPageModel
{
    public IReadOnlyList<AdComputer> Machines { get; private set; } = [];
    public PortalClock Clock => clock;

    public void OnGet() => Machines = myMachines.For(ActorDn, fresh: true);
}
