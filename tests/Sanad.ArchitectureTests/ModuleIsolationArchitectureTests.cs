using System.Reflection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Actions;
using Sanad.Modules.AgentGateway;
using Sanad.Modules.Assessment;
using Sanad.Modules.Audit;
using Sanad.Modules.Copilot;
using Sanad.Modules.Directory;
using Sanad.Modules.Firewall;
using Sanad.Modules.Identity;
using Sanad.Modules.NetworkRadar;
using Sanad.Modules.Notifications;
using Sanad.Modules.Reporting;
using Sanad.Modules.Tenancy;
using Sanad.Modules.Vault;
using Sanad.SiteSensor;
using Sanad.SiteSensor.Handlers;
using Xunit;

namespace Sanad.ArchitectureTests;

public sealed class ModuleIsolationArchitectureTests
{
    private static IReadOnlyList<ISanadModule> GetAllModules() =>
    [
        new TenancyModule(),
        new IdentityModule(),
        new AgentGatewayModule(),
        new DirectoryModule(),
        new ActionsModule(),
        new NetworkRadarModule(),
        new FirewallModule(),
        new VaultModule(),
        new AssessmentModule(),
        new CopilotModule(),
        new NotificationsModule(),
        new ReportingModule(),
        new AuditModule()
    ];

    [Fact]
    public void ControlPlane_MustHaveExactly13Modules_WithExpectedIsolatedPostgresSchemas()
    {
        var expectedSchemas = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Tenancy"] = "tenancy",
            ["Identity"] = "iam",
            ["AgentGateway"] = "agents",
            ["Directory"] = "dir",
            ["Actions"] = "act",
            ["NetworkRadar"] = "net",
            ["Firewall"] = "fw",
            ["Vault"] = "vault",
            ["Assessment"] = "assess",
            ["Copilot"] = "ai",
            ["Notifications"] = "notify",
            ["Reporting"] = "report",
            ["Audit"] = "audit"
        };

        var modules = GetAllModules();
        Assert.Equal(13, modules.Count);

        var uniqueSchemas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var module in modules)
        {
            Assert.True(expectedSchemas.TryGetValue(module.Name, out var expectedSchema),
                $"Unexpected module '{module.Name}'.");
            Assert.Equal(expectedSchema, module.PostgresSchema);
            Assert.True(uniqueSchemas.Add(module.PostgresSchema),
                $"Duplicate PostgreSQL schema '{module.PostgresSchema}' detected.");
        }
    }

    [Fact]
    public void ModuleImplementations_MustNeverReferenceOtherModuleImplementationsDirectly()
    {
        var modules = GetAllModules();
        var implAssemblies = modules
            .Select(m => m.GetType().Assembly)
            .Distinct()
            .ToArray();

        var implNames = implAssemblies
            .Select(a => a.GetName().Name!)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var assembly in implAssemblies)
        {
            var currentName = assembly.GetName().Name!;
            var forbiddenReferences = assembly.GetReferencedAssemblies()
                .Select(r => r.Name!)
                .Where(refName => refName != currentName && implNames.Contains(refName))
                .ToArray();

            Assert.True(
                forbiddenReferences.Length == 0,
                $"Architecture violation: '{currentName}' directly references module implementation(s): [{string.Join(", ", forbiddenReferences)}]. Modules may only reference *.Contracts assemblies.");
        }
    }

    [Fact]
    public void ModulesAndBuildingBlocks_MustNeverReferenceHostOrAgentAssemblies()
    {
        var forbiddenPrefixes = new[] { "Sanad.Api", "Sanad.Workers", "Sanad.SiteSensor" };
        var domainAssemblies = GetAllModules()
            .Select(m => m.GetType().Assembly)
            .Append(typeof(ISanadModule).Assembly)
            .Distinct();

        foreach (var assembly in domainAssemblies)
        {
            var badRefs = assembly.GetReferencedAssemblies()
                .Select(r => r.Name!)
                .Where(name => forbiddenPrefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal)))
                .ToArray();

            Assert.Empty(badRefs);
        }
    }

    [Fact]
    public void SiteSensorAgent_MustNeverReferenceServerModulesOrServerDatabaseDrivers()
    {
        Assembly[] agentAssemblies =
        [
            typeof(SiteSensorWorker).Assembly,
            typeof(CompiledActionHandlerRegistry).Assembly
        ];

        foreach (var assembly in agentAssemblies)
        {
            var references = assembly.GetReferencedAssemblies()
                .Select(r => r.Name!)
                .ToArray();

            Assert.DoesNotContain(references, r => r.StartsWith("Sanad.Modules.", StringComparison.Ordinal));
            Assert.DoesNotContain(references, r => r.Equals("Npgsql", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(references, r => r.Equals("StackExchange.Redis", StringComparison.OrdinalIgnoreCase));
        }
    }
}
