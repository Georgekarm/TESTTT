using Sanad.Modules.Assessment;
using Xunit;

namespace Sanad.RuleTests;

public sealed class AssessmentModuleSmokeTests
{
    [Fact]
    public void AssessmentModule_ExposesExpectedPostgresSchema()
    {
        var module = new AssessmentModule();
        Assert.Equal("assess", module.PostgresSchema);
    }
}
