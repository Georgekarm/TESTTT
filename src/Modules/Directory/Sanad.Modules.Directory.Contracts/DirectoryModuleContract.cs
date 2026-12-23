namespace Sanad.Modules.Directory.Contracts;

/// <summary>
/// Public cross-module contract boundary for the Directory module.
/// Active Directory mirror (OUs, Users, Groups, Computers, GPOs), USN delta sync, and external Drift detection.
/// </summary>
public static class DirectoryModuleContract
{
    public const string ModuleName = "Directory";
}
