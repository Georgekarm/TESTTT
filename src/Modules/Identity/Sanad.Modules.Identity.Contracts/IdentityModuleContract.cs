namespace Sanad.Modules.Identity.Contracts;

/// <summary>
/// Public cross-module contract boundary for the Identity module.
/// Users, Argon2id credentials, rotating JWT refresh tokens, TOTP, Passkeys (WebAuthn), and RBAC.
/// </summary>
public static class IdentityModuleContract
{
    public const string ModuleName = "Identity";
}
