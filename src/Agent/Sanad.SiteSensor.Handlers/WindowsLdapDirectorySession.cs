using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.SiteSensor.Handlers;

public sealed record LdapObjectSnapshot(
    Guid ObjectGuid,
    string DistinguishedName,
    string ObjectClass,
    long UsnChanged,
    IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes,
    bool HasChildObjects = false);

/// <summary>
/// Clean protocol boundary over System.DirectoryServices.Protocols (LDAPv3 with Kerberos Signing & Sealing).
/// Allows compiled handlers to run against real Windows Server Domain Controllers in production
/// and deterministic in-memory protocol verifiers in CI tests without raw PowerShell scripts.
/// </summary>
public interface ILdapDirectorySession
{
    string DelegatedRootOuDn { get; }
    Task<LdapObjectSnapshot?> GetByGuidAsync(Guid objectGuid, CancellationToken cancellationToken);
    Task<LdapObjectSnapshot?> GetByDnAsync(string distinguishedName, CancellationToken cancellationToken);
    Task<long> CreateObjectAsync(string distinguishedName, IReadOnlyDictionary<string, object[]> attributes, CancellationToken cancellationToken);
    Task<long> ModifyAttributesAsync(string distinguishedName, IReadOnlyDictionary<string, object[]?> replacements, CancellationToken cancellationToken);
    Task<long> ModifySetMembershipAsync(string groupDn, string memberDn, bool addMember, CancellationToken cancellationToken);
    Task<long> MoveObjectAsync(string currentDn, string newRdn, string newParentOuDn, CancellationToken cancellationToken);
    Task DeleteObjectAsync(string distinguishedName, CancellationToken cancellationToken);
}

/// <summary>
/// Production Windows Server LDAPv3 session using gMSA Kerberos Negotiate with mandatory LDAP Signing & Sealing.
/// </summary>
public sealed class WindowsLdapDirectorySession : ILdapDirectorySession, IDisposable
{
    private readonly LdapConnection _connection;

    public string DelegatedRootOuDn { get; }

    public WindowsLdapDirectorySession(string domainControllerHost, string delegatedRootOuDn, int port = 389)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(domainControllerHost);
        if (!SecurityInputSanitizer.IsValidDistinguishedName(delegatedRootOuDn))
        {
            throw new ArgumentException("Delegated root OU DN is invalid.", nameof(delegatedRootOuDn));
        }

        DelegatedRootOuDn = delegatedRootOuDn.Trim();

        var identifier = new LdapDirectoryIdentifier(domainControllerHost, port, fullyQualifiedDnsHostName: true, connectionless: false);
        _connection = new LdapConnection(identifier)
        {
            AuthType = AuthType.Negotiate,
            AutoBind = true
        };
        _connection.SessionOptions.ProtocolVersion = 3;
        _connection.SessionOptions.Signing = true;
        _connection.SessionOptions.Sealing = true;
        _connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
    }

    public Task<LdapObjectSnapshot?> GetByGuidAsync(Guid objectGuid, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var guidBindDn = $"<GUID={objectGuid:D}>";
        return GetByDnAsync(guidBindDn, cancellationToken);
    }

    public Task<LdapObjectSnapshot?> GetByDnAsync(string distinguishedName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            var req = new SearchRequest(distinguishedName, "(objectClass=*)", SearchScope.Base, "*");
            var resp = (SearchResponse)_connection.SendRequest(req);
            if (resp.Entries.Count == 0)
            {
                return Task.FromResult<LdapObjectSnapshot?>(null);
            }

            var entry = resp.Entries[0];
            var attrs = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
            Guid guid = Guid.Empty;
            long usn = 0;
            var objClass = "top";

            foreach (string attrName in entry.Attributes.AttributeNames)
            {
                var attr = entry.Attributes[attrName];
                if (attrName.Equals("objectGUID", StringComparison.OrdinalIgnoreCase))
                {
                    var bytes = (byte[])attr.GetValues(typeof(byte[]))[0];
                    guid = new Guid(bytes);
                    continue;
                }

                var strVals = attr.GetValues(typeof(string)).Cast<string>().ToArray();
                attrs[attrName] = strVals;

                if (attrName.Equals("uSNChanged", StringComparison.OrdinalIgnoreCase) && strVals.Length > 0)
                {
                    _ = long.TryParse(strVals[0], CultureInfo.InvariantCulture, out usn);
                }
                else if (attrName.Equals("objectClass", StringComparison.OrdinalIgnoreCase) && strVals.Length > 0)
                {
                    objClass = strVals[^1];
                }
            }

            var childReq = new SearchRequest(entry.DistinguishedName, "(objectClass=*)", SearchScope.OneLevel, "distinguishedName")
            {
                SizeLimit = 1
            };
            var hasChildren = false;
            try
            {
                var childResp = (SearchResponse)_connection.SendRequest(childReq);
                hasChildren = childResp.Entries.Count > 0;
            }
            catch (DirectoryOperationException)
            {
                hasChildren = false;
            }

            return Task.FromResult<LdapObjectSnapshot?>(
                new LdapObjectSnapshot(guid, entry.DistinguishedName, objClass, usn, attrs, hasChildren));
        }
        catch (DirectoryOperationException)
        {
            return Task.FromResult<LdapObjectSnapshot?>(null);
        }
    }

    public async Task<long> CreateObjectAsync(
        string distinguishedName,
        IReadOnlyDictionary<string, object[]> attributes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        cancellationToken.ThrowIfCancellationRequested();

        var addReq = new AddRequest(distinguishedName);
        foreach (var (key, values) in attributes)
        {
            addReq.Attributes.Add(new DirectoryAttribute(key, values));
        }

        _ = _connection.SendRequest(addReq);
        var verify = await GetByDnAsync(distinguishedName, cancellationToken)
            ?? throw new InvalidOperationException($"Read-back verification failed after creating '{distinguishedName}'.");
        return verify.UsnChanged;
    }

    public async Task<long> ModifyAttributesAsync(
        string distinguishedName,
        IReadOnlyDictionary<string, object[]?> replacements,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(replacements);
        cancellationToken.ThrowIfCancellationRequested();

        var modReq = new ModifyRequest(distinguishedName);
        foreach (var (attrName, newValues) in replacements)
        {
            var mod = new DirectoryAttributeModification
            {
                Name = attrName,
                Operation = DirectoryAttributeOperation.Replace
            };

            if (newValues is { Length: > 0 })
            {
                foreach (var val in newValues)
                {
                    switch (val)
                    {
                        case byte[] rawBytes:
                            mod.Add(rawBytes);
                            break;
                        case string s:
                            mod.Add(s);
                            break;
                        default:
                            mod.Add(Convert.ToString(val, CultureInfo.InvariantCulture) ?? string.Empty);
                            break;
                    }
                }
            }

            modReq.Modifications.Add(mod);
        }

        _ = _connection.SendRequest(modReq);
        var verify = await GetByDnAsync(distinguishedName, cancellationToken)
            ?? throw new InvalidOperationException($"Read-back verification failed after modifying '{distinguishedName}'.");
        return verify.UsnChanged;
    }

    public async Task<long> ModifySetMembershipAsync(
        string groupDn,
        string memberDn,
        bool addMember,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var mod = new DirectoryAttributeModification
        {
            Name = "member",
            Operation = addMember ? DirectoryAttributeOperation.Add : DirectoryAttributeOperation.Delete
        };
        mod.Add(memberDn);

        var req = new ModifyRequest(groupDn);
        req.Modifications.Add(mod);
        _ = _connection.SendRequest(req);

        var verify = await GetByDnAsync(groupDn, cancellationToken)
            ?? throw new InvalidOperationException($"Read-back verification failed on group '{groupDn}'.");
        return verify.UsnChanged;
    }

    public async Task<long> MoveObjectAsync(
        string currentDn,
        string newRdn,
        string newParentOuDn,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var moveReq = new ModifyDNRequest(currentDn, newParentOuDn, newRdn) { DeleteOldRdn = true };
        _ = _connection.SendRequest(moveReq);

        var destinationDn = $"{newRdn},{newParentOuDn}";
        var verify = await GetByDnAsync(destinationDn, cancellationToken)
            ?? throw new InvalidOperationException($"Read-back verification failed after moving to '{destinationDn}'.");
        return verify.UsnChanged;
    }

    public Task DeleteObjectAsync(string distinguishedName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _ = _connection.SendRequest(new DeleteRequest(distinguishedName));
        return Task.CompletedTask;
    }

    public void Dispose() => _connection.Dispose();
}
