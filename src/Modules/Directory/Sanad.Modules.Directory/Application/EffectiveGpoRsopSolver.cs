using Sanad.Modules.Directory.Contracts;

namespace Sanad.Modules.Directory.Application;

/// <summary>
/// Deep Active Directory Resultant Set of Policy (RSOP) &amp; Security Token Precedence Solver.
/// Implements exact Windows LSDOU inheritance math:
/// 1. Expands recursive nested AD Security Groups (cycle-safe BFS) to construct the principal's effective security token.
/// 2. Walks the DN hierarchy (Domain Root -> Parent OUs -> Target Child OU) applying LinkOrder.
/// 3. Respects BlockInheritance on intermediate OUs while letting Enforced (No Override) links pierce through and win highest precedence.
/// 4. Resolves every Policy Setting conflict and flags SecurityDowngradeCollisions (e.g. an external-drift or weaker GPO overriding a SANAD-* hardening baseline).
/// </summary>
public static class EffectiveGpoRsopSolver
{
    public static GpoRsopReportDto ComputeEffectiveRsop(
        DirectoryPostureSnapshotDto directory,
        GpoRsopEvaluationRequestDto request)
    {
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(request);

        var tokenPrincipals = ResolveEffectiveTokenPrincipals(directory, request);
        var containerChain = BuildDomainToTargetOuChain(request.TargetOuDistinguishedName);

        var blockedOus = new HashSet<string>(
            (request.BlockInheritanceFlags ?? [])
                .Where(b => b.BlockInheritance)
                .Select(b => NormalizeDn(b.OuDistinguishedName)),
            StringComparer.OrdinalIgnoreCase);

        // Determine highest index in containerChain (closest to target) that sets BlockInheritance
        var highestBlockedIndex = -1;
        for (var i = containerChain.Count - 1; i >= 0; i--)
        {
            if (blockedOus.Contains(containerChain[i]))
            {
                highestBlockedIndex = i;
                break;
            }
        }

        // Collect all applicable GPO links in Windows application order (first applied -> last applied wins):
        // Normal links: Domain -> Parent OU -> Child OU (within each container: higher LinkOrder applied first, LinkOrder 1 applied later/wins)
        // Enforced links: Applied AFTER all normal links, with closest-to-Domain Enforced winning highest precedence!
        var normalCandidates = new List<(int ContainerDepth, int LinkOrder, GpoSummaryDto Gpo, GpoLinkDto Link, bool Skipped, string ReasonAr)>();
        var enforcedCandidates = new List<(int ContainerDepth, int LinkOrder, GpoSummaryDto Gpo, GpoLinkDto Link, bool Skipped, string ReasonAr)>();

        for (var depth = 0; depth < containerChain.Count; depth++)
        {
            var containerDn = containerChain[depth];
            foreach (var gpo in directory.GroupPolicies)
            {
                foreach (var link in gpo.Links.Where(l => NormalizeDn(l.TargetOuDn).Equals(containerDn, StringComparison.OrdinalIgnoreCase)))
                {
                    if (!link.IsLinkEnabled)
                    {
                        normalCandidates.Add((depth, link.LinkOrder, gpo, link, true, "الربط معطّل (Link Disabled) على هذه الوحدة."));
                        continue;
                    }

                    var filterMatched = DoesSecurityFilterMatch(gpo, tokenPrincipals);
                    if (!filterMatched)
                    {
                        var reason = !gpo.HasAuthenticatedUsersReadPermission
                            ? "مُستبعد بسبب نقص صلاحية القراءة MS16-072 (Authenticated Users Read)."
                            : "مُستبعد بفلتر الأمان (Security Filtering) لأن الحساب ليس ضمن المجموعات المستهدفة.";

                        if (link.IsEnforced)
                        {
                            enforcedCandidates.Add((depth, link.LinkOrder, gpo, link, true, reason));
                        }
                        else
                        {
                            normalCandidates.Add((depth, link.LinkOrder, gpo, link, true, reason));
                        }
                        continue;
                    }

                    if (!link.IsEnforced && highestBlockedIndex >= 0 && depth < highestBlockedIndex)
                    {
                        normalCandidates.Add((depth, link.LinkOrder, gpo, link, true, "تم حجب التوريث (Block Inheritance) في وحدة تنظيمية أقرب للجهاز."));
                        continue;
                    }

                    if (link.IsEnforced)
                    {
                        enforcedCandidates.Add((depth, link.LinkOrder, gpo, link, false, "مفروض إجبارياً (Enforced / No Override) — يتجاوز حجب التوريث ويأخذ أعلى أولوية."));
                    }
                    else
                    {
                        normalCandidates.Add((depth, link.LinkOrder, gpo, link, false, $"مطبق بالتوريث الهرمي (عمق {depth + 1} • ترتيب الربط {link.LinkOrder})."));
                    }
                }
            }
        }

        // Application order (first applied -> last applied wins):
        // 1) Normal links: lowest depth (Domain) to highest depth (Target OU), descending LinkOrder (so LinkOrder=1 wins over LinkOrder=2)
        var orderedNormal = normalCandidates
            .OrderBy(c => c.ContainerDepth)
            .ThenByDescending(c => c.LinkOrder)
            .ToList();

        // 2) Enforced links: highest depth to lowest depth (Domain Enforced applied LAST and wins over everything!)
        var orderedEnforced = enforcedCandidates
            .OrderByDescending(c => c.ContainerDepth)
            .ThenByDescending(c => c.LinkOrder)
            .ToList();

        var fullApplicationSequence = orderedNormal.Concat(orderedEnforced).ToList();
        var activeSequence = fullApplicationSequence.Where(c => !c.Skipped).ToList();

        // Build Precedence List (Rank 1 = highest winning policy, i.e. reverse of application order)
        var chainSteps = new List<AppliedGpoChainStepDto>();
        var activeRank = activeSequence.Count;
        foreach (var item in fullApplicationSequence)
        {
            var rank = item.Skipped ? 0 : activeRank--;
            chainSteps.Add(new AppliedGpoChainStepDto(
                PrecedenceRank: rank,
                GpoGuid: item.Gpo.GpoGuid,
                GpoDisplayName: item.Gpo.DisplayName,
                LinkedContainerDn: item.Link.TargetOuDn,
                IsEnforced: item.Link.IsEnforced,
                IsSanadManaged: item.Gpo.IsSanadManaged,
                HasExternalDrift: item.Gpo.HasExternalDrift,
                WasSkippedDueToFilterOrBlock: item.Skipped,
                EvaluationReasonAr: item.ReasonAr));
        }

        // Order returned steps cleanly: Rank 1 first, skipped items at the bottom
        var orderedChainSteps = chainSteps
            .OrderBy(s => s.WasSkippedDueToFilterOrBlock ? 1 : 0)
            .ThenBy(s => s.PrecedenceRank)
            .ToList();

        // Evaluate Effective Settings & Detect Policy Collisions
        var settingHistory = new Dictionary<string, List<(GpoSummaryDto Gpo, bool IsEnforced, GpoSettingItemDto Setting)>>(StringComparer.OrdinalIgnoreCase);

        foreach (var step in activeSequence)
        {
            foreach (var setting in step.Gpo.Settings.Where(s => s.Scope == request.Scope))
            {
                var key = !string.IsNullOrWhiteSpace(setting.RegistryOrPolicyKeyPath)
                    ? setting.RegistryOrPolicyKeyPath.Trim()
                    : $"{setting.CategoryPath}::{setting.SettingNameEn}".Trim();

                if (!settingHistory.TryGetValue(key, out var list))
                {
                    list = [];
                    settingHistory[key] = list;
                }
                list.Add((step.Gpo, step.Link.IsEnforced, setting));
            }
        }

        var effectiveSettings = new List<EffectiveGpoSettingResultDto>();
        var collisions = new List<GpoPolicyCollisionDto>();

        foreach (var (key, entries) in settingHistory)
        {
            var winner = entries[^1]; // Last applied wins in Windows GPO engine!
            var overriddenNames = new List<string>();

            for (var i = 0; i < entries.Count - 1; i++)
            {
                var loser = entries[i];
                overriddenNames.Add(loser.Gpo.DisplayName);

                var sameValue = string.Equals(
                    loser.Setting.ConfiguredValue.Trim(),
                    winner.Setting.ConfiguredValue.Trim(),
                    StringComparison.OrdinalIgnoreCase);

                var isSecurityDowngrade = !sameValue && (
                    winner.Gpo.HasExternalDrift ||
                    (loser.Gpo.IsSanadManaged && !winner.Gpo.IsSanadManaged) ||
                    IsKnownWeakerSecurityValue(key, loser.Setting.ConfiguredValue, winner.Setting.ConfiguredValue));

                var kind = sameValue
                    ? GpoCollisionKind.SameValueRedundant
                    : isSecurityDowngrade
                        ? GpoCollisionKind.SecurityHardeningDowngraded
                        : GpoCollisionKind.ValueOverridden;

                var explanationAr = kind switch
                {
                    GpoCollisionKind.SecurityHardeningDowngraded =>
                        $"تعارض أمني خطير! السياسة '{winner.Gpo.DisplayName}' فرضت قيمة أضعف ({winner.Setting.ConfiguredValue}) وألغت تحصين السياسة '{loser.Gpo.DisplayName}' ({loser.Setting.ConfiguredValue}).",
                    GpoCollisionKind.ValueOverridden =>
                        $"تعارض إعدادات: السياسة '{winner.Gpo.DisplayName}' غلبت السياسة '{loser.Gpo.DisplayName}' بسبب ترتيب التوريث أو الإجبار (Enforced).",
                    _ =>
                        $"تكرار غير ضروري: نفس القيمة ({winner.Setting.ConfiguredValue}) معرّفة في السياستين."
                };

                collisions.Add(new GpoPolicyCollisionDto(
                    SettingKey: key,
                    SettingNameAr: winner.Setting.SettingNameAr,
                    Kind: kind,
                    WinningGpoName: winner.Gpo.DisplayName,
                    WinningValue: winner.Setting.ConfiguredValue,
                    OverriddenGpoName: loser.Gpo.DisplayName,
                    OverriddenValue: loser.Setting.ConfiguredValue,
                    ExplanationAr: explanationAr));
            }

            effectiveSettings.Add(new EffectiveGpoSettingResultDto(
                SettingKey: key,
                SettingNameEn: winner.Setting.SettingNameEn,
                SettingNameAr: winner.Setting.SettingNameAr,
                EffectiveValue: winner.Setting.ConfiguredValue,
                WinningGpoName: winner.Gpo.DisplayName,
                WinningGpoIsEnforced: winner.IsEnforced,
                WinningGpoHasExternalDrift: winner.Gpo.HasExternalDrift,
                HasConflict: collisions.Any(c => c.SettingKey.Equals(key, StringComparison.OrdinalIgnoreCase) && c.Kind != GpoCollisionKind.SameValueRedundant),
                OverriddenGpoNames: overriddenNames));
        }

        return new GpoRsopReportDto(
            TargetName: request.TargetPrincipalOrComputerName,
            TargetOuDistinguishedName: request.TargetOuDistinguishedName,
            Scope: request.Scope,
            ResolvedSecurityTokenPrincipals: tokenPrincipals.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
            AppliedGpoOrder: orderedChainSteps,
            EffectiveSettings: effectiveSettings.OrderByDescending(e => e.HasConflict).ThenBy(e => e.SettingNameEn, StringComparer.OrdinalIgnoreCase).ToArray(),
            Collisions: collisions.OrderByDescending(c => c.Kind).ToArray(),
            SecurityDowngradeCollisionCount: collisions.Count(c => c.Kind == GpoCollisionKind.SecurityHardeningDowngraded));
    }

    private static HashSet<string> ResolveEffectiveTokenPrincipals(
        DirectoryPostureSnapshotDto directory,
        GpoRsopEvaluationRequestDto request)
    {
        var token = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Authenticated Users",
            "Everyone",
            request.TargetPrincipalOrComputerName
        };

        if (request.Scope == GpoPolicyScope.Computer)
        {
            token.Add("Domain Computers");
        }
        else
        {
            token.Add("Domain Users");
        }

        foreach (var extra in request.AdditionalSecurityGroups)
        {
            if (!string.IsNullOrWhiteSpace(extra))
            {
                token.Add(extra.Trim());
            }
        }

        // Cycle-safe BFS across nested AD Groups if user exists in mirror
        var user = directory.Users.FirstOrDefault(u =>
            u.SamAccountName.Equals(request.TargetPrincipalOrComputerName, StringComparison.OrdinalIgnoreCase) ||
            u.UserPrincipalName.Equals(request.TargetPrincipalOrComputerName, StringComparison.OrdinalIgnoreCase));

        if (user is not null)
        {
            var groupsByGuid = directory.Groups.ToDictionary(g => g.ObjectGuid);
            var visited = new HashSet<Guid>();
            var queue = new Queue<Guid>(user.DirectGroupGuids);

            while (queue.Count > 0)
            {
                var gId = queue.Dequeue();
                if (!visited.Add(gId) || !groupsByGuid.TryGetValue(gId, out var grp))
                {
                    continue;
                }

                token.Add(grp.SamAccountName);
                token.Add(grp.DisplayName);

                // Find parent groups containing this group (nested membership)
                foreach (var parent in directory.Groups.Where(pg => pg.DirectMemberObjectGuids.Contains(gId)))
                {
                    if (!visited.Contains(parent.ObjectGuid))
                    {
                        queue.Enqueue(parent.ObjectGuid);
                    }
                }
            }
        }

        return token;
    }

    private static List<string> BuildDomainToTargetOuChain(string targetOuDn)
    {
        // Input: "OU=Finance,OU=Corp,DC=nile,DC=local"
        // Output (Domain -> Parent -> Target):
        // [0] "DC=nile,DC=local"
        // [1] "OU=Corp,DC=nile,DC=local"
        // [2] "OU=Finance,OU=Corp,DC=nile,DC=local"
        var parts = targetOuDn
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var dcParts = parts.Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).ToArray();
        var ouParts = parts.Where(p => p.StartsWith("OU=", StringComparison.OrdinalIgnoreCase)).ToArray();

        var chain = new List<string>();
        var domainRoot = NormalizeDn(string.Join(",", dcParts));
        if (!string.IsNullOrEmpty(domainRoot))
        {
            chain.Add(domainRoot);
        }

        // OUs in DN are child-first, so walk backwards from outermost parent OU to target OU
        var current = domainRoot;
        for (var i = ouParts.Length - 1; i >= 0; i--)
        {
            current = string.IsNullOrEmpty(current)
                ? NormalizeDn(ouParts[i])
                : NormalizeDn($"{ouParts[i]},{current}");
            chain.Add(current);
        }

        if (chain.Count == 0 && !string.IsNullOrWhiteSpace(targetOuDn))
        {
            chain.Add(NormalizeDn(targetOuDn));
        }

        return chain;
    }

    private static bool DoesSecurityFilterMatch(GpoSummaryDto gpo, HashSet<string> tokenPrincipals)
    {
        if (!gpo.HasAuthenticatedUsersReadPermission && gpo.SecurityFilterPrincipals.Count == 0)
        {
            return false;
        }

        if (gpo.SecurityFilterPrincipals.Count == 0)
        {
            return gpo.HasAuthenticatedUsersReadPermission;
        }

        return gpo.SecurityFilterPrincipals.Any(tokenPrincipals.Contains);
    }

    private static bool IsKnownWeakerSecurityValue(string settingKey, string overriddenVal, string winningVal)
    {
        // Numeric password length / lockout downgrade check
        if (settingKey.Contains("MinimumPasswordLength", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(new string(overriddenVal.TakeWhile(char.IsDigit).ToArray()), out var oldLen) &&
            int.TryParse(new string(winningVal.TakeWhile(char.IsDigit).ToArray()), out var newLen))
        {
            return newLen < oldLen;
        }

        // Re-enabling SMBv1 or LLMNR or disabling SMB Signing
        if ((settingKey.Contains("SMB1", StringComparison.OrdinalIgnoreCase) ||
             settingKey.Contains("EnableMulticast", StringComparison.OrdinalIgnoreCase)) &&
            overriddenVal.StartsWith('0') &&
            winningVal.StartsWith('1'))
        {
            return true;
        }

        if (settingKey.Contains("RequireSecuritySignature", StringComparison.OrdinalIgnoreCase) &&
            overriddenVal.StartsWith('1') &&
            winningVal.StartsWith('0'))
        {
            return true;
        }

        return false;
    }

    private static string NormalizeDn(string dn) =>
        string.Join(",", dn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
}
