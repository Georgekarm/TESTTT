"use client";


import React, { useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import {
  AlertOctagon,
  Laptop,
  Network,
  Radar,
  Search,
  Server,
} from "lucide-react";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { NetworkAssetItem, useSanad } from "@/lib/sanad-store";

export default function NetworkRadarPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const { activeSite, networkAssets, createRemediationApproval } = useSanad();

  const [viewMode, setViewMode] = useState<"map" | "table">("map");
  const [trustFilter, setTrustFilter] = useState<"ALL" | "Managed" | "Known" | "Rogue">("ALL");
  const [search, setSearch] = useState("");
  const [selectedAssetId, setSelectedAssetId] = useState<string>("AST-05");

  const visibleAssets = networkAssets.filter((a) => {
    if (activeSite !== "كل الفروع" && a.site !== activeSite) return false;
    if (trustFilter !== "ALL" && a.trustState !== trustFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        a.hostname.toLowerCase().includes(q) ||
        a.ip.includes(q) ||
        a.mac.toLowerCase().includes(q) ||
        a.switchPort.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const selected =
    networkAssets.find((a) => a.id === selectedAssetId) ??
    visibleAssets[0] ??
    networkAssets[0];

  const rogueCount = networkAssets.filter((a) => a.trustState === "Rogue").length;
  const unjoinedCount = networkAssets.filter(
    (a) => !a.domainJoined && a.category === "Workstation"
  ).length;
  const managedCount = networkAssets.filter((a) => a.trustState === "Managed").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / رادار الشبكة (Asset Identity Graph • ARP + DHCP + SNMP + AD)
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            رادار الشبكة وخريطة الأجهزة المتصلة
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            كل الأجهزة المتصلة على نفس الشبكة قدامك بموقع منفذ السويتش (SNMP)، مع كشف الأجهزة الغريبة وتسميم LLMNR.
          </p>
        </div>

        {unjoinedCount > 0 && (
          <Link
            href={`/t/${tenantSlug}/directory`}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold shadow-sm"
          >
            <Laptop className="w-4 h-4" />
            <span>ضم {unjoinedCount} أجهزة غير منضمة للدومين أوتوماتيك ←</span>
          </Link>
        )}
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">إجمالي الأجهزة في الرادار</div>
          <div className="font-display text-3xl font-bold mt-1 tabular-nums">
            63
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            القاهرة والإسكندرية ({networkAssets.length} عناصر ممثلة بالخريطة)
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">مُدار في الدومين (Managed)</div>
          <div className="font-display text-3xl font-bold mt-1 tabular-nums text-[var(--lapis-600)]">
            {managedCount}
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            مربوط بـ Active Directory
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">أجهزة شركة غير منضمة للدومين</div>
          <div
            className="font-display text-3xl font-bold mt-1 tabular-nums"
            style={{ color: "var(--warning)" }}
          >
            {unjoinedCount}
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            جاهزة للضم الجماعي (Bulk ODJ)
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">أجهزة غريبة (Rogue / LLMNR)</div>
          <div
            className="font-display text-3xl font-bold mt-1 tabular-nums"
            style={{ color: "var(--critical)" }}
          >
            {rogueCount}
          </div>
          <div className="text-[11px] text-[var(--critical)] font-bold">
            يحتاج عزل فوري على Gi0/14
          </div>
        </div>
      </div>

      {/* Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-1 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)]">
            <button
              type="button"
              onClick={() => setViewMode("map")}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                viewMode === "map"
                  ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              خريطة التوصيل التفاعلية
            </button>
            <button
              type="button"
              onClick={() => setViewMode("table")}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                viewMode === "table"
                  ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              القائمة التفصيلية ({visibleAssets.length})
            </button>
          </div>

          {(["ALL", "Managed", "Known", "Rogue"] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setTrustFilter(st)}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold cursor-pointer ${
                trustFilter === st
                  ? "bg-[var(--lapis-600)] text-white"
                  : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
              }`}
            >
              {st === "ALL"
                ? "الكل"
                : st === "Managed"
                ? "مُدار"
                : st === "Known"
                ? "غير منضم للدومين"
                : "غريب Rogue"}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-3" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="ابحث بـ IP أو MAC أو منفذ السويتش…"
            className="w-full ps-8 pe-3 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs outline-none"
          />
        </div>
      </div>

      {/* Main Layout: Selected Node Inspector + Topology Map / Table */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Topology Map or Table (8 cols) */}
        <div className="lg:col-span-8">
          {viewMode === "map" ? (
            <div className="sanad-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="font-bold text-sm">
                    خريطة طوبولوجيا الشبكة الحية (اضغط على أي جهاز لفحصه)
                  </h3>
                  <p className="text-xs text-[var(--text-muted)]">
                    النطاق المسموح: 10.10.20.0/24 و 10.20.10.0/24 • مستثنى OT: 10.10.20.240/28
                  </p>
                </div>
                <Radar className="w-5 h-5 text-[var(--lapis-600)]" />
              </div>

              <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/45 p-4 overflow-x-auto">
                <svg viewBox="0 0 720 380" className="w-full min-w-[560px] h-auto select-none">
                  {/* Switch Backbone Bus Lines */}
                  <line x1="610" y1="190" x2="120" y2="190" stroke="var(--lapis-500)" strokeWidth="2.5" strokeOpacity="0.45" />
                  <line x1="430" y1="80" x2="430" y2="305" stroke="var(--lapis-500)" strokeWidth="2" strokeOpacity="0.35" />
                  <line x1="250" y1="80" x2="250" y2="305" stroke="var(--lapis-500)" strokeWidth="2" strokeOpacity="0.35" />

                  {[
                    { id: "AST-02", x: 610, y: 190, label: "البوابة FortiGate", ip: "10.10.20.1" },
                    { id: "AST-01", x: 430, y: 80, label: "الدومين DC-01", ip: "10.10.20.2" },
                    { id: "AST-03", x: 430, y: 190, label: "سيرفر الملفات SMB", ip: "10.10.20.12" },
                    { id: "AST-04", x: 430, y: 305, label: "سيرفر Veeam", ip: "10.10.20.18" },
                    { id: "AST-09", x: 250, y: 80, label: "جهاز كريم (IT)", ip: "10.10.20.25" },
                    { id: "AST-06", x: 250, y: 190, label: "أجهزة جديدة (غير منضمة)", ip: "10.10.20.41+" },
                    { id: "AST-05", x: 120, y: 305, label: "جهاز غريب Gi0/14!", ip: "10.10.20.15" },
                  ].map((node) => {
                    const asset = networkAssets.find((a) => a.id === node.id);
                    const isRogue = asset?.trustState === "Rogue";
                    const isUnjoined = asset && !asset.domainJoined && asset.category === "Workstation";
                    const isSelected = selected?.id === node.id;

                    const strokeColor = isRogue
                      ? "#C81E4A"
                      : isUnjoined
                      ? "#D99A0B"
                      : "#2440C9";

                    return (
                      <g
                        key={node.id}
                        onClick={() => setSelectedAssetId(node.id)}
                        className="cursor-pointer"
                      >
                        {isRogue && (
                          <circle
                            cx={node.x}
                            cy={node.y}
                            r="36"
                            fill="#C81E4A"
                            opacity="0.22"
                            className="animate-rogue-pulse"
                          />
                        )}
                        <rect
                          x={node.x - 52}
                          y={node.y - 28}
                          width="104"
                          height="56"
                          rx="14"
                          fill="var(--bg-surface)"
                          stroke={strokeColor}
                          strokeWidth={isSelected ? "3" : "1.8"}
                        />
                        <text
                          x={node.x}
                          y={node.y - 4}
                          textAnchor="middle"
                          fill="var(--text-primary)"
                          fontSize="11"
                          fontWeight="700"
                        >
                          {node.label}
                        </text>
                        <text
                          x={node.x}
                          y={node.y + 14}
                          textAnchor="middle"
                          fill={strokeColor}
                          fontSize="10"
                          fontWeight="700"
                        >
                          {node.ip}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            </div>
          ) : (
            <div className="sanad-card overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  <tr>
                    <th className="p-3.5 text-start">الجهاز</th>
                    <th className="p-3.5 text-start">IP / MAC</th>
                    <th className="p-3.5 text-start">منفذ السويتش (SNMP)</th>
                    <th className="p-3.5 text-start">الحالة</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {visibleAssets.map((a) => (
                    <tr
                      key={a.id}
                      onClick={() => setSelectedAssetId(a.id)}
                      className="hover:bg-[var(--bg-subtle)]/45 cursor-pointer"
                    >
                      <td className="p-3.5">
                        <div className="font-mono-tech font-bold">{a.hostname}</div>
                        <div className="text-[11px] text-[var(--text-muted)]">
                          {a.vendor} • {a.site}
                        </div>
                      </td>
                      <td className="p-3.5 font-mono-tech text-[11px]">
                        <div>{a.ip}</div>
                        <div className="text-[var(--text-muted)]">{a.mac}</div>
                      </td>
                      <td className="p-3.5 font-mono-tech text-[11px]">
                        {a.switchPort}
                      </td>
                      <td className="p-3.5">
                        <SeverityBadge
                          kind={
                            a.trustState === "Rogue"
                              ? "critical"
                              : a.domainJoined
                              ? "secure"
                              : "warning"
                          }
                          customLabel={
                            a.trustState === "Rogue"
                              ? "جهاز غريب!"
                              : a.domainJoined
                              ? "منضم للدومين"
                              : "غير منضم للدومين"
                          }
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Asset Detail Inspector (4 cols) */}
        {selected && (
          <div className="lg:col-span-4 sanad-card-elevated p-6 space-y-4">
            <div className="flex items-center justify-between">
              <SeverityBadge
                kind={
                  selected.trustState === "Rogue"
                    ? "critical"
                    : selected.domainJoined
                    ? "secure"
                    : "warning"
                }
                customLabel={
                  selected.trustState === "Rogue"
                    ? "جهاز غريب يحتاج عزل"
                    : selected.domainJoined
                    ? "أصل معتمد ومُدار"
                    : "جهاز شركة غير منضم للدومين"
                }
              />
              <span className="text-xs font-bold text-[var(--text-muted)]">
                {selected.site}
              </span>
            </div>

            <div>
              <h3 className="font-mono-tech text-lg font-bold text-[var(--text-primary)]">
                {selected.hostname}
              </h3>
              <p className="text-xs text-[var(--text-secondary)]">
                المصنّع (IEEE OUI): {selected.vendor}
              </p>
            </div>

            {selected.llmnrAlert && (
              <div className="p-3 rounded-xl bg-[var(--critical-bg)] text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                <AlertOctagon className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  تحذير تسميم الشبكة: هذا الجهاز يستجيب لاستعلامات LLMNR/NetBIOS على منفذ UDP/5355!
                </span>
              </div>
            )}

            <div className="divide-y divide-[var(--border-subtle)] text-xs border-y border-[var(--border-subtle)]">
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">عنوان IP</span>
                <span className="font-mono-tech font-bold">{selected.ip}</span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">عنوان MAC</span>
                <span className="font-mono-tech font-bold">{selected.mac}</span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">منفذ السويتش (SNMP)</span>
                <span className="font-mono-tech font-bold">{selected.switchPort}</span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">البورتات المفتوحة</span>
                <span className="font-mono-tech font-bold">
                  {selected.openPorts.join(", ")}
                </span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">مصادر الترابط</span>
                <span className="font-mono-tech">{selected.sources.join(" • ")}</span>
              </div>
            </div>

            {selected.trustState === "Rogue" && (
              <button
                type="button"
                onClick={() => {
                  createRemediationApproval("FND-06");
                  router.push(`/t/${tenantSlug}/approvals`);
                }}
                className="w-full py-3 rounded-xl bg-[var(--critical)] text-white text-xs font-bold cursor-pointer"
              >
                عزل الجهاز الغريب وقفل LLMNR ببصمتك ←
              </button>
            )}

            {!selected.domainJoined && selected.category === "Workstation" && (
              <Link
                href={`/t/${tenantSlug}/directory`}
                className="block w-full py-3 rounded-xl bg-[var(--lapis-600)] text-white text-center text-xs font-bold"
              >
                ضم الجهاز للدومين وتخصيص موظف له ←
              </Link>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
