"use client";


import React, { Suspense, useEffect, useMemo, useState } from "react";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import {
  ArrowLeftRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  Copy,
  Folder,
  FolderOpen,
  FolderPlus,
  FolderTree,
  Globe,
  GripVertical,
  Laptop,
  Loader2,
  Monitor,
  Play,
  Plus,
  Search,
  Server,
  Settings2,
  Shield,
  Terminal,
  User,
  UserCheck,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import {
  CenterModal,
  SanadSelect,
  SeverityBadge,
  WorkstationPicker,
} from "@/components/ui/SanadPrimitives";
import { AdUserItem, useSanad } from "@/lib/sanad-store";

type DirTab = "tree" | "groups" | "onboarding";

const DOMAIN_ROOT_DN = "DC=nile,DC=local";
const DOMAIN_CONTROLLERS_DN = "OU=Domain Controllers,DC=nile,DC=local";

function getParentDn(dn: string): string {
  const idx = dn.indexOf(",");
  return idx >= 0 ? dn.slice(idx + 1) : DOMAIN_ROOT_DN;
}

function ActiveDirectoryWorkspaceInner() {
  const params = useParams<{ tenant: string }>();
  const searchParams = useSearchParams();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const {
    ous,
    adUsers,
    adGroups,
    gpos,
    networkAssets,
    draftCreateOu,
    draftUpdateAdUserSettings,
    draftCreateAdUser,
    draftCreateAdGroup,
    draftToggleGroupMember,
    draftBulkDomainOnboarding,
    draftLinkGpoToOu,
    draftUnlinkGpoFromOu,
    draftMoveUserToOu,
  } = useSanad();

  const [tab, setTab] = useState<DirTab>("tree");

  // Windows ADUC Split-Pane Tree State
  const [selectedContainerDn, setSelectedContainerDn] = useState<string>(
    "OU=Corp,DC=nile,DC=local"
  );
  const [expandedNodes, setExpandedNodes] = useState<Record<string, boolean>>({
    [DOMAIN_ROOT_DN]: true,
    "OU=Corp,DC=nile,DC=local": true,
  });
  const [objectFilter, setObjectFilter] = useState<
    "all" | "users" | "computers" | "groups" | "gpos"
  >("all");
  const [treeSearch, setTreeSearch] = useState("");
  const [draggingUserGuid, setDraggingUserGuid] = useState<string | null>(null);
  const [hoverOuDn, setHoverOuDn] = useState<string | null>(null);

  // Centered Modals State (Portal-mounted cleanly to document.body)
  const [creatingUserOpen, setCreatingUserOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<AdUserItem | null>(null);
  const [editModalTab, setEditModalTab] = useState<"general" | "security" | "devices">("general");
  const [creatingGroupOpen, setCreatingGroupOpen] = useState(false);
  const [creatingOuOpen, setCreatingOuOpen] = useState(false);
  const [linkGpoModalOpen, setLinkGpoModalOpen] = useState(false);
  const [selectedGpoToLink, setSelectedGpoToLink] = useState<string>(gpos[0]?.id ?? "GPO-01");

  // Sync URL shortcuts (?tab=onboarding or ?action=new-user)
  useEffect(() => {
    const t = searchParams.get("tab");
    if (t === "tree" || t === "groups" || t === "onboarding") {
      setTab(t);
    }
    if (searchParams.get("action") === "new-user") {
      setTab("tree");
      setCreatingUserOpen(true);
    }
  }, [searchParams]);

  // New User Form State
  const [newName, setNewName] = useState("");
  const [newSam, setNewSam] = useState("");
  const [newDept, setNewDept] = useState("الحسابات والمالية");
  const [newOu, setNewOu] = useState("OU=Finance,OU=Corp,DC=nile,DC=local");
  const [newWorkstationsCsv, setNewWorkstationsCsv] = useState("WS-FIN-MONA");
  const [newMustChangePwd, setNewMustChangePwd] = useState(true);

  // New OU Form State (can create child inside any selected OU!)
  const [newOuName, setNewOuName] = useState("");
  const [newOuLabel, setNewOuLabel] = useState("");
  const [newOuParentDn, setNewOuParentDn] = useState("OU=Corp,DC=nile,DC=local");

  // Groups Interactive Drag-and-Drop State
  const [activeGroupName, setActiveGroupName] = useState<string>(
    adGroups[0]?.name ?? "Finance-Share-RW"
  );
  const [groupUserSearch, setGroupUserSearch] = useState("");
  const [draggingUserSam, setDraggingUserSam] = useState<string | null>(null);
  const [dragDirection, setDragDirection] = useState<"add" | "remove" | null>(null);
  const [dropZoneActive, setDropZoneActive] = useState<"members" | "available" | null>(null);

  // New Group Modal State
  const [newGroupName, setNewGroupName] = useState("");
  const [newGroupLabelAr, setNewGroupLabelAr] = useState("");
  const [newGroupDesc, setNewGroupDesc] = useState("");
  const [newGroupOu, setNewGroupOu] = useState("OU=Corp,DC=nile,DC=local");

  // Zero-Touch Remote Domain Join State
  const unjoinedPcs = useMemo(
    () =>
      networkAssets.filter(
        (a) => !a.domainJoined && a.category === "Workstation"
      ),
    [networkAssets]
  );
  const [selectedPcIds, setSelectedPcIds] = useState<string[]>(() =>
    networkAssets
      .filter((a) => !a.domainJoined && a.category === "Workstation")
      .map((p) => p.id)
  );
  const [bulkOu, setBulkOu] = useState("OU=Workstations,OU=Corp,DC=nile,DC=local");
  const [bulkPrefix, setBulkPrefix] = useState("NILE-WS");
  const [joinMethod, setJoinMethod] = useState<"winrm_push" | "silent_script">("winrm_push");
  const [localAdminUser, setLocalAdminUser] = useState(".\\Administrator");
  const [localAdminPass, setLocalAdminPass] = useState("");
  const [silentReboot, setSilentReboot] = useState(true);
  const [pcUserMap, setPcUserMap] = useState<Record<string, string>>({
    "AST-06": "m.shazly",
    "AST-07": "k.adel",
    "AST-08": "s.nabil",
    "AST-10": "m.hassan",
    "AST-11": "k.adel",
  });
  const [joinProgress, setJoinProgress] = useState<Record<string, number>>({});
  const [joinRunning, setJoinRunning] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);

  const [toast, setToast] = useState<{ msg: string; aprId?: string } | null>(null);
  const showToast = (msg: string, aprId?: string) => {
    setToast({ msg, aprId });
    setTimeout(() => setToast(null), 5000);
  };

  // Build authentic Windows ADUC Container Hierarchy
  const allContainers = useMemo(() => {
    return [
      {
        dn: DOMAIN_CONTROLLERS_DN,
        name: "Domain Controllers",
        labelAr: "سيرفرات الدومين (DCs)",
        parentDn: DOMAIN_ROOT_DN,
        isSystem: true,
      },
      ...ous.map((o) => ({
        dn: o.dn,
        name: o.name,
        labelAr: o.labelAr,
        parentDn: getParentDn(o.dn),
        isSystem: false,
      })),
    ];
  }, [ous]);

  const mapComputerToOuDn = (pc: (typeof networkAssets)[number]): string => {
    if (pc.category === "DC") return DOMAIN_CONTROLLERS_DN;
    if (pc.hostname.includes("FIN")) return "OU=Finance,OU=Corp,DC=nile,DC=local";
    if (pc.site === "الإسكندرية") return "OU=Branch-Alex,OU=Corp,DC=nile,DC=local";
    if (pc.category === "Workstation") return "OU=Workstations,OU=Corp,DC=nile,DC=local";
    return "OU=Corp,DC=nile,DC=local";
  };

  const countObjectsInBranch = (dn: string) => {
    const matches = (objDn: string) =>
      dn === DOMAIN_ROOT_DN ||
      objDn.toLowerCase() === dn.toLowerCase() ||
      objDn.toLowerCase().endsWith(`,${dn.toLowerCase()}`);

    const uCount = adUsers.filter((u) => matches(u.ouDn)).length;
    const cCount = networkAssets.filter(
      (a) => a.domainJoined && matches(mapComputerToOuDn(a))
    ).length;
    return uCount + cCount;
  };

  // Objects directly inside the selected container (or entire domain if root is selected)
  const selectedChildOus = allContainers.filter(
    (c) => c.parentDn.toLowerCase() === selectedContainerDn.toLowerCase()
  );

  const inSelectedScope = (objDn: string) =>
    selectedContainerDn === DOMAIN_ROOT_DN
      ? true
      : objDn.toLowerCase() === selectedContainerDn.toLowerCase();

  const selectedUsers = adUsers.filter(
    (u) =>
      inSelectedScope(u.ouDn) &&
      (!treeSearch.trim() ||
        u.displayName.toLowerCase().includes(treeSearch.toLowerCase()) ||
        u.samAccountName.toLowerCase().includes(treeSearch.toLowerCase()))
  );

  const selectedComputers = networkAssets.filter(
    (a) =>
      a.domainJoined &&
      inSelectedScope(mapComputerToOuDn(a)) &&
      (!treeSearch.trim() ||
        a.hostname.toLowerCase().includes(treeSearch.toLowerCase()) ||
        a.ip.includes(treeSearch))
  );

  const selectedGroups = adGroups.filter(
    (g) =>
      inSelectedScope(g.ouDn) &&
      (!treeSearch.trim() ||
        g.name.toLowerCase().includes(treeSearch.toLowerCase()) ||
        g.displayNameAr.toLowerCase().includes(treeSearch.toLowerCase()))
  );

  const selectedGpos = gpos.filter((g) => {
    const links = g.linkedOus ?? [g.linkedOu];
    return selectedContainerDn === DOMAIN_ROOT_DN
      ? true
      : links.some((l) => l.toLowerCase() === selectedContainerDn.toLowerCase());
  });

  // Breadcrumb path for selected container (e.g. nile.local › Corp › Finance)
  const breadcrumbItems = useMemo(() => {
    const trail: { dn: string; label: string }[] = [];
    let cursor = selectedContainerDn;
    let guard = 0;
    while (cursor && cursor.toLowerCase() !== DOMAIN_ROOT_DN.toLowerCase() && guard < 8) {
      const found = allContainers.find(
        (c) => c.dn.toLowerCase() === cursor.toLowerCase()
      );
      trail.unshift({ dn: cursor, label: found ? found.name : cursor.split(",")[0] });
      cursor = getParentDn(cursor);
      guard++;
    }
    trail.unshift({ dn: DOMAIN_ROOT_DN, label: "nile.local" });
    return trail;
  }, [selectedContainerDn, allContainers]);

  const ouSelectOptions = useMemo(
    () =>
      ous.map((o) => ({
        value: o.dn,
        label: `${o.name} — ${o.labelAr}`,
        sublabel: o.dn,
      })),
    [ous]
  );

  const userSelectOptions = useMemo(
    () =>
      adUsers.map((u) => ({
        value: u.samAccountName,
        label: u.displayName,
        sublabel: `${u.samAccountName} • ${u.department}`,
      })),
    [adUsers]
  );

  // Recursive Windows ADUC Tree Node Renderer
  const renderTreeBranch = (parentDn: string, depth: number) => {
    const children = allContainers.filter(
      (c) => c.parentDn.toLowerCase() === parentDn.toLowerCase()
    );
    if (children.length === 0) return null;

    return (
      <div
        className={
          depth > 0
            ? "ms-4 ps-2.5 border-s border-[var(--border-strong)]/70 space-y-0.5 mt-0.5"
            : "space-y-0.5 mt-1"
        }
      >
        {children.map((node) => {
          const hasChildren = allContainers.some(
            (c) => c.parentDn.toLowerCase() === node.dn.toLowerCase()
          );
          const isExpanded = expandedNodes[node.dn] ?? false;
          const isSelected =
            selectedContainerDn.toLowerCase() === node.dn.toLowerCase();
          const isDropOver = hoverOuDn === node.dn;
          const totalInBranch = countObjectsInBranch(node.dn);

          return (
            <div key={node.dn}>
              <div
                onDragOver={(e) => {
                  if (draggingUserGuid && !node.isSystem) {
                    e.preventDefault();
                    setHoverOuDn(node.dn);
                  }
                }}
                onDragLeave={() => {
                  if (hoverOuDn === node.dn) setHoverOuDn(null);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  setHoverOuDn(null);
                  if (draggingUserGuid && !node.isSystem) {
                    const aprId = draftMoveUserToOu(draggingUserGuid, node.dn);
                    if (aprId) {
                      showToast(`تم نقل الموظف إلى الوحدة ${node.name}`, aprId);
                    }
                    setSelectedContainerDn(node.dn);
                  }
                  setDraggingUserGuid(null);
                }}
                className={`group flex items-center justify-between gap-1.5 px-2 py-2 rounded-lg text-xs transition cursor-pointer ${
                  isDropOver
                    ? "bg-[var(--lapis-100)] border border-dashed border-[var(--lapis-600)] text-[var(--lapis-600)]"
                    : isSelected
                    ? "bg-[var(--lapis-600)] text-white font-bold shadow-2xs"
                    : "hover:bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                }`}
                onClick={() => setSelectedContainerDn(node.dn)}
              >
                <div className="flex items-center gap-1.5 min-w-0">
                  {hasChildren ? (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setExpandedNodes((prev) => ({
                          ...prev,
                          [node.dn]: !isExpanded,
                        }));
                      }}
                      className="p-0.5 rounded hover:bg-black/10 cursor-pointer"
                    >
                      {isExpanded ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronLeft className="w-3.5 h-3.5" />
                      )}
                    </button>
                  ) : (
                    <span className="w-4 shrink-0" />
                  )}

                  {node.isSystem ? (
                    <Server
                      className={`w-4 h-4 shrink-0 ${
                        isSelected ? "text-white" : "text-[var(--copper-500)]"
                      }`}
                    />
                  ) : isSelected || isExpanded ? (
                    <FolderOpen
                      className={`w-4 h-4 shrink-0 ${
                        isSelected ? "text-white" : "text-[var(--lapis-600)]"
                      }`}
                    />
                  ) : (
                    <Folder
                      className={`w-4 h-4 shrink-0 ${
                        isSelected ? "text-white" : "text-[var(--lapis-500)]"
                      }`}
                    />
                  )}

                  <span className="truncate font-mono-tech">{node.name}</span>
                </div>

                <span
                  className={`text-[10px] font-mono-tech px-1.5 py-0.5 rounded shrink-0 ${
                    isSelected
                      ? "bg-white/20 text-white"
                      : "bg-[var(--bg-subtle)] text-[var(--text-muted)]"
                  }`}
                >
                  {totalInBranch}
                </span>
              </div>

              {hasChildren && isExpanded && renderTreeBranch(node.dn, depth + 1)}
            </div>
          );
        })}
      </div>
    );
  };

  const activeGroup =
    adGroups.find((g) => g.name === activeGroupName) ?? adGroups[0];
  const availableUsersForGroup = adUsers.filter(
    (u) =>
      !activeGroup?.members.includes(u.samAccountName) &&
      (!groupUserSearch.trim() ||
        u.displayName.toLowerCase().includes(groupUserSearch.toLowerCase()) ||
        u.samAccountName.toLowerCase().includes(groupUserSearch.toLowerCase()))
  );
  const memberUsersForGroup = adUsers.filter((u) =>
    activeGroup?.members.includes(u.samAccountName)
  );

  // Zero-Touch Background Domain Join Runner
  const runZeroTouchBackgroundJoin = () => {
    if (selectedPcIds.length === 0 || joinRunning) return;
    setJoinRunning(true);
    const setStage = (val: number) => {
      const m: Record<string, number> = {};
      selectedPcIds.forEach((id) => (m[id] = val));
      setJoinProgress(m);
    };
    setStage(20);
    setTimeout(() => setStage(58), 550);
    setTimeout(() => setStage(90), 1100);
    setTimeout(() => {
      setStage(100);
      setJoinRunning(false);
      const aprId = draftBulkDomainOnboarding(
        selectedPcIds,
        bulkOu,
        bulkPrefix,
        pcUserMap
      );
      setSelectedPcIds([]);
      showToast(
        `تم تجهيز الضم الخلفي لـ ${selectedPcIds.length} أجهزة إلى الدومين nile.local!`,
        aprId
      );
    }, 1650);
  };

  const silentBootstrapScript = `# Sanad Zero-Touch Remote Domain Join
$TargetDomain = "nile.local"
$TargetOU     = "${bulkOu}"
$Targets      = @(${unjoinedPcs
    .filter((p) => selectedPcIds.includes(p.id))
    .map((p) => `"${p.ip}"`)
    .join(", ")})

foreach ($ip in $Targets) {
  Invoke-Command -ComputerName $ip -ScriptBlock {
    param($reboot)
    djoin.exe /requestodj /loadfile "C:\\ProgramData\\Sanad\\odj_blob.txt" /windowspath $env:SystemRoot /localos
    if ($reboot) { shutdown /r /t 15 /c "Sanad Zero-Touch Domain Join" }
  } -ArgumentList $${silentReboot ? "true" : "false"}
}`;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold">
            الدليل النشط والأجهزة (Active Directory)
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            تصفح شجرة الدومين `nile.local` كما في Windows Server، أدِر المجموعات بالسحب والإفلات، وضم الأجهزة تلقائياً.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setNewOuParentDn(
                selectedContainerDn === DOMAIN_CONTROLLERS_DN
                  ? "OU=Corp,DC=nile,DC=local"
                  : selectedContainerDn
              );
              setCreatingOuOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
          >
            <FolderPlus className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>وحدة جديدة (OU)</span>
          </button>
          <button
            type="button"
            onClick={() => {
              if (
                selectedContainerDn !== DOMAIN_ROOT_DN &&
                selectedContainerDn !== DOMAIN_CONTROLLERS_DN
              ) {
                setNewOu(selectedContainerDn);
              }
              setCreatingUserOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shadow-xs transition cursor-pointer"
          >
            <UserPlus className="w-4 h-4" />
            <span>مستخدم جديد</span>
          </button>
        </div>
      </div>

      {toast && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-[var(--secure)] text-xs font-bold flex flex-wrap items-center justify-between gap-3">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{toast.msg}</span>
          </span>
          {toast.aprId && (
            <button
              type="button"
              onClick={() => router.push(`/t/${tenantSlug}/approvals`)}
              className="px-3 py-1 rounded-lg bg-[var(--secure)] text-white text-[11px] font-bold cursor-pointer"
            >
              توقيع الطلب ({toast.aprId}) بالبصمة ←
            </button>
          )}
        </div>
      )}

      {/* Clean 3-Tab Switcher */}
      <div className="inline-flex flex-wrap items-center gap-1.5 p-1.5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-xs">
        {[
          { id: "tree" as const, label: "شجرة الدومين (ADUC Explorer)", Icon: FolderTree },
          { id: "groups" as const, label: `المجموعات (سحب وإفلات)`, Icon: UserCheck },
          {
            id: "onboarding" as const,
            label: `ضم الأجهزة للدومين تلقائياً (${unjoinedPcs.length})`,
            Icon: Laptop,
          },
        ].map((t) => {
          const Icon = t.Icon;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold transition cursor-pointer ${
                tab === t.id
                  ? "bg-[var(--lapis-600)] text-white shadow-xs"
                  : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {/* ================= TAB 1: AUTHENTIC WINDOWS SERVER ADUC SPLIT-PANE TREE ================= */}
      {tab === "tree" && (
        <div className="sanad-card overflow-hidden grid grid-cols-1 lg:grid-cols-12 min-h-[560px]">
          {/* RIGHT PANE: Real Active Directory Hierarchy Tree (like Windows Server ADUC) */}
          <aside className="lg:col-span-4 xl:col-span-3 border-b lg:border-b-0 lg:border-e border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-4 space-y-2">
            <div className="flex items-center justify-between px-1 pb-2 border-b border-[var(--border-subtle)]">
              <span className="text-xs font-bold text-[var(--text-secondary)]">
                هيكل الدومين (AD Tree)
              </span>
              <span className="text-[10px] font-mono-tech text-[var(--text-muted)]">
                nile.local
              </span>
            </div>

            {/* Domain Root Node */}
            <div
              onClick={() => setSelectedContainerDn(DOMAIN_ROOT_DN)}
              className={`flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-xs cursor-pointer transition ${
                selectedContainerDn === DOMAIN_ROOT_DN
                  ? "bg-[var(--lapis-600)] text-white font-bold"
                  : "hover:bg-[var(--bg-subtle)] font-bold"
              }`}
            >
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 shrink-0" />
                <span className="font-mono-tech">nile.local</span>
              </div>
              <span className="text-[10px] font-mono-tech opacity-80">
                {countObjectsInBranch(DOMAIN_ROOT_DN)}
              </span>
            </div>

            {/* Recursive OUs Tree */}
            {renderTreeBranch(DOMAIN_ROOT_DN, 0)}

            <div className="pt-4 mt-4 border-t border-[var(--border-subtle)] text-[11px] text-[var(--text-muted)] leading-relaxed px-1">
              تلميح: اسحب أي موظف من الجدول وأفلته على أي مجلد OU هنا لنقله فوراً.
            </div>
          </aside>

          {/* LEFT PANE: Selected OU Contents (Sub-OUs + Users + Computers + Groups + Linked GPOs) */}
          <div className="lg:col-span-8 xl:col-span-9 flex flex-col">
            {/* Explorer Top Path Bar & Actions */}
            <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] flex flex-wrap items-center justify-between gap-3">
              {/* Clickable Breadcrumb */}
              <div className="flex flex-wrap items-center gap-1.5 text-xs font-bold">
                {breadcrumbItems.map((bc, idx) => (
                  <React.Fragment key={bc.dn}>
                    {idx > 0 && <ChevronLeft className="w-3.5 h-3.5 text-[var(--text-muted)]" />}
                    <button
                      type="button"
                      onClick={() => setSelectedContainerDn(bc.dn)}
                      className={`px-2 py-1 rounded-md font-mono-tech transition cursor-pointer ${
                        idx === breadcrumbItems.length - 1
                          ? "bg-[var(--lapis-50)] text-[var(--lapis-600)]"
                          : "hover:bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                      }`}
                    >
                      {bc.label}
                    </button>
                  </React.Fragment>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative w-48">
                  <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-2.5" />
                  <input
                    value={treeSearch}
                    onChange={(e) => setTreeSearch(e.target.value)}
                    placeholder="بحث داخل المجلد…"
                    className="w-full ps-8 pe-2.5 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none focus:border-[var(--lapis-600)]"
                  />
                </div>
                {selectedContainerDn !== DOMAIN_CONTROLLERS_DN && (
                  <button
                    type="button"
                    onClick={() => setLinkGpoModalOpen(true)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[var(--lapis-50)] hover:bg-[var(--lapis-100)] text-[var(--lapis-600)] text-xs font-bold cursor-pointer"
                  >
                    <Shield className="w-3.5 h-3.5" />
                    <span>+ ربط GPO هنا</span>
                  </button>
                )}
              </div>
            </div>

            {/* Object Type Filter Bar */}
            <div className="px-5 py-2.5 border-b border-[var(--border-subtle)]/70 bg-[var(--bg-canvas)]/40 flex flex-wrap items-center gap-1.5 text-xs">
              {[
                {
                  id: "all" as const,
                  label: `الكل (${
                    selectedChildOus.length +
                    selectedUsers.length +
                    selectedComputers.length +
                    selectedGroups.length
                  })`,
                },
                { id: "users" as const, label: `المستخدمون (${selectedUsers.length})` },
                { id: "computers" as const, label: `الأجهزة (${selectedComputers.length})` },
                { id: "groups" as const, label: `المجموعات (${selectedGroups.length})` },
                { id: "gpos" as const, label: `سياسات GPO (${selectedGpos.length})` },
              ].map((pill) => (
                <button
                  key={pill.id}
                  type="button"
                  onClick={() => setObjectFilter(pill.id)}
                  className={`px-3 py-1 rounded-lg font-bold transition cursor-pointer ${
                    objectFilter === pill.id
                      ? "bg-[var(--lapis-600)] text-white"
                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                  }`}
                >
                  {pill.label}
                </button>
              ))}
            </div>

            {/* Classic Clean Explorer Table of Everything inside Selected OU */}
            <div className="flex-1 overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="bg-[var(--bg-subtle)]/55 text-[var(--text-secondary)] border-b border-[var(--border-subtle)]">
                  <tr>
                    <th className="p-3 text-start">الاسم</th>
                    <th className="p-3 text-start">النوع</th>
                    <th className="p-3 text-start">التفاصيل / الجهاز</th>
                    <th className="p-3 text-start">الحالة</th>
                    <th className="p-3 text-end">إجراء</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]/70">
                  {/* 1. Sub-OUs Folders */}
                  {objectFilter === "all" &&
                    selectedChildOus.map((sub) => (
                      <tr
                        key={sub.dn}
                        onClick={() => {
                          setExpandedNodes((prev) => ({
                            ...prev,
                            [selectedContainerDn]: true,
                          }));
                          setSelectedContainerDn(sub.dn);
                        }}
                        className="hover:bg-[var(--lapis-50)]/45 cursor-pointer transition"
                      >
                        <td className="p-3">
                          <div className="flex items-center gap-2.5 font-bold">
                            <Folder className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                            <span className="font-mono-tech">{sub.name}</span>
                            <span className="text-[var(--text-muted)] font-normal">
                              ({sub.labelAr})
                            </span>
                          </div>
                        </td>
                        <td className="p-3 text-[var(--text-secondary)]">
                          وحدة تنظيمية (OU)
                        </td>
                        <td className="p-3 text-[var(--text-muted)]">
                          تحتوي على {countObjectsInBranch(sub.dn)} عناصر
                        </td>
                        <td className="p-3">
                          <SeverityBadge kind="info" customLabel="مجلد" />
                        </td>
                        <td className="p-3 text-end text-[var(--lapis-600)] font-bold">
                          فتح ←
                        </td>
                      </tr>
                    ))}

                  {/* 2. Users inside OU (Draggable to move OU!) */}
                  {(objectFilter === "all" || objectFilter === "users") &&
                    selectedUsers.map((u) => (
                      <tr
                        key={u.objectGuid}
                        draggable
                        onDragStart={() => setDraggingUserGuid(u.objectGuid)}
                        onDragEnd={() => {
                          setDraggingUserGuid(null);
                          setHoverOuDn(null);
                        }}
                        className="hover:bg-[var(--bg-subtle)]/40 transition cursor-grab active:cursor-grabbing"
                      >
                        <td className="p-3">
                          <div className="flex items-center gap-2.5">
                            <GripVertical className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
                            <div className="w-7 h-7 rounded-lg bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center shrink-0">
                              <User className="w-3.5 h-3.5" />
                            </div>
                            <div>
                              <div className="font-bold text-sm">{u.displayName}</div>
                              <div className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                                {u.samAccountName}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="p-3 text-[var(--text-secondary)]">مستخدم (User)</td>
                        <td className="p-3">
                          <div className="text-[var(--text-secondary)]">{u.department}</div>
                          <div className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                            PC: {u.allowedWorkstationsCsv}
                          </div>
                        </td>
                        <td className="p-3">
                          {!u.enabled ? (
                            <SeverityBadge kind="warning" customLabel="معطّل" />
                          ) : u.lastLogonDaysAgo >= 60 ? (
                            <SeverityBadge kind="critical" customLabel={`خامل ${u.lastLogonDaysAgo} يوم`} />
                          ) : u.isShadowAdmin ? (
                            <SeverityBadge kind="critical" customLabel="Shadow Admin" />
                          ) : (
                            <SeverityBadge kind="secure" customLabel="نشط" />
                          )}
                        </td>
                        <td className="p-3 text-end">
                          <button
                            type="button"
                            onClick={() => {
                              setEditingUser(u);
                              setEditModalTab("general");
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[var(--border-subtle)] hover:border-[var(--lapis-600)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
                          >
                            <Settings2 className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                            <span>خصائص</span>
                          </button>
                        </td>
                      </tr>
                    ))}

                  {/* 3. Computers inside OU */}
                  {(objectFilter === "all" || objectFilter === "computers") &&
                    selectedComputers.map((pc) => (
                      <tr key={pc.id} className="hover:bg-[var(--bg-subtle)]/40 transition">
                        <td className="p-3">
                          <div className="flex items-center gap-2.5">
                            <div className="w-7 h-7 rounded-lg bg-[var(--bg-subtle)] text-[var(--text-primary)] flex items-center justify-center shrink-0">
                              {pc.category === "DC" || pc.category === "Server" ? (
                                <Server className="w-3.5 h-3.5 text-[var(--copper-500)]" />
                              ) : (
                                <Monitor className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                              )}
                            </div>
                            <div>
                              <div className="font-mono-tech font-bold">
                                {pc.hostname.split(".")[0]}
                              </div>
                              <div className="text-[11px] text-[var(--text-muted)]">
                                {pc.vendor}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="p-3 text-[var(--text-secondary)]">
                          {pc.category === "DC"
                            ? "Domain Controller"
                            : pc.category === "Server"
                            ? "سيرفر (Server)"
                            : "جهاز موظف (Computer)"}
                        </td>
                        <td className="p-3 font-mono-tech text-[11px] text-[var(--text-secondary)]">
                          {pc.ip} • {pc.assignedUser ? `مستخدم: ${pc.assignedUser}` : pc.site}
                        </td>
                        <td className="p-3">
                          <SeverityBadge kind="secure" customLabel="منضم للدومين" />
                        </td>
                        <td className="p-3 text-end text-[var(--text-muted)]">—</td>
                      </tr>
                    ))}

                  {/* 4. Groups inside OU */}
                  {(objectFilter === "all" || objectFilter === "groups") &&
                    selectedGroups.map((g) => (
                      <tr
                        key={g.name}
                        onClick={() => {
                          setActiveGroupName(g.name);
                          setTab("groups");
                        }}
                        className="hover:bg-[var(--bg-subtle)]/40 cursor-pointer transition"
                      >
                        <td className="p-3">
                          <div className="flex items-center gap-2.5">
                            <div className="w-7 h-7 rounded-lg bg-[var(--copper-100)] text-[var(--copper-600)] flex items-center justify-center shrink-0">
                              <Users className="w-3.5 h-3.5" />
                            </div>
                            <div>
                              <div className="font-mono-tech font-bold">{g.name}</div>
                              <div className="text-[11px] text-[var(--text-muted)]">
                                {g.displayNameAr}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="p-3 text-[var(--text-secondary)]">
                          مجموعة أمان ({g.scope})
                        </td>
                        <td className="p-3 text-[var(--text-secondary)]">
                          {g.members.length} أعضاء
                        </td>
                        <td className="p-3">
                          {g.isPrivileged ? (
                            <SeverityBadge kind="warning" customLabel="حساسة" />
                          ) : (
                            <SeverityBadge kind="info" customLabel="قياسية" />
                          )}
                        </td>
                        <td className="p-3 text-end text-[var(--lapis-600)] font-bold">
                          إدارة الأعضاء ←
                        </td>
                      </tr>
                    ))}

                  {/* 5. Linked GPOs on OU */}
                  {objectFilter === "gpos" &&
                    selectedGpos.map((g) => (
                      <tr key={g.id} className="hover:bg-[var(--bg-subtle)]/40 transition">
                        <td className="p-3">
                          <div className="flex items-center gap-2.5">
                            <Shield className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                            <span className="font-mono-tech font-bold">{g.name}</span>
                          </div>
                        </td>
                        <td className="p-3 text-[var(--text-secondary)]">سياسة مجموعة (GPO)</td>
                        <td className="p-3 text-[var(--text-muted)]">
                          {g.settings.length} إعدادات مفعلة
                        </td>
                        <td className="p-3">
                          <SeverityBadge
                            kind={g.source === "sanad" ? "secure" : g.source === "drift" ? "drift" : "info"}
                            customLabel={g.statusLabelAr}
                          />
                        </td>
                        <td className="p-3 text-end">
                          <button
                            type="button"
                            onClick={() => {
                              const aprId = draftUnlinkGpoFromOu(g.id, selectedContainerDn);
                              showToast(`تم فك ربط ${g.name}`, aprId);
                            }}
                            className="text-xs font-bold text-[var(--critical)] hover:underline cursor-pointer"
                          >
                            فك الربط
                          </button>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ================= TAB 2: INTERACTIVE DRAG-AND-DROP GROUPS STUDIO ================= */}
      {tab === "groups" && activeGroup && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {adGroups.map((g) => {
                const selected = g.name === activeGroup.name;
                return (
                  <button
                    key={g.name}
                    type="button"
                    onClick={() => setActiveGroupName(g.name)}
                    className={`px-4 py-2.5 rounded-xl border text-xs font-bold transition cursor-pointer flex items-center gap-2 ${
                      selected
                        ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white shadow-sm"
                        : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
                    }`}
                  >
                    <span className="font-mono-tech">{g.name}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded-md text-[10px] font-mono-tech ${
                        selected ? "bg-white/20 text-white" : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                      }`}
                    >
                      {g.members.length}
                    </span>
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={() => setCreatingGroupOpen(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
            >
              <Plus className="w-4 h-4 text-[var(--lapis-600)]" />
              <span>مجموعة جديدة</span>
            </button>
          </div>

          <div className="sanad-card p-4 flex flex-wrap items-center justify-between gap-3 bg-[var(--lapis-50)]/45">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-mono-tech font-bold text-sm">{activeGroup.name}</span>
                <span className="text-xs font-bold text-[var(--text-secondary)]">
                  — {activeGroup.displayNameAr}
                </span>
              </div>
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                {activeGroup.description}
              </p>
            </div>
            <div className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)]">
              <ArrowLeftRight className="w-4 h-4" />
              <span>اسحب أي موظف من اليمين لليسار لإضافته فوراً</span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* RIGHT: Available Users */}
            <div
              onDragOver={(e) => {
                if (dragDirection === "remove") {
                  e.preventDefault();
                  setDropZoneActive("available");
                }
              }}
              onDragLeave={() => setDropZoneActive(null)}
              onDrop={(e) => {
                e.preventDefault();
                setDropZoneActive(null);
                if (draggingUserSam && dragDirection === "remove") {
                  const aprId = draftToggleGroupMember(
                    activeGroup.name,
                    draggingUserSam,
                    false
                  );
                  showToast(`تمت إزالة ${draggingUserSam} من ${activeGroup.name}`, aprId);
                }
                setDraggingUserSam(null);
                setDragDirection(null);
              }}
              className={`sanad-card p-5 space-y-4 transition-all ${
                dropZoneActive === "available"
                  ? "border-2 border-dashed border-[var(--critical)] bg-[var(--critical-bg)]/40"
                  : ""
              }`}
            >
              <div className="flex items-center justify-between gap-3">
                <h3 className="font-bold text-sm">
                  الموظفون المتاحون ({availableUsersForGroup.length})
                </h3>
                <div className="relative w-44">
                  <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-2.5" />
                  <input
                    value={groupUserSearch}
                    onChange={(e) => setGroupUserSearch(e.target.value)}
                    placeholder="بحث…"
                    className="w-full ps-8 pe-2.5 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none"
                  />
                </div>
              </div>

              <div className="space-y-2.5 min-h-[240px]">
                {availableUsersForGroup.map((u) => (
                  <div
                    key={u.objectGuid}
                    draggable
                    onDragStart={() => {
                      setDraggingUserSam(u.samAccountName);
                      setDragDirection("add");
                    }}
                    onDragEnd={() => {
                      setDraggingUserSam(null);
                      setDragDirection(null);
                      setDropZoneActive(null);
                    }}
                    className={`p-3.5 rounded-xl border bg-[var(--bg-canvas)]/70 flex items-center justify-between gap-3 cursor-grab active:cursor-grabbing transition ${
                      draggingUserSam === u.samAccountName
                        ? "opacity-45 scale-95 border-[var(--lapis-600)]"
                        : "border-[var(--border-subtle)] hover:border-[var(--lapis-500)] hover:-translate-y-0.5 hover:shadow-sm"
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <GripVertical className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                      <div className="w-9 h-9 rounded-full bg-[var(--lapis-100)] text-[var(--lapis-600)] text-xs font-bold flex items-center justify-center shrink-0">
                        {u.displayName.slice(0, 1)}
                      </div>
                      <div className="min-w-0">
                        <div className="font-bold text-sm truncate">{u.displayName}</div>
                        <div className="text-[11px] text-[var(--text-muted)] truncate">
                          {u.department} • <span className="font-mono-tech">{u.samAccountName}</span>
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        const aprId = draftToggleGroupMember(activeGroup.name, u.samAccountName, true);
                        showToast(`تمت إضافة ${u.displayName} إلى ${activeGroup.name}`, aprId);
                      }}
                      className="px-2.5 py-1.5 rounded-lg bg-[var(--lapis-50)] hover:bg-[var(--lapis-600)] text-[var(--lapis-600)] hover:text-white text-xs font-bold transition cursor-pointer shrink-0"
                    >
                      + إضافة
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* LEFT: Active Group Members Drop Zone */}
            <div
              onDragOver={(e) => {
                if (dragDirection === "add") {
                  e.preventDefault();
                  setDropZoneActive("members");
                }
              }}
              onDragLeave={() => setDropZoneActive(null)}
              onDrop={(e) => {
                e.preventDefault();
                setDropZoneActive(null);
                if (draggingUserSam && dragDirection === "add") {
                  const aprId = draftToggleGroupMember(
                    activeGroup.name,
                    draggingUserSam,
                    true
                  );
                  showToast(`تمت إضافة ${draggingUserSam} إلى ${activeGroup.name}`, aprId);
                }
                setDraggingUserSam(null);
                setDragDirection(null);
              }}
              className={`sanad-card p-5 space-y-4 transition-all ${
                dropZoneActive === "members"
                  ? "border-2 border-dashed border-[var(--lapis-600)] bg-[var(--lapis-50)]/75 animate-drop-pulse"
                  : dragDirection === "add"
                  ? "border-2 border-dashed border-[var(--lapis-500)]/55"
                  : ""
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-bold text-sm text-[var(--lapis-600)]">
                  أعضاء المجموعة الحاليون ({memberUsersForGroup.length})
                </h3>
                <span className="text-[11px] text-[var(--text-muted)]">
                  {dragDirection === "add" ? "أفلت الموظف هنا للإضافة ↓" : "اسحب لليمين للإزالة"}
                </span>
              </div>

              <div className="space-y-2.5 min-h-[240px]">
                {memberUsersForGroup.map((u) => (
                  <div
                    key={u.objectGuid}
                    draggable
                    onDragStart={() => {
                      setDraggingUserSam(u.samAccountName);
                      setDragDirection("remove");
                    }}
                    onDragEnd={() => {
                      setDraggingUserSam(null);
                      setDragDirection(null);
                      setDropZoneActive(null);
                    }}
                    className="p-3.5 rounded-xl border border-[var(--lapis-500)]/30 bg-[var(--lapis-50)]/45 flex items-center justify-between gap-3 cursor-grab active:cursor-grabbing"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <GripVertical className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                      <div className="w-9 h-9 rounded-full bg-[var(--lapis-600)] text-white text-xs font-bold flex items-center justify-center shrink-0">
                        {u.displayName.slice(0, 1)}
                      </div>
                      <div className="min-w-0">
                        <div className="font-bold text-sm truncate">{u.displayName}</div>
                        <div className="text-[11px] text-[var(--text-muted)] truncate">
                          {u.department} • <span className="font-mono-tech">{u.samAccountName}</span>
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        const aprId = draftToggleGroupMember(activeGroup.name, u.samAccountName, false);
                        showToast(`تمت إزالة ${u.displayName} من ${activeGroup.name}`, aprId);
                      }}
                      className="p-1.5 rounded-lg hover:bg-[var(--critical-bg)] text-[var(--text-muted)] hover:text-[var(--critical)] cursor-pointer"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ================= TAB 3: ZERO-TOUCH REMOTE BACKGROUND DOMAIN JOIN ================= */}
      {tab === "onboarding" && (
        <div className="space-y-5">
          <div className="rounded-2xl bg-[#10173B] text-white p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
            <div className="space-y-1.5 max-w-2xl">
              <div className="inline-flex items-center gap-2 text-xs font-bold text-[#86F5C8]">
                <Laptop className="w-4 h-4" />
                <span>ضم جماعي في الخلفية بدون القعود على جهاز جهاز</span>
              </div>
              <h2 className="font-display text-xl sm:text-2xl font-bold">
                اكتشفنا {unjoinedPcs.length} أجهزة Windows على الشبكة غير منضمة للدومين بعد.
              </h2>
              <p className="text-xs text-[#C7CBE2] leading-relaxed">
                حدّد الأجهزة والوحدة التنظيمية والموظف لكل جهاز، والسينسور المحلي يدفع حزمة الانضمام ويعيد تشغيلهم تلقائياً في الخلفية بدون ما تفتح Settings → About على أي جهاز.
              </p>
            </div>

            <button
              type="button"
              onClick={() => setSelectedPcIds(unjoinedPcs.map((p) => p.id))}
              className="px-4 py-2.5 rounded-xl bg-white/10 hover:bg-white/20 text-xs font-bold cursor-pointer shrink-0"
            >
              تحديد كل الأجهزة ({unjoinedPcs.length})
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 sanad-card p-5 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    الوحدة التنظيمية المستهدفة (OU)
                  </label>
                  <SanadSelect value={bulkOu} onChange={setBulkOu} options={ouSelectOptions} />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    نمط تسمية الأجهزة
                  </label>
                  <input
                    value={bulkPrefix}
                    onChange={(e) => setBulkPrefix(e.target.value)}
                    className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => setJoinMethod("winrm_push")}
                  className={`p-3.5 rounded-xl border text-start cursor-pointer transition ${
                    joinMethod === "winrm_push"
                      ? "border-[var(--lapis-600)] bg-[var(--lapis-50)]"
                      : "border-[var(--border-subtle)]"
                  }`}
                >
                  <div className="font-bold text-xs flex items-center gap-2 text-[var(--lapis-600)]">
                    <Play className="w-3.5 h-3.5" />
                    <span>دفع مباشر في الخلفية عبر السينسور</span>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setJoinMethod("silent_script")}
                  className={`p-3.5 rounded-xl border text-start cursor-pointer transition ${
                    joinMethod === "silent_script"
                      ? "border-[var(--lapis-600)] bg-[var(--lapis-50)]"
                      : "border-[var(--border-subtle)]"
                  }`}
                >
                  <div className="font-bold text-xs flex items-center gap-2 text-[var(--lapis-600)]">
                    <Terminal className="w-3.5 h-3.5" />
                    <span>سكربت PowerShell صامت موحّد</span>
                  </div>
                </button>
              </div>
            </div>

            <div className="lg:col-span-5 sanad-card p-5 flex flex-col justify-between gap-4">
              {joinMethod === "winrm_push" ? (
                <div className="space-y-2.5">
                  <div className="text-xs font-bold">صلاحية الدفع المحلي لمرة واحدة</div>
                  <input
                    value={localAdminUser}
                    onChange={(e) => setLocalAdminUser(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none"
                  />
                  <input
                    type="password"
                    value={localAdminPass}
                    onChange={(e) => setLocalAdminPass(e.target.value)}
                    placeholder="كلمة مرور Local Admin (لا تُحفظ في السحابة)"
                    className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none"
                  />
                  <label className="flex items-center gap-2 text-xs font-semibold cursor-pointer">
                    <input
                      type="checkbox"
                      checked={silentReboot}
                      onChange={(e) => setSilentReboot(e.target.checked)}
                      className="accent-[var(--lapis-600)] w-4 h-4"
                    />
                    <span>إعادة تشغيل صامتة بعد الانضمام</span>
                  </label>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold">أمر التشغيل الموحّد</span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(silentBootstrapScript);
                        setCopiedScript(true);
                        setTimeout(() => setCopiedScript(false), 2000);
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--lapis-50)] text-[var(--lapis-600)] text-[11px] font-bold cursor-pointer"
                    >
                      {copiedScript ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedScript ? "تم النسخ ✓" : "نسخ"}</span>
                    </button>
                  </div>
                  <pre
                    dir="ltr"
                    className="p-3 rounded-xl bg-[#0F1534] text-[#D7E0FF] font-mono-tech text-[10px] overflow-x-auto max-h-36"
                  >
                    {silentBootstrapScript}
                  </pre>
                </div>
              )}

              <button
                type="button"
                disabled={selectedPcIds.length === 0 || joinRunning}
                onClick={runZeroTouchBackgroundJoin}
                className="w-full py-3 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-45 text-white text-xs sm:text-sm font-bold flex items-center justify-center gap-2 cursor-pointer"
              >
                {joinRunning ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>جاري الانضمام في الخلفية…</span>
                  </>
                ) : (
                  <span>ضم {selectedPcIds.length} أجهزة للدومين تلقائياً ←</span>
                )}
              </button>
            </div>
          </div>

          <div className="sanad-card overflow-x-auto">
            {unjoinedPcs.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <CheckCircle2 className="w-10 h-10 text-[var(--secure)] mx-auto" />
                <div className="font-bold text-sm">كل أجهزة الشبكة منضمة للدومين بنجاح ✓</div>
              </div>
            ) : (
              <table className="w-full text-start text-xs">
                <thead className="bg-[var(--bg-subtle)]/75 text-[var(--text-secondary)]">
                  <tr>
                    <th className="p-3.5 w-10">تحديد</th>
                    <th className="p-3.5 text-start">الجهاز المكتشف</th>
                    <th className="p-3.5 text-start">الاسم الجديد</th>
                    <th className="p-3.5 text-start">الموظف المخصص</th>
                    <th className="p-3.5 text-start">الحالة</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {unjoinedPcs.map((pc, idx) => {
                    const checked = selectedPcIds.includes(pc.id);
                    const pct = joinProgress[pc.id] ?? 0;
                    return (
                      <tr key={pc.id}>
                        <td className="p-3.5">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setSelectedPcIds((prev) =>
                                checked ? prev.filter((x) => x !== pc.id) : [...prev, pc.id]
                              )
                            }
                            className="accent-[var(--lapis-600)] w-4 h-4 cursor-pointer"
                          />
                        </td>
                        <td className="p-3.5">
                          <div className="font-mono-tech font-bold text-sm">{pc.hostname}</div>
                          <div className="text-[11px] text-[var(--text-muted)]">{pc.ip} • {pc.vendor}</div>
                        </td>
                        <td className="p-3.5 font-mono-tech font-bold text-[var(--lapis-600)]">
                          {bulkPrefix}-{String(idx + 1).padStart(2, "0")}.nile.local
                        </td>
                        <td className="p-3.5 w-60">
                          <SanadSelect
                            compact
                            searchable
                            value={pcUserMap[pc.id] ?? adUsers[0]?.samAccountName ?? ""}
                            onChange={(val) => setPcUserMap((prev) => ({ ...prev, [pc.id]: val }))}
                            options={userSelectOptions}
                          />
                        </td>
                        <td className="p-3.5 min-w-[160px]">
                          {pct > 0 ? (
                            <div className="space-y-1">
                              <div className="text-[10px] font-bold text-[var(--lapis-600)]">{pct}%</div>
                              <div className="h-1.5 rounded-full bg-[var(--bg-subtle)] overflow-hidden">
                                <div className="h-full bg-[var(--lapis-600)] transition-all" style={{ width: `${pct}%` }} />
                              </div>
                            </div>
                          ) : (
                            <SeverityBadge kind="secure" customLabel="جاهز للدفع" />
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* ================= PORTAL CENTERED MODALS ================= */}
      <CenterModal
        open={creatingUserOpen}
        onClose={() => setCreatingUserOpen(false)}
        title="إضافة مستخدم جديد في الدومين"
        subtitle="اختر الوحدة التنظيمية والأجهزة المسموحة من شبكتك مباشرة"
        icon={<UserPlus className="w-5 h-5" />}
        size="lg"
        footer={
          <>
            <button
              type="button"
              onClick={() => setCreatingUserOpen(false)}
              className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              إلغاء
            </button>
            <button
              type="button"
              onClick={() => {
                const nameClean = newName.trim() || "هشام محمود";
                const samClean = newSam.trim() || "h.mahmoud";
                const shortOu = newOu.split(",")[0].replace(/^OU=/i, "");
                const aprId = draftCreateAdUser({
                  samAccountName: samClean,
                  displayName: nameClean,
                  email: `${samClean}@nile-trading.eg`,
                  ouDn: newOu,
                  ouShort: shortOu,
                  department: newDept,
                  jobTitle: "موظف",
                  enabled: true,
                  isShadowAdmin: false,
                  lastLogonDaysAgo: 0,
                  passwordAgeDays: 0,
                  passwordNeverExpires: false,
                  mustChangePasswordNextLogon: newMustChangePwd,
                  smartCardRequired: false,
                  accountNotDelegated: true,
                  allowRdp: false,
                  allowedWorkstationsCsv: newWorkstationsCsv,
                  logonHoursPolicy: "Sun-Thu 08:00-19:00",
                  profilePath: "",
                  homeDrive: "H:",
                  homeDirectory: `\\\\SRV-FILE-01\\Homes\\${samClean}`,
                  groups: [],
                });
                setCreatingUserOpen(false);
                setNewName("");
                setNewSam("");
                setSelectedContainerDn(newOu);
                showToast(`تم تجهيز إنشاء المستخدم ${nameClean}`, aprId);
              }}
              className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
            >
              حفظ وإرسال للتوقيع بالبصمة ←
            </button>
          </>
        }
      >
        <div className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">الاسم الكامل</label>
              <input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="مثال: هشام محمود"
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none focus:border-[var(--lapis-600)]"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">اسم الدخول (sAMAccountName)</label>
              <input
                value={newSam}
                onChange={(e) => setNewSam(e.target.value)}
                placeholder="h.mahmoud"
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">الوحدة التنظيمية (OU)</label>
              <SanadSelect searchable value={newOu} onChange={setNewOu} options={ouSelectOptions} />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">القسم</label>
              <input
                value={newDept}
                onChange={(e) => setNewDept(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none"
              />
            </div>
          </div>

          <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
            <div className="text-xs font-bold">تقييد أجهزة الموظف (اختر من أجهزة الشبكة)</div>
            <WorkstationPicker
              devices={networkAssets}
              selectedCsv={newWorkstationsCsv}
              onChangeCsv={setNewWorkstationsCsv}
            />
          </div>

          <label className="flex items-center gap-2.5 p-3 rounded-xl bg-[var(--bg-subtle)]/60 text-xs font-semibold cursor-pointer">
            <input
              type="checkbox"
              checked={newMustChangePwd}
              onChange={(e) => setNewMustChangePwd(e.target.checked)}
              className="accent-[var(--lapis-600)] w-4 h-4"
            />
            <span>إلزام الموظف بتغيير كلمة المرور عند أول تسجيل دخول</span>
          </label>
        </div>
      </CenterModal>

      {/* Edit User Modal */}
      <CenterModal
        open={Boolean(editingUser)}
        onClose={() => setEditingUser(null)}
        title={editingUser ? `خصائص الحساب: ${editingUser.displayName}` : ""}
        subtitle={editingUser ? `${editingUser.samAccountName} • ${editingUser.ouDn}` : ""}
        icon={<Settings2 className="w-5 h-5" />}
        size="lg"
        footer={
          editingUser && (
            <>
              <button
                type="button"
                onClick={() => setEditingUser(null)}
                className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
              >
                إغلاق
              </button>
              <button
                type="button"
                onClick={() => {
                  const aprId = draftUpdateAdUserSettings(
                    editingUser.objectGuid,
                    editingUser,
                    `تحديث بيانات وتقييد أجهزة (${editingUser.allowedWorkstationsCsv}) لـ ${editingUser.samAccountName}`
                  );
                  setEditingUser(null);
                  showToast(`تم حفظ تعديلات ${editingUser.displayName}`, aprId);
                }}
                className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
              >
                حفظ التعديلات بالبصمة ←
              </button>
            </>
          )
        }
      >
        {editingUser && (
          <div className="space-y-5">
            <div className="inline-flex p-1 rounded-xl bg-[var(--bg-subtle)] gap-1">
              {[
                { id: "general" as const, label: "البيانات والـ OU" },
                { id: "devices" as const, label: "الأجهزة المسموحة" },
                { id: "security" as const, label: "الأمان" },
              ].map((mt) => (
                <button
                  key={mt.id}
                  type="button"
                  onClick={() => setEditModalTab(mt.id)}
                  className={`px-3.5 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                    editModalTab === mt.id
                      ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                      : "text-[var(--text-secondary)]"
                  }`}
                >
                  {mt.label}
                </button>
              ))}
            </div>

            {editModalTab === "general" && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">الاسم</label>
                  <input
                    value={editingUser.displayName}
                    onChange={(e) => setEditingUser({ ...editingUser, displayName: e.target.value })}
                    className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">القسم</label>
                  <input
                    value={editingUser.department}
                    onChange={(e) => setEditingUser({ ...editingUser, department: e.target.value })}
                    className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none"
                  />
                </div>
                <div className="sm:col-span-2 space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">الوحدة التنظيمية (OU)</label>
                  <SanadSelect
                    searchable
                    value={editingUser.ouDn}
                    onChange={(dn) =>
                      setEditingUser({
                        ...editingUser,
                        ouDn: dn,
                        ouShort: dn.split(",")[0].replace(/^OU=/i, ""),
                      })
                    }
                    options={ouSelectOptions}
                  />
                </div>
              </div>
            )}

            {editModalTab === "devices" && (
              <WorkstationPicker
                devices={networkAssets}
                selectedCsv={editingUser.allowedWorkstationsCsv}
                onChangeCsv={(csv) => setEditingUser({ ...editingUser, allowedWorkstationsCsv: csv })}
              />
            )}

            {editModalTab === "security" && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {[
                  { key: "enabled" as const, label: "الحساب مفعّل (Enabled)" },
                  { key: "mustChangePasswordNextLogon" as const, label: "تغيير الباسورد عند الدخول القادم" },
                  { key: "passwordNeverExpires" as const, label: "الباسورد لا ينتهي" },
                  { key: "allowRdp" as const, label: "السماح بـ RDP" },
                ].map((opt) => (
                  <label
                    key={opt.key}
                    className="p-3 rounded-xl border border-[var(--border-subtle)] flex items-center justify-between text-xs font-bold cursor-pointer"
                  >
                    <span>{opt.label}</span>
                    <input
                      type="checkbox"
                      checked={Boolean(editingUser[opt.key])}
                      onChange={(e) => setEditingUser({ ...editingUser, [opt.key]: e.target.checked })}
                      className="accent-[var(--lapis-600)] w-4 h-4"
                    />
                  </label>
                ))}
              </div>
            )}
          </div>
        )}
      </CenterModal>

      {/* Create OU Modal */}
      <CenterModal
        open={creatingOuOpen}
        onClose={() => setCreatingOuOpen(false)}
        title="إنشاء وحدة تنظيمية جديدة (OU)"
        icon={<FolderPlus className="w-5 h-5" />}
        size="md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setCreatingOuOpen(false)}
              className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              إلغاء
            </button>
            <button
              type="button"
              onClick={() => {
                if (!newOuName.trim()) return;
                const aprId = draftCreateOu(
                  newOuName.trim(),
                  newOuParentDn,
                  newOuLabel.trim() || newOuName.trim()
                );
                setExpandedNodes((prev) => ({ ...prev, [newOuParentDn]: true }));
                setCreatingOuOpen(false);
                setNewOuName("");
                setNewOuLabel("");
                showToast(`تم إنشاء الوحدة OU=${newOuName.trim()}`, aprId);
              }}
              className="px-5 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
            >
              إنشاء الوحدة ←
            </button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs font-bold text-[var(--text-secondary)]">الوحدة الأب (Parent Container)</label>
            <SanadSelect
              value={newOuParentDn}
              onChange={setNewOuParentDn}
              options={[
                { value: DOMAIN_ROOT_DN, label: "nile.local (جذر الدومين)" },
                ...ouSelectOptions,
              ]}
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs font-bold text-[var(--text-secondary)]">اسم الوحدة بالإنجليزية</label>
            <input
              value={newOuName}
              onChange={(e) => setNewOuName(e.target.value)}
              placeholder="مثال: Marketing"
              className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none"
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs font-bold text-[var(--text-secondary)]">الوصف العربي</label>
            <input
              value={newOuLabel}
              onChange={(e) => setNewOuLabel(e.target.value)}
              placeholder="مثال: قسم التسويق"
              className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none"
            />
          </div>
        </div>
      </CenterModal>

      {/* Link GPO to Selected OU Modal */}
      <CenterModal
        open={linkGpoModalOpen}
        onClose={() => setLinkGpoModalOpen(false)}
        title="ربط سياسة GPO بالوحدة المختارة"
        subtitle={selectedContainerDn}
        icon={<Shield className="w-5 h-5" />}
        size="md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setLinkGpoModalOpen(false)}
              className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              إلغاء
            </button>
            <button
              type="button"
              onClick={() => {
                const aprId = draftLinkGpoToOu(selectedGpoToLink, selectedContainerDn);
                setLinkGpoModalOpen(false);
                setObjectFilter("gpos");
                showToast("تم ربط السياسة بالوحدة التنظيمية ✓", aprId);
              }}
              className="px-5 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
            >
              ربط السياسة ←
            </button>
          </>
        }
      >
        <div className="space-y-2">
          <label className="text-xs font-bold text-[var(--text-secondary)]">اختر السياسة</label>
          <SanadSelect
            value={selectedGpoToLink}
            onChange={setSelectedGpoToLink}
            options={gpos.map((g) => ({
              value: g.id,
              label: g.name,
              sublabel: g.statusLabelAr,
            }))}
          />
        </div>
      </CenterModal>

      {/* Create Group Modal */}
      <CenterModal
        open={creatingGroupOpen}
        onClose={() => setCreatingGroupOpen(false)}
        title="إنشاء مجموعة صلاحيات جديدة"
        icon={<UserCheck className="w-5 h-5" />}
        size="md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setCreatingGroupOpen(false)}
              className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              إلغاء
            </button>
            <button
              type="button"
              onClick={() => {
                if (!newGroupName.trim()) return;
                const aprId = draftCreateAdGroup({
                  name: newGroupName.trim(),
                  displayNameAr: newGroupLabelAr.trim() || newGroupName.trim(),
                  ouDn: newGroupOu,
                  scope: "Global",
                  category: "Security",
                  isPrivileged: false,
                  members: [],
                  description: newGroupDesc.trim() || "مجموعة صلاحيات",
                });
                setActiveGroupName(newGroupName.trim());
                setCreatingGroupOpen(false);
                setNewGroupName("");
                setNewGroupLabelAr("");
                setNewGroupDesc("");
                showToast(`تم إنشاء المجموعة ${newGroupName.trim()}`, aprId);
              }}
              className="px-5 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
            >
              إنشاء المجموعة ←
            </button>
          </>
        }
      >
        <div className="space-y-4">
          <input
            value={newGroupName}
            onChange={(e) => setNewGroupName(e.target.value)}
            placeholder="اسم المجموعة (مثال: Procurement-RW)"
            className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none"
          />
          <input
            value={newGroupLabelAr}
            onChange={(e) => setNewGroupLabelAr(e.target.value)}
            placeholder="الاسم التوضيحي بالعربي"
            className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none"
          />
          <SanadSelect value={newGroupOu} onChange={setNewGroupOu} options={ouSelectOptions} />
          <input
            value={newGroupDesc}
            onChange={(e) => setNewGroupDesc(e.target.value)}
            placeholder="الوصف المختصر"
            className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none"
          />
        </div>
      </CenterModal>
    </div>
  );
}

export default function ActiveDirectoryPage() {
  return (
    <Suspense fallback={<div className="p-8 text-xs text-[var(--text-muted)]">جاري التحميل…</div>}>
      <ActiveDirectoryWorkspaceInner />
    </Suspense>
  );
}
