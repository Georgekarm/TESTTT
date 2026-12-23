"use client";


import React, { useEffect, useRef, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  ArrowUp,
  Bot,
  Cpu,
  Flame,
  Laptop,
  MessageSquarePlus,
  ShieldAlert,
  Sparkles,
  User,
} from "lucide-react";
import { runLocalDigitalTwinSimulation } from "@/lib/digital-twin-engine";
import { useSanad } from "@/lib/sanad-store";

interface ChatAction {
  label: string;
  href?: string;
  findingId?: string;
}

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  bullets?: string[];
  actions?: ChatAction[];
  engineBadge?: string;
  time: string;
}

const PROMPT_SUGGESTIONS = [
  {
    label: "إيه أخطر مسار اختراق في شبكتنا النهارده؟",
    Icon: ShieldAlert,
  },
  {
    label: "وريني تعارضات الفايروول و الـ GPO اللي محتاجة تصليح",
    Icon: Flame,
  },
  {
    label: "إزاي أضم الأجهزة الجديدة للدومين بدون ما ألف على جهاز جهاز؟",
    Icon: Laptop,
  },
  {
    label: "لخّص الوضع الحالي للمدير التنفيذي في 3 نقط بسيطة",
    Icon: Sparkles,
  },
];

export default function DedicatedCopilotChatPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const {
    resilienceScore,
    findings,
    networkAssets,
    firewalls,
    copilotContextLabel,
    backendLiveStatus,
    createRemediationApproval,
  } = useSanad();

  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>(() => [
    {
      id: "welcome",
      role: "assistant",
      text: `أهلاً يا كريم! أنا مساعد سَنَد الأمني المربوط مباشرة بالتوأم الرقمي ومحركات التحليل الحية لشركة النيل للتجارة.`,
      bullets: [
        `مستوى الأمان الحالي: ${resilienceScore}% مع ${findings.filter((f) => f.status === "open").length} نقاط مفتوحة.`,
        `يمكنني تحليل مسارات الاختراق، كشف تعارضات الفايروول والـ GPO، أو تجهيز خطوات الإصلاح للتوقيع بالبصمة.`,
      ],
      engineBadge: "Neuro-Symbolic Solver Active",
      time: "الآن",
    },
  ]);

  const scrollEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    scrollEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  const generateDeterministicReply = (prompt: string): ChatMessage => {
    const q = prompt.toLowerCase();
    const twin = runLocalDigitalTwinSimulation("ExternalRansomwareCampaign", []);
    const openFindings = findings.filter((f) => f.status === "open");
    const unjoinedCount = networkAssets.filter(
      (a) => !a.domainJoined && a.category === "Workstation"
    ).length;

    if (q.includes("اختراق") || q.includes("مسار") || q.includes("فدية") || q.includes("هجوم")) {
      const topCp = twin.chokePoints[0];
      return {
        id: `a-${Date.now()}`,
        role: "assistant",
        text: `بناءً على محاكاة التوأم الرقمي (2,000 محاولة Monte-Carlo + Dijkstra)، احتمالية وصول هجوم الفدية لخزنة البيانات حالياً هي ${twin.ransomwareLossPct}% خلال ${twin.fastestTtcMinutes} دقيقة فقط.`,
        bullets: [
          `المسار الأرجح للمهاجم: ${twin.aiAttackerNarrativeAr}`,
          topCp
            ? `أفضل نقطة اختناق (Minimum-Cut): «${topCp.titleAr}» تخفّض الخطر فوراً بمقدار −${topCp.deltaPct}%.`
            : "نقاط الاختناق الرئيسية مغلقة.",
          `الثغرات المطابقة في تغذية CISA KEV / EPSS: ${twin.matchedCves.map((c) => c.cveId).join("، ")}.`,
        ],
        actions: [
          { label: "افتح مختبر المحاكاة الحية", href: `/t/${tenantSlug}/simulator` },
          { label: "أرسل إغلاق Any-Any للبصمة", findingId: "FND-03" },
        ],
        engineBadge: backendLiveStatus.connected
          ? "Live .NET 10 Digital Twin"
          : "Deterministic Digital Twin Engine",
        time: "الآن",
      };
    }

    if (q.includes("فايروول") || q.includes("gpo") || q.includes("تعارض") || q.includes("قواعد")) {
      return {
        id: `a-${Date.now()}`,
        role: "assistant",
        text: `محركات التحليل الرياضي (5-Tuple Firewall Solver + Effective GPO RSOP) رصدت تعارضين مهمين حالياً:`,
        bullets: [
          `الفايروول (${firewalls[0]?.model}): القاعدة #14 (Any-Any) تبتلع وتضلل (Shadowing) قاعدة منع RDP #19 بالكامل — قاعدة المنع لا تعمل فعلياً!`,
          `تعارض GPO RSOP: سياسة Corp-Logon-Security-Policy (تعديل خارجي Enforced) تخفض طول كلمة المرور إلى 6 حروف وتلغي تحصين SANAD (12 حرفاً).`,
        ],
        actions: [
          { label: "إدارة أجهزة وقواعد الفايروول", href: `/t/${tenantSlug}/firewall` },
          { label: "استرجاع سياسة GPO المعتمدة", findingId: "FND-07" },
        ],
        engineBadge: "5-Tuple + RSOP Formal Solvers",
        time: "الآن",
      };
    }

    if (q.includes("ضم") || q.includes("أجهزة") || q.includes("دومين") || q.includes("جهاز")) {
      return {
        id: `a-${Date.now()}`,
        role: "assistant",
        text: `لديك حالياً ${unjoinedCount} أجهزة Windows مكتشفة على الشبكة وجاهزة للضم التلقائي في الخلفية بدون ما تقعد على جهاز جهاز:`,
        bullets: [
          "افتح تبويب «ضم الأجهزة للدومين تلقائياً» داخل شاشة الدليل النشط.",
          "حدّد الأجهزة واختار الوحدة التنظيمية (OU) والموظف لكل جهاز.",
          "اختر «الدفع المباشر عبر السينسور (WinRM / ODJ)» ليقوم سَنَد بضمهم وإعادة تشغيلهم تلقائياً في الخلفية بعد بصمتك.",
        ],
        actions: [
          {
            label: `افتح استوديو الضم التلقائي (${unjoinedCount} أجهزة)`,
            href: `/t/${tenantSlug}/directory?tab=onboarding`,
          },
        ],
        engineBadge: "Zero-Touch ODJ Advisor",
        time: "الآن",
      };
    }

    if (q.includes("مدير") || q.includes("ceo") || q.includes("تقرير") || q.includes("لخص")) {
      return {
        id: `a-${Date.now()}`,
        role: "assistant",
        text: `إليك ملخص واضح وجاهز للمدير التنفيذي بدون أي مصطلحات تقنية معقدة:`,
        bullets: [
          `مستوى أمان الشركة اليوم: ${resilienceScore}% مع متابعة مستمرة لفرعي القاهرة والإسكندرية.`,
          `أهم 3 نقاط نحتاج إغلاقها هذا الأسبوع: إغلاق فتحة مؤقتة على الشبكة، عزل حساب موظف سابق، والتأكد من استئناف النسخ الاحتياطي.`,
          `يمكنك طباعة التقرير الرسمي A4 فوراً وتقديمه جاهزاً للاعتماد.`,
        ],
        actions: [
          { label: "افتح ملخص الـ CEO", href: `/t/${tenantSlug}/ceo` },
          { label: "معاينة وطباعة تقرير A4", href: `/t/${tenantSlug}/reports` },
        ],
        engineBadge: "Executive Brief Generator",
        time: "الآن",
      };
    }

    return {
      id: `a-${Date.now()}`,
      role: "assistant",
      text: `فهمت سؤالك بخصوص «${prompt}». بناءً على القراءات الحية الحالية لشركة النيل للتجارة (${openFindings.length} نقاط مفتوحة، ومستوى أمان ${resilienceScore}%):`,
      bullets: openFindings.slice(0, 3).map((f) => `${f.titleAr} (${f.site})`),
      actions: [
        { label: "افتح شاشة المحاكاة والتنبؤ", href: `/t/${tenantSlug}/simulator` },
        { label: "افتح غرفة الموافقات", href: `/t/${tenantSlug}/approvals` },
      ],
      engineBadge: "Neuro-Symbolic Engine (Sanad-SecLM GPU Training in Step 2)",
      time: "الآن",
    };
  };

  const sendMessage = (textToSend?: string) => {
    const clean = (textToSend ?? input).trim();
    if (!clean) return;
    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: "user",
      text: clean,
      time: "الآن",
    };
    const reply = generateDeterministicReply(clean);
    setMessages((prev) => [...prev, userMsg, reply]);
    if (!textToSend) setInput("");
  };

  return (
    <div className="h-[calc(100vh-7.5rem)] min-h-[560px] flex flex-col sanad-card overflow-hidden">
      {/* Clean Top Chat Header */}
      <div className="px-6 py-4 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[var(--lapis-600)] text-white flex items-center justify-center shadow-xs">
            <Bot className="w-5 h-5" />
          </div>
          <div>
            <h1 className="font-display font-bold text-base sm:text-lg">
              مساعد سَنَد الأمني الذكي
            </h1>
            <div className="text-[11px] text-[var(--text-muted)] flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--secure)]" />
              <span>
                مربوط بالتوأم الرقمي ومحركات الفحص الحية • السياق: {copilotContextLabel}
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="hidden md:inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-[11px] font-bold text-[var(--lapis-600)]">
            <Cpu className="w-3.5 h-3.5" />
            <span>Sanad-SecLM (Colab Pro GPU) — الخطوة القادمة</span>
          </span>
          <button
            type="button"
            onClick={() =>
              setMessages([
                {
                  id: `reset-${Date.now()}`,
                  role: "assistant",
                  text: "بدأت محادثة جديدة. اسألني عن أي ثغرة، مسار هجوم، قواعد فايروول، أو ضم أجهزة للدومين.",
                  engineBadge: "Neuro-Symbolic Solver Active",
                  time: "الآن",
                },
              ])
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
          >
            <MessageSquarePlus className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
            <span>محادثة جديدة</span>
          </button>
        </div>
      </div>

      {/* Scrollable Message Thread */}
      <div className="flex-1 overflow-y-auto px-4 sm:px-8 py-6 space-y-5">
        <div className="max-w-3xl mx-auto space-y-5">
          {messages.map((m) => (
            <div
              key={m.id}
              className={`flex items-start gap-3 animate-fade-up ${
                m.role === "user" ? "flex-row-reverse" : ""
              }`}
            >
              <div
                className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 mt-0.5 ${
                  m.role === "user"
                    ? "bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                    : "bg-[var(--lapis-600)] text-white"
                }`}
              >
                {m.role === "user" ? (
                  <User className="w-4 h-4" />
                ) : (
                  <Bot className="w-4 h-4" />
                )}
              </div>

              <div
                className={`max-w-[85%] rounded-2xl p-4 space-y-3 ${
                  m.role === "user"
                    ? "bg-[var(--lapis-600)] text-white"
                    : "bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                }`}
              >
                <p className="text-sm leading-relaxed">{m.text}</p>

                {m.bullets && m.bullets.length > 0 && (
                  <ul className="space-y-1.5 text-xs sm:text-sm text-[var(--text-secondary)] list-disc ps-5">
                    {m.bullets.map((b, idx) => (
                      <li key={idx}>{b}</li>
                    ))}
                  </ul>
                )}

                {m.actions && m.actions.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {m.actions.map((act) => (
                      <button
                        key={act.label}
                        type="button"
                        onClick={() => {
                          if (act.findingId) {
                            createRemediationApproval(act.findingId);
                            router.push(`/t/${tenantSlug}/approvals`);
                          } else if (act.href) {
                            router.push(act.href);
                          }
                        }}
                        className="px-3.5 py-1.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold transition cursor-pointer"
                      >
                        {act.label} ←
                      </button>
                    ))}
                  </div>
                )}

                {m.engineBadge && (
                  <div className="pt-1 text-[10px] font-mono-tech text-[var(--text-muted)]">
                    {m.engineBadge} • لا ينفّذ أي تغيير إلا بتوقيع بصمتك
                  </div>
                )}
              </div>
            </div>
          ))}
          <div ref={scrollEndRef} />
        </div>
      </div>

      {/* Suggestion Chips + Sleek Rounded Chat Input */}
      <div className="px-4 sm:px-8 py-4 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70">
        <div className="max-w-3xl mx-auto space-y-3">
          <div className="flex flex-wrap gap-2">
            {PROMPT_SUGGESTIONS.map((s) => {
              const Icon = s.Icon;
              return (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => sendMessage(s.label)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--lapis-600)] hover:text-[var(--lapis-600)] text-xs font-semibold text-[var(--text-secondary)] transition cursor-pointer"
                >
                  <Icon className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                  <span>{s.label}</span>
                </button>
              );
            })}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            className="flex items-center gap-2 p-2 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-strong)] focus-within:border-[var(--lapis-600)] focus-within:ring-2 focus-within:ring-[var(--lapis-600)]/15 transition shadow-xs"
          >
            <input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="اسأل مساعد سَنَد عن أي مخاطر، قواعد فايروول، GPO، أو خطوات تأمين…"
              className="flex-1 bg-transparent px-3 py-2 text-sm outline-none"
            />
            <button
              type="submit"
              disabled={!input.trim()}
              className="w-10 h-10 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-40 text-white flex items-center justify-center transition cursor-pointer shrink-0"
              aria-label="إرسال"
            >
              <ArrowUp className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
