import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  Calculator,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Fingerprint,
  Lock,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Lang } from "@/lib/sanad-store";

interface HazardSpot {
  id: string;
  titleAr: string;
  titleEn: string;
  riskWeight: number;
  floorAr: string;
  floorEn: string;
  detailAr: string;
  detailEn: string;
  fixAr: string;
  fixEn: string;
}

const STORY_HAZARDS: HazardSpot[] = [
  {
    id: "fw",
    titleAr: "قاعدة Any-Any وبورت RDP 3389 مكشوف للإنترنت",
    titleEn: "Any-Any Firewall Policy + Exposed WAN RDP 3389",
    riskWeight: 12,
    floorAr: "الطابق الأرضي • جدار الشبكة FortiGate",
    floorEn: "Ground Floor • FortiGate Perimeter Firewall",
    detailAr: "القاعدة المؤقتة #14 مفتوحة بدون IPS وتسمح بفحص بورت 3389 من خارج الشركة.",
    detailEn: "Temporary policy #14 runs without IPS and exposes RDP port 3389 externally.",
    fixAr: "أخذ نسخة مشفرة بالخزنة ثم تعطيل القاعدة #14 ببصمة كريم ومنى.",
    fixEn: "Capture an encrypted vault snapshot, then disable policy #14 via Karim & Mona's Passkeys.",
  },
  {
    id: "veeam",
    titleAr: "نسخ Veeam الاحتياطي متوقف منذ 5 أيام وغير معزول",
    titleEn: "Veeam Backup Stale 5 Days & Domain-Joined",
    riskWeight: 11,
    floorAr: "الطابق الأرضي • خزنة الباك أب",
    floorEn: "Ground Floor • Backup Vault Rack",
    detailAr: "فشل صامت (Event ID 190) وسيرفر الباك أب عضو في نفس الدومين فيتشفّر مع الشبكة.",
    detailEn: "Silent failure (Event ID 190) on a domain-joined backup server exposed to ransomware.",
    fixAr: "تطبيق سياسة عزل سيرفر الباك أب وإغلاق RDP عليه واستئناف النسخ اليومي.",
    fixEn: "Enforce backup server isolation policy, close RDP, and resume verified daily snapshots.",
  },
  {
    id: "ahmed",
    titleAr: "حساب أحمد سمير مفتوح منذ 92 يوماً بصلاحية VPN",
    titleEn: "Ex-Employee Ahmed Samir Account Active 92 Days",
    riskWeight: 9,
    floorAr: "الطابق الثاني • قسم الحسابات",
    floorEn: "Floor 2 • Finance Department",
    detailAr: "غادر الشركة منذ 3 أشهر لكن حسابه ما زال مفعلاً في Active Directory و VPN.",
    detailEn: "Left the company 3 months ago, yet his AD account and SSL-VPN access remain enabled.",
    fixAr: "تنفيذ بروتوكول Offboard الموقّع: تعطيل الحساب وسحب المجموعات ونقله لـ Quarantine.",
    fixEn: "Run signed Offboard protocol: disable account, revoke VPN/groups, and move to Quarantine.",
  },
  {
    id: "rogue",
    titleAr: "جهاز غريب (10.10.20.15) على منفذ السويتش Gi0/14",
    titleEn: "Rogue Laptop on Switch Port Gi0/14 (LLMNR)",
    riskWeight: 8,
    floorAr: "الطابق الثاني • سويتش صالة الموظفين",
    floorEn: "Floor 2 • Staff Floor Switch",
    detailAr: "لابتوب غير منضم للدومين يرسل استجابات LLMNR لالتقاط هاشات كلمات المرور.",
    detailEn: "Unmanaged laptop answering LLMNR queries to harvest local credential hashes.",
    fixAr: "عزل الجهاز وحظر بروتوكول LLMNR عبر قالب GPO المعتمد.",
    fixEn: "Quarantine the rogue endpoint and block LLMNR company-wide via approved GPO template.",
  },
];

interface StoryScene {
  id: number;
  shortTabAr: string;
  shortTabEn: string;
  clockAr: string;
  clockEn: string;
  mood: "calm_day" | "hidden_risks" | "night_breach" | "sensor_scan" | "passkey_seal" | "verified_calm";
  titleAr: string;
  titleEn: string;
  narrativeAr: string;
  narrativeEn: string;
  karimBubbleAr: string;
  karimBubbleEn: string;
  tarekBubbleAr: string;
  tarekBubbleEn: string;
  activeRiskPct: number;
  remediatedPct: number;
  resiliencePct: number;
  formulaNoteAr: string;
  formulaNoteEn: string;
}

const SCENES: StoryScene[] = [
  {
    id: 1,
    shortTabAr: "١. صباح هادي ظاهرياً",
    shortTabEn: "1. Calm Surface",
    clockAr: "09:15 صباحاً",
    clockEn: "09:15 AM",
    mood: "calm_day",
    titleAr: "شركة النيل للتجارة: ٣ طوابق شغالة… وكريم شايل الشبكة لوحده.",
    titleEn: "Nile Trading HQ: 3 busy floors, 150 staff, and one overloaded IT admin.",
    narrativeAr:
      "في الطابق الثالث طارق (المدير التنفيذي) فاكر إن شراء فايروول معناه أمان كامل. وفي الطابق الأرضي كريم (مهندس الـ IT) غرقان في طلبات الموظفين اليومية وسط 1,240 حساب وسياسة.",
    narrativeEn:
      "On Floor 3, CEO Tarek assumes buying a firewall equals safety. On Floor 1, IT engineer Karim juggles daily tickets across 1,240 AD objects.",
    karimBubbleAr: "عندي ١٤ تذكرة طابعات وإيميلات.. مفيش وقت أراجع ١٢٤٠ حساب يدوياً!",
    karimBubbleEn: "14 printer and email tickets today—no time to audit 1,240 accounts manually!",
    tarekBubbleAr: "إحنا دافعين تراخيص، أكيد الشبكة متأمنة ١٠٠٪ صح؟",
    tarekBubbleEn: "We paid for security licenses—our network is 100% safe, right?",
    activeRiskPct: 60,
    remediatedPct: 25,
    resiliencePct: 40,
    formulaNoteAr: "قبل الفحص: لا أحد يعرف النسبة الحقيقية للخطر المكشوف داخل المبنى",
    formulaNoteEn: "Before scanning: nobody knows the real percentage of exposed risk inside HQ",
  },
  {
    id: 2,
    shortTabAr: "٢. الأبواب الأربعة المفتوحة",
    shortTabEn: "2. Four Open Doors",
    clockAr: "11:40 صباحاً",
    clockEn: "11:40 AM",
    mood: "hidden_risks",
    titleAr: "تحت الهدوء الظاهري: ٤ ثغرات حرجة وزنها ٤٠ نقطة خطر صافي!",
    titleEn: "Beneath the calm surface: 4 silent exposures carrying 40% direct risk.",
    narrativeAr:
      "اضغط على أي شارة حمراء داخل المبنى لفحصها: مكتب أحمد سمير الفارغ حسابه مفتوح من 92 يوم (−9%)، لابتوب غريب على سويتش الحسابات (−8%)، بورت RDP مفتوح بالفايروول (−12%)، وباك أب متوقف من 5 أيام (−11%).",
    narrativeEn:
      "Click any red hazard inside the building: Ahmed's 92-day stale VPN (-9%), rogue laptop on Gi0/14 (-8%), exposed RDP Any-Any (-12%), and 5-day failed Veeam backup (-11%).",
    karimBubbleAr: "لو قفلت سياسة قديمة غلط ممكن أوقّف سيستم الحسابات!",
    karimBubbleEn: "If I change an old policy blindly, I might break the accounting app!",
    tarekBubbleAr: "الشغل ماشي عادي.. مفيش أي إنذار طالع قدامي.",
    tarekBubbleEn: "Operations look normal—I don't see any warning on my screen.",
    activeRiskPct: 60,
    remediatedPct: 25,
    resiliencePct: 40,
    formulaNoteAr: "مجموع نقاط الخطر المفتوحة = 12 + 11 + 9 + 8 + (20 باقي الفحوصات) = 60% خطر",
    formulaNoteEn: "Open risk weights = 12 + 11 + 9 + 8 + (20 other checks) = 60% active risk",
  },
  {
    id: 3,
    shortTabAr: "٣. كارثة ٢:٤٠ الفجر",
    shortTabEn: "3. 02:40 AM Attack",
    clockAr: "02:40 فجراً",
    clockEn: "02:40 AM",
    mood: "night_breach",
    titleAr: "السيناريو الكارثي بالليل: مهاجم خارجي يدخل من الباب المنسي.",
    titleEn: "02:40 AM Worst Case: An external attacker walks through the open door.",
    narrativeAr:
      "المبنى فاضي بالليل. المخترق يدخل عبر بورت RDP المكشوف وحساب أحمد المنسي، يتحرك عبر كابلات الشبكة للطابق الثاني، ويشفّر سيرفر الملفات وسيرفر الباك أب غير المعزول في 42 دقيقة!",
    narrativeEn:
      "While everyone sleeps, an attacker enters via exposed RDP & Ahmed's stale credentials, moves laterally up the riser, and encrypts files + unisolated backups in 42 minutes!",
    karimBubbleAr: "تليفون الفجر: السيرفرات اتشفرت وآخر باك أب سليم ضاع!",
    karimBubbleEn: "3 AM emergency call: servers are encrypted and backups are gone!",
    tarekBubbleAr: "الشركة كلها وقفت الصبح.. إزاي ده حصل وإحنا عندنا فايروول؟!",
    tarekBubbleEn: "The whole company halted—how did this happen with a firewall?!",
    activeRiskPct: 95,
    remediatedPct: 0,
    resiliencePct: 5,
    formulaNoteAr: "نتيجة ترك 60% خطر مكشوف بدون عزل للنسخ الاحتياطي = توقف تام للأعمال",
    formulaNoteEn: "Leaving 60% unisolated risk open leads to full business downtime",
  },
  {
    id: 4,
    shortTabAr: "٤. سينسور سَنَد يكشف ويقيس",
    shortTabEn: "4. Sanad Sensor Scans",
    clockAr: "09:00 صباحاً (نرجع بالزمن)",
    clockEn: "09:00 AM (Rewind)",
    mood: "sensor_scan",
    titleAr: "نرجع بالزمن قبل الكارثة: سينسور سَنَد يفحص ٣٣ قاعدة ويحسب كل نسبة بالمللي.",
    titleEn: "Rewind to 09:00 AM: Sanad SiteSensor audits 33 rules and measures exact risk.",
    narrativeAr:
      "كريم يثبّت SiteSensor الخفيف في ١٥ دقيقة بصلاحية قراءة فقط (بدون مشاركة كلمات السر الرئيسية). شعاع الفحص يمسح الطوابق الثلاثة ويحسب المعادلة الحتمية: 60% خطر مفتوح، 40% حصانة حالية، مع فحص الأثر الجانبي قبل أي إصلاح.",
    narrativeEn:
      "Karim deploys read-only SiteSensor in 15 minutes (no master passwords shared). The deterministic engine weighs all 33 checks: 60% active risk, 40% baseline resilience, with full blast-radius checks.",
    karimBubbleAr: "أخيراً! كل ثغرة طالعة بالدليل الخام ووزنها بالضبط ومن غير ما تكسر الطابعات.",
    karimBubbleEn: "Finally! Every gap has raw proof, exact weight, and zero printer disruption.",
    tarekBubbleAr: "أول مرة أشوف رقم حقيقي مبني على قياس ٣٣ فحص مش كلام نظري.",
    tarekBubbleEn: "First time I see a real score backed by 33 deterministic checks.",
    activeRiskPct: 60,
    remediatedPct: 25,
    resiliencePct: 40,
    formulaNoteAr: "معادلة سَنَد: الحصانة (40%) = 100% − مجموع أوزان الثغرات الـ 8 المفتوحة (60%)",
    formulaNoteEn: "Sanad Formula: Resilience (40%) = 100% - sum of 8 open risk weights (60%)",
  },
  {
    id: 5,
    shortTabAr: "٥. ختم البصمة التفاعلي",
    shortTabEn: "5. Passkey Seal",
    clockAr: "09:22 صباحاً",
    clockEn: "09:22 AM",
    mood: "passkey_seal",
    titleAr: "سَنَد لا ينفذ شيئاً وحده… اضغط زر بصمة كريم ومنى لقفل الأبواب الأربعة!",
    titleEn: "Zero autonomous execution — click Karim's Passkey below to lock all 4 doors!",
    narrativeAr:
      "بضغطة بصمة WebAuthn من كريم وموافقة منى للإجراءات الحرجة، تنزل الدروع الخضراء على الفايروول (−12%)، الباك أب (−11%)، حساب أحمد (−9%)، والجهاز الغريب (−8%) — فتنخفض نسبة الخطر فوراً بمقدار ٤٠ نقطة كاملة!",
    narrativeEn:
      "With Karim & Mona's hardware Passkeys, armored shields seal the Firewall (-12%), Backup (-11%), Stale Account (-9%), and Rogue PC (-8%) — slashing risk by 40 points!",
    karimBubbleAr: "وقّعت ببصمتي.. السينسور اتحقق محلياً وقفل الـ ٤ أبواب في ثانية!",
    karimBubbleEn: "Signed with my Passkey—SiteSensor verified locally and sealed all 4 doors!",
    tarekBubbleAr: "منى اعتمدت القفل التالت، وكل خطوة متسجلة في السجل الجنائي.",
    tarekBubbleEn: "Mona approved the 3rd lock, and every step is hash-chained in the audit log.",
    activeRiskPct: 20,
    remediatedPct: 75,
    resiliencePct: 80,
    formulaNoteAr: "عولج 40 نقطة إضافية (20 سابقة + 40 الآن = 60 من 80) ← نسبة المعالجة = 75%!",
    formulaNoteEn: "40 more pts fixed (20 prior + 40 now = 60/80) -> Remediation reaches 75%!",
  },
  {
    id: 6,
    shortTabAr: "٦. صد الهجوم وحصانة ٨٠٪+",
    shortTabEn: "6. Attack Deflected",
    clockAr: "02:40 فجراً ← صباح آمن",
    clockEn: "02:40 AM -> Safe Morning",
    mood: "verified_calm",
    titleAr: "نفس المهاجم رجع الفجر… فارتدّ هجومه خارج الجدار وكريم نايم في بيته!",
    titleEn: "Same 02:40 AM attacker bounces off sealed doors while Karim sleeps calmly.",
    narrativeAr:
      "محاولات الاختراق تصطدم بدرع الفايروول المغلق، حساب أحمد معزول، والباك أب معزول وسليم 30/30. ومع استكمال باقي التحصينات ترتفع الحصانة إلى 92% وينزل الخطر إلى 8% فقط بأرقام حقيقية.",
    narrativeEn:
      "Exploit packets bounce harmlessly off the armored firewall while isolated Veeam backups stay 100% intact. Resilience reaches 92% with 90% of risks remediated.",
    karimBubbleAr: "صحيت الصبح على شبكة هادية وصفر طوارئ.. كله تحت السيطرة ✓",
    karimBubbleEn: "Woke up to a calm network and zero alerts—everything is under control ✓",
    tarekBubbleAr: "الحصانة 92% وعالجنا 90% من المخاطر وجاهزين لأي تفتيش!",
    tarekBubbleEn: "Resilience is 92%, 90% of risks resolved, and ready for any audit!",
    activeRiskPct: 8,
    remediatedPct: 90,
    resiliencePct: 92,
    formulaNoteAr: "القياس النهائي: 72 نقطة خطر عولجت من أصل 80 (90% معالجة) ← الحصانة = 92%",
    formulaNoteEn: "Final score: 72 of 80 risk pts fixed (90% remediated) -> Resilience = 92%",
  },
];

export function StoryTheater({ lang = "ar" }: { lang?: Lang }) {
  const isAr = lang === "ar";
  const [sceneIdx, setSceneIdx] = useState(0);
  const [playing, setPlaying] = useState(true);
  const [progressTick, setProgressTick] = useState(0);
  const [sealedByUser, setSealedByUser] = useState(false);
  const [activeHazardId, setActiveHazardId] = useState<string>("fw");
  const containerRef = useRef<HTMLElement | null>(null);
  const [inViewport, setInViewport] = useState(false);

  const scene = SCENES[sceneIdx];
  const selectedHazard =
    STORY_HAZARDS.find((h) => h.id === activeHazardId) ?? STORY_HAZARDS[0];

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const obs = new IntersectionObserver(
      ([entry]) => {
        setInViewport(entry.isIntersecting);
      },
      { threshold: 0.25 }
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  useEffect(() => {
    if (!playing || !inViewport) return;
    if (sceneIdx === 4 && !sealedByUser) {
      const autoSeal = window.setTimeout(() => {
        setSealedByUser(true);
      }, 3600);
      return () => window.clearTimeout(autoSeal);
    }

    const stepMs = 100;
    const durationMs = 5400;
    const inc = (stepMs / durationMs) * 100;

    const timer = window.setInterval(() => {
      setProgressTick((prev) => {
        if (prev + inc >= 100) {
          setSceneIdx((s) => {
            if (s >= SCENES.length - 1) {
              setPlaying(false);
              return s;
            }
            return s + 1;
          });
          return 0;
        }
        return prev + inc;
      });
    }, stepMs);

    return () => window.clearInterval(timer);
  }, [playing, inViewport, sceneIdx, sealedByUser]);

  const selectScene = (idx: number) => {
    setSceneIdx(idx);
    setProgressTick(0);
    if (idx < 4) setSealedByUser(false);
    if (idx > 4) setSealedByUser(true);
  };

  const isBreachNight = scene.mood === "night_breach";
  const isShowRisks =
    scene.mood === "hidden_risks" ||
    scene.mood === "night_breach" ||
    scene.mood === "sensor_scan" ||
    (scene.mood === "passkey_seal" && !sealedByUser);
  const isSensorInstalled =
    scene.mood === "sensor_scan" ||
    scene.mood === "passkey_seal" ||
    scene.mood === "verified_calm";
  const isDoorsArmored =
    (scene.mood === "passkey_seal" && sealedByUser) ||
    scene.mood === "verified_calm";

  const liveRisk =
    scene.mood === "passkey_seal" && !sealedByUser ? 60 : scene.activeRiskPct;
  const liveRemediation =
    scene.mood === "passkey_seal" && !sealedByUser ? 25 : scene.remediatedPct;
  const liveResilience =
    scene.mood === "passkey_seal" && !sealedByUser ? 40 : scene.resiliencePct;

  const PrevIcon = isAr ? ChevronRight : ChevronLeft;
  const NextIcon = isAr ? ChevronLeft : ChevronRight;

  return (
    <section
      id="story-theater"
      ref={containerRef}
      className="py-14 sm:py-16 px-4 sm:px-6 lg:px-8 max-w-7xl mx-auto overflow-x-clip"
      aria-label={isAr ? "قصة شركة النيل للتجارة التفاعلية" : "Interactive Story Theater"}
    >
      {/* Section Framing Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
        <div className="max-w-3xl">
          <div className="inline-flex items-center gap-2 text-xs font-bold text-[var(--lapis-600)]">
            <Sparkles className="w-3.5 h-3.5 text-[var(--copper-500)]" />
            <span>
              {isAr
                ? "مسرح الحكاية التفاعلي • شخصيات ومبنى النيل للتجارة بالأرقام الحقيقية"
                : "Interactive Story Theater • Nile Trading HQ & Live Risk Math"}
            </span>
          </div>
          <h2 className="font-display text-2xl sm:text-4xl font-bold text-[var(--text-primary)] mt-2 text-balance">
            {isAr
              ? "شوف إزاي ثغرة منسية بتهدد شركة كاملة… وإزاي سَنَد بيقيسها ويقفلها ببصمتك."
              : "Watch how one forgotten gap threatens a company—and how Sanad measures & seals it."}
          </h2>
        </div>

        {/* Play / Pause & Restart Controls */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setPlaying((p) => !p)}
            className="inline-flex items-center gap-2 px-4 min-h-[44px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shadow-sm transition cursor-pointer"
          >
            {playing ? (
              <>
                <Pause className="w-3.5 h-3.5" />
                <span>{isAr ? "إيقاف مؤقت" : "Pause"}</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                <span>{isAr ? "تشغيل القصة المتحركة" : "Play Animated Story"}</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => {
              selectScene(0);
              setPlaying(true);
            }}
            aria-label={isAr ? "إعادة من المشهد الأول" : "Restart story from Scene 1"}
            className="inline-flex items-center justify-center w-11 h-11 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--lapis-600)] transition cursor-pointer"
            title={isAr ? "إعادة من المشهد الأول" : "Restart"}
          >
            <RotateCcw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* ================= MOBILE-NATIVE INTERACTIVE STORY CARD PLAYER (< 768px) ================= */}
      <div
        className="md:hidden rounded-3xl border-2 overflow-hidden shadow-xl transition-colors duration-500 text-white"
        style={{
          borderColor: isBreachNight ? "#C81E4A" : isDoorsArmored ? "#1A9E6F" : "#2A367A",
          background: isBreachNight
            ? "linear-gradient(155deg, #1E0B1A 0%, #10132B 60%, #0B0E22 100%)"
            : isDoorsArmored
            ? "linear-gradient(155deg, #0E2331 0%, #10193C 60%, #0C122C 100%)"
            : "linear-gradient(155deg, #151F52 0%, #0F1638 60%, #0B1028 100%)",
        }}
      >
        {/* Top Compact Mobile Chapter Bar + Progress Line */}
        <div className="px-4 py-3 bg-black/30 border-b border-white/10 space-y-2.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 font-bold text-white">
              <Clock className="w-3.5 h-3.5 text-[#E08256] shrink-0" />
              <span>{isAr ? scene.clockAr : scene.clockEn}</span>
            </span>
            <span className="font-mono-tech text-[11px] font-bold text-[#AEB6DC]">
              {isAr ? `مشهد ${scene.id} / ${SCENES.length}` : `Scene ${scene.id} / ${SCENES.length}`}
            </span>
          </div>

          {/* 6 Interactive Story Progress Segments */}
          <div className="grid grid-cols-6 gap-1.5" role="tablist" aria-label={isAr ? "مشاهد القصة" : "Story scenes"}>
            {SCENES.map((s, idx) => (
              <button
                key={s.id}
                type="button"
                aria-label={isAr ? s.shortTabAr : s.shortTabEn}
                onClick={() => {
                  selectScene(idx);
                  setPlaying(false);
                }}
                className="h-2 rounded-full bg-white/15 overflow-hidden cursor-pointer"
              >
                <span
                  className="block h-full rounded-full transition-all duration-150"
                  style={{
                    width: idx < sceneIdx ? "100%" : idx === sceneIdx ? `${playing ? Math.max(25, progressTick) : 100}%` : "0%",
                    backgroundColor: isBreachNight ? "#FF5C8A" : isDoorsArmored ? "#36D399" : "#E08256",
                  }}
                />
              </button>
            ))}
          </div>
        </div>

        {/* Mobile Story Stage Content */}
        <div className="p-4 space-y-4">
          {/* Live Risk vs Resilience Compact 3-Column Strip */}
          <div className="grid grid-cols-3 gap-2 text-center">
            <div className="rounded-xl bg-[#C81E4A]/22 border border-[#FF5C8A]/35 py-2 px-1.5">
              <div className="text-[10px] text-[#FFB3C6] font-bold">{isAr ? "الخطر" : "Risk"}</div>
              <div className="font-display text-lg font-extrabold tabular-nums text-[#FF85A6]">{liveRisk}%</div>
            </div>
            <div className="rounded-xl bg-[#1A9E6F]/22 border border-[#36D399]/35 py-2 px-1.5">
              <div className="text-[10px] text-[#86F5C8] font-bold">{isAr ? "عولج" : "Fixed"}</div>
              <div className="font-display text-lg font-extrabold tabular-nums text-[#5CE6B5]">{liveRemediation}%</div>
            </div>
            <div className="rounded-xl bg-[#3A55E0]/25 border border-[#8095FF]/40 py-2 px-1.5">
              <div className="text-[10px] text-[#D2DCFF] font-bold">{isAr ? "الحصانة" : "Score"}</div>
              <div className="font-display text-lg font-extrabold tabular-nums text-white">{liveResilience}%</div>
            </div>
          </div>

          {/* Scene Headline + Narrative */}
          <div className="space-y-2">
            <h3 className="font-display text-lg font-bold leading-snug text-white">
              {isAr ? scene.titleAr : scene.titleEn}
            </h3>
            <p className="text-xs text-[#D0D5EC] leading-relaxed">
              {isAr ? scene.narrativeAr : scene.narrativeEn}
            </p>
          </div>

          {/* Crisp Readable Dialogue Cards (Replaces microscopic SVG speech bubbles on phones!) */}
          <div className="grid grid-cols-1 gap-2">
            <div className="rounded-xl bg-white/[0.07] border border-white/12 px-3 py-2.5 text-xs">
              <span className="font-bold text-[#93A6FF] block mb-0.5">
                {isAr ? "طارق (المدير التنفيذي):" : "Tarek (CEO):"}
              </span>
              <span className="text-white/95">{isAr ? scene.tarekBubbleAr : scene.tarekBubbleEn}</span>
            </div>
            <div className="rounded-xl bg-white/[0.07] border border-white/12 px-3 py-2.5 text-xs">
              <span className="font-bold text-[#FFB494] block mb-0.5">
                {isAr ? "كريم (مهندس الـ IT):" : "Karim (IT Engineer):"}
              </span>
              <span className="text-white/95">{isAr ? scene.karimBubbleAr : scene.karimBubbleEn}</span>
            </div>
          </div>

          {/* Interactive 2x2 Tappable Hazard Chips + Selected Detail */}
          <div className="rounded-2xl bg-black/30 border border-white/12 p-3 space-y-2.5">
            <div className="text-[11px] font-bold text-[#AEB6DC]">
              {isAr ? "اضغط على أي ثغرة لمعرفة وزنها وإصلاحها:" : "Tap any exposure to inspect its weight & fix:"}
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              {STORY_HAZARDS.map((h) => {
                const selected = h.id === selectedHazard.id;
                return (
                  <button
                    key={h.id}
                    type="button"
                    onClick={() => setActiveHazardId(h.id)}
                    className={`min-h-[40px] px-2.5 py-1.5 rounded-xl text-[11px] font-bold flex items-center justify-between gap-1 cursor-pointer transition ${
                      selected
                        ? isDoorsArmored
                          ? "bg-[#1A9E6F] text-white"
                          : "bg-[#E08256] text-white"
                        : "bg-white/10 text-[#D0D5EC]"
                    }`}
                  >
                    <span className="truncate">
                      {h.id === "fw"
                        ? isAr ? "الفايروول" : "Firewall"
                        : h.id === "veeam"
                        ? isAr ? "الباك أب" : "Backups"
                        : h.id === "ahmed"
                        ? isAr ? "حساب مغادر" : "Stale AD"
                        : isAr ? "جهاز غريب" : "Rogue PC"}
                    </span>
                    <span className="font-mono-tech shrink-0">
                      {isDoorsArmored ? `+${h.riskWeight}%` : `-${h.riskWeight}%`}
                    </span>
                  </button>
                );
              })}
            </div>
            <div className="text-xs text-[#E3E7F7] leading-relaxed pt-1 border-t border-white/10">
              <div className="font-bold text-white mb-0.5">
                {isAr ? selectedHazard.titleAr : selectedHazard.titleEn}
              </div>
              {isDoorsArmored
                ? isAr ? selectedHazard.fixAr : selectedHazard.fixEn
                : isAr ? selectedHazard.detailAr : selectedHazard.detailEn}
            </div>
          </div>

          {/* Interactive Passkey Seal on Scene 5 */}
          {scene.mood === "passkey_seal" && (
            <div className="rounded-2xl bg-white/10 border border-[#E08256] p-3.5">
              {!sealedByUser ? (
                <button
                  type="button"
                  onClick={() => setSealedByUser(true)}
                  className="w-full min-h-[46px] px-4 rounded-xl bg-[#2440C9] text-white font-bold text-xs flex items-center justify-center gap-2 shadow-lg cursor-pointer"
                >
                  <Fingerprint className="w-4 h-4 text-[#FFB494] shrink-0" />
                  <span>{isAr ? "وقّع ببصمة كريم واقفل الـ 4 ثغرات" : "Sign Karim's Passkey & Seal 4 Gaps"}</span>
                </button>
              ) : (
                <div className="text-xs font-bold text-[#86F5C8] flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>{isAr ? "تم إغلاق الـ 4 ثغرات ✓" : "All 4 exposures sealed ✓"}</span>
                  </span>
                  <button type="button" onClick={() => selectScene(5)} className="underline text-white cursor-pointer">
                    {isAr ? "النتيجة ←" : "Result →"}
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Thumb-Zone Prev / Next Navigation */}
          <div className="grid grid-cols-2 gap-2 pt-2 border-t border-white/10">
            <button
              type="button"
              onClick={() => {
                selectScene(Math.max(0, sceneIdx - 1));
                setPlaying(false);
              }}
              disabled={sceneIdx === 0}
              className="inline-flex items-center justify-center gap-1.5 min-h-[44px] rounded-xl bg-white/10 disabled:opacity-35 text-xs font-bold cursor-pointer"
            >
              <PrevIcon className="w-4 h-4" />
              <span>{isAr ? "السابق" : "Previous"}</span>
            </button>
            {sceneIdx < SCENES.length - 1 ? (
              <button
                type="button"
                onClick={() => {
                  selectScene(sceneIdx + 1);
                  setPlaying(false);
                }}
                className="inline-flex items-center justify-center gap-1.5 min-h-[44px] rounded-xl bg-[#E08256] text-white text-xs font-bold cursor-pointer"
              >
                <span>{isAr ? "المشهد التالي" : "Next Scene"}</span>
                <NextIcon className="w-4 h-4" />
              </button>
            ) : (
              <Link
                href="/t/nile-trading/today"
                className="inline-flex items-center justify-center gap-1.5 min-h-[44px] rounded-xl bg-[#1A9E6F] text-white text-xs font-bold"
              >
                <span>{isAr ? "جرّب المنصة" : "Try Console"}</span>
              </Link>
            )}
          </div>
        </div>
      </div>

      {/* ================= TABLET & DESKTOP FRAMED CINEMA CONTAINER (md:block) ================= */}
      <div
        className="hidden md:block rounded-3xl border-2 overflow-hidden shadow-2xl transition-colors duration-700"
        style={{
          borderColor: isBreachNight
            ? "#C81E4A"
            : isDoorsArmored
            ? "#1A9E6F"
            : "#2A367A",
          background: isBreachNight
            ? "linear-gradient(155deg, #1E0B1A 0%, #10132B 55%, #0B0E22 100%)"
            : isDoorsArmored
            ? "linear-gradient(155deg, #0E2331 0%, #10193C 55%, #0C122C 100%)"
            : "linear-gradient(155deg, #151F52 0%, #0F1638 55%, #0B1028 100%)",
        }}
      >
        {/* Top 6-Chapter Interactive Scrubber Bar (Smooth Horizontal Rail on Tablet, 6-Col Grid on Desktop) */}
        <div className="bg-black/25 border-b border-white/10 px-4 lg:px-6 py-3.5">
          <div className="flex lg:grid lg:grid-cols-6 gap-2 overflow-x-auto lg:overflow-visible no-scrollbar">
            {SCENES.map((s, idx) => {
              const active = idx === sceneIdx;
              const done = idx < sceneIdx;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => {
                    selectScene(idx);
                    setPlaying(false);
                  }}
                  className={`relative overflow-hidden text-start px-3 py-2.5 min-h-[48px] min-w-[148px] lg:min-w-0 shrink-0 lg:shrink rounded-xl border text-xs font-bold transition cursor-pointer ${
                    active
                      ? "bg-white/14 border-[#E08256] text-white shadow-md"
                      : done
                      ? "bg-white/[0.06] border-white/15 text-[#D2D8F7]"
                      : "bg-white/[0.03] border-white/10 text-[#8F96BC] hover:text-white"
                  }`}
                >
                  <div className="truncate">{isAr ? s.shortTabAr : s.shortTabEn}</div>
                  <div className="text-[10px] font-mono-tech opacity-80 mt-0.5 truncate">
                    {isAr ? s.clockAr : s.clockEn}
                  </div>
                  {active && playing && (
                    <div
                      className="absolute bottom-0 start-0 h-1 bg-[#E08256] transition-all duration-100"
                      style={{ width: `${progressTick}%` }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Center Stage Grid */}
        <div className="p-5 lg:p-8 grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-7 items-center">
          {/* 2.5D ARCHITECTURAL CUTAWAY BUILDING + ILLUSTRATED CHARACTERS (7 COLS) */}
          <div className="lg:col-span-7 space-y-3">
            <div className="relative rounded-2xl border border-white/15 bg-[#0A0F26]/90 p-3 sm:p-4 shadow-inner overflow-hidden">
              {/* Top Clock & Live Status Strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-2 border-b border-white/10 text-xs">
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-white/10 text-white font-bold">
                  <Clock className="w-3.5 h-3.5 text-[#E08256]" />
                  <span>{isAr ? scene.clockAr : scene.clockEn}</span>
                </span>

                <span
                  className="px-3 py-1 rounded-full font-bold text-[11px]"
                  style={{
                    backgroundColor: isBreachNight
                      ? "rgba(200,30,74,0.28)"
                      : isDoorsArmored
                      ? "rgba(26,158,111,0.28)"
                      : "rgba(58,85,224,0.28)",
                    color: isBreachNight
                      ? "#FF9EB5"
                      : isDoorsArmored
                      ? "#86F5C8"
                      : "#D5DFFF",
                  }}
                >
                  {isBreachNight
                    ? isAr
                      ? "اختراق فدية نشط عبر البورت المفتوح!"
                      : "Active ransomware breach via open port!"
                    : isDoorsArmored
                    ? isAr
                      ? "الأقفال الثلاثة مفعّلة • الأبواب الأربعة مؤمّنة"
                      : "3 cryptographic locks active • All 4 doors sealed"
                    : isSensorInstalled
                    ? isAr
                      ? "سينسور سَنَد يمسح الطوابق ويقيس الأوزان"
                      : "Sanad SiteSensor scanning floors & weighing risks"
                    : isAr
                      ? "مبنى شركة النيل للتجارة (مقطع معماري حي)"
                      : "Nile Trading HQ (Live Architectural Cutaway)"}
                </span>
              </div>

              {/* ARCHITECTURAL CUTAWAY SVG — 100% BILINGUAL LABELS */}
              <svg
                viewBox="0 0 860 520"
                className="w-full h-auto select-none block"
                role="img"
                aria-label={
                  isAr
                    ? "مبنى شركة النيل للتجارة وشخصيات القصة"
                    : "Nile Trading HQ cutaway building and characters"
                }
              >
                <defs>
                  <linearGradient id="roomFloor3" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor={isBreachNight ? "#3A1228" : "#1F2B64"} />
                    <stop offset="100%" stopColor={isBreachNight ? "#1E0B18" : "#151D48"} />
                  </linearGradient>
                  <linearGradient id="roomFloor2" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor={isBreachNight ? "#411129" : "#1B265B"} />
                    <stop offset="100%" stopColor={isBreachNight ? "#1D0B17" : "#131A40"} />
                  </linearGradient>
                  <linearGradient id="roomFloor1" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor={isDoorsArmored ? "#103235" : "#16204E"} />
                    <stop offset="100%" stopColor="#0E1433" />
                  </linearGradient>
                  <linearGradient id="scanLaserGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#E08256" stopOpacity="0" />
                    <stop offset="50%" stopColor="#5B73F0" stopOpacity="0.45" />
                    <stop offset="100%" stopColor="#36D399" stopOpacity="0" />
                  </linearGradient>
                </defs>

                {isBreachNight || scene.mood === "verified_calm" ? (
                  <g>
                    <circle cx="72" cy="54" r="18" fill="#F6E5B8" opacity="0.88" />
                    <circle cx="80" cy="48" r="16" fill="#0A0F26" />
                    <circle cx="130" cy="36" r="1.8" fill="#FFF" opacity="0.6" />
                    <circle cx="165" cy="65" r="1.5" fill="#FFF" opacity="0.5" />
                  </g>
                ) : (
                  <g>
                    <circle cx="74" cy="54" r="22" fill="#E08256" opacity="0.25" />
                    <circle cx="74" cy="54" r="13" fill="#FFB48A" opacity="0.85" />
                  </g>
                )}

                <rect x="20" y="492" width="820" height="14" rx="6" fill="#1F295C" />
                <path d="M195,46 L815,46 L828,66 L182,66 Z" fill="#28367A" stroke="#6D83F2" strokeWidth="1.5" />
                <rect x="415" y="22" width="185" height="26" rx="8" fill="#2440C9" stroke="#93A6FF" strokeWidth="1.4" />
                <text x="507" y="39" textAnchor="middle" fill="#FFFFFF" fontSize="12" fontWeight="700">
                  {isAr ? "شركة النيل للتجارة • HQ" : "Nile Trading • HQ"}
                </text>

                <rect
                  x="192"
                  y="66"
                  width="626"
                  height="426"
                  rx="6"
                  fill="#101637"
                  stroke={isDoorsArmored ? "#36D399" : isBreachNight ? "#FF4D79" : "#4E63CC"}
                  strokeWidth="3"
                />

                {isDoorsArmored && (
                  <rect
                    x="184"
                    y="58"
                    width="642"
                    height="440"
                    rx="12"
                    fill="none"
                    stroke="#36D399"
                    strokeWidth="2.5"
                    strokeDasharray="10 6"
                    className="animate-packet-flow"
                  />
                )}

                <rect x="768" y="74" width="38" height="410" fill="#0B1028" stroke="#2D3A7E" />
                <line
                  x1="787"
                  y1="455"
                  x2="787"
                  y2="115"
                  stroke={isBreachNight ? "#FF3B6B" : isDoorsArmored ? "#36D399" : "#5B73F0"}
                  strokeWidth="3.5"
                  strokeDasharray="7 5"
                  className="animate-packet-flow"
                />

                {/* FLOOR 3: EXECUTIVE OFFICE */}
                <rect x="202" y="74" width="558" height="128" rx="4" fill="url(#roomFloor3)" stroke="#32418C" />
                <rect x="630" y="82" width="122" height="22" rx="6" fill="#0D1333" opacity="0.85" />
                <text x="691" y="97" textAnchor="middle" fill="#B9C3F5" fontSize="10.5" fontWeight="700">
                  {isAr ? "الطابق ٣ • الإدارة" : "Floor 3 • Executive"}
                </text>

                <rect x="220" y="88" width="128" height="68" rx="6" fill="#121A42" stroke="#3F51A8" />
                <line x1="284" y1="88" x2="284" y2="156" stroke="#3F51A8" />
                <rect
                  x="372"
                  y="88"
                  width="124"
                  height="62"
                  rx="7"
                  fill={isBreachNight ? "#4A0E25" : isDoorsArmored ? "#0F3B33" : "#15235E"}
                  stroke={isBreachNight ? "#FF5C8A" : isDoorsArmored ? "#36D399" : "#6E85FF"}
                  strokeWidth="1.8"
                />
                <text x="434" y="112" textAnchor="middle" fill="#FFFFFF" fontSize="10.5" fontWeight="700">
                  {isBreachNight
                    ? "RANSOMWARE!"
                    : isDoorsArmored
                    ? isAr
                      ? `الحصانة ${liveResilience}% ✓`
                      : `Resilience ${liveResilience}% ✓`
                    : isSensorInstalled
                    ? isAr
                      ? `الخطر ${liveRisk}%`
                      : `Risk ${liveRisk}%`
                    : isAr
                      ? "تقارير الشركة"
                      : "Company KPIs"}
                </text>
                <polyline
                  fill="none"
                  stroke={isBreachNight ? "#FF5C8A" : "#36D399"}
                  strokeWidth="2.5"
                  points={
                    isBreachNight
                      ? "388,125 415,128 442,140 476,142"
                      : "388,138 415,132 442,125 476,118"
                  }
                />

                {/* TAREK (CEO) */}
                <g className="animate-float-gentle">
                  <rect x="556" y="132" width="32" height="44" rx="7" fill="#2A356B" />
                  <path d="M548,186 C548,162 596,162 596,186 Z" fill="#1E3A8A" stroke="#93C5FD" strokeWidth="1.2" />
                  <polygon points="572,165 568,182 572,186 576,182" fill="#E08256" />
                  <circle cx="572" cy="147" r="14" fill="#F4C7A5" />
                  <path d="M558,144 C558,131 586,131 586,144 C582,138 564,138 558,144 Z" fill="#232738" />
                  <circle cx="567" cy="147" r="1.6" fill="#141726" />
                  <circle cx="577" cy="147" r="1.6" fill="#141726" />
                  {isBreachNight ? (
                    <circle cx="572" cy="154" r="3" fill="#991B1B" />
                  ) : isDoorsArmored ? (
                    <path d="M567,153 Q572,158 577,153" fill="none" stroke="#141726" strokeWidth="1.8" strokeLinecap="round" />
                  ) : (
                    <line x1="568" y1="154" x2="576" y2="154" stroke="#141726" strokeWidth="1.6" />
                  )}
                </g>
                <rect x="515" y="176" width="118" height="22" rx="4" fill="#5C3D2E" stroke="#8C624C" />
                <polygon points="535,176 542,160 568,160 562,176" fill="#93A6FF" />
                <text x="574" y="191" textAnchor="middle" fill="#FFE6D5" fontSize="9.5" fontWeight="700">
                  {isAr ? "طارق (المدير التنفيذي)" : "Tarek (CEO)"}
                </text>

                <g>
                  <rect x="210" y="162" width="298" height="32" rx="10" fill="#FFFFFF" opacity="0.96" />
                  <text x="359" y="182" textAnchor="middle" fill="#141726" fontSize="9.5" fontWeight="700">
                    {isAr
                      ? `طارق: «${scene.tarekBubbleAr}»`
                      : `Tarek: "${scene.tarekBubbleEn}"`}
                  </text>
                </g>

                {/* FLOOR 2: FINANCE & STAFF */}
                <rect x="202" y="212" width="558" height="132" rx="4" fill="url(#roomFloor2)" stroke="#32418C" />
                <rect x="606" y="220" width="146" height="22" rx="6" fill="#0D1333" opacity="0.85" />
                <text x="679" y="235" textAnchor="middle" fill="#B9C3F5" fontSize="10.5" fontWeight="700">
                  {isAr ? "الطابق ٢ • الحسابات والموظفين" : "Floor 2 • Finance & Staff"}
                </text>

                {/* AHMED'S STALE DESK */}
                <g onClick={() => setActiveHazardId("ahmed")} className="cursor-pointer">
                  <rect x="234" y="282" width="26" height="36" rx="5" fill="#1E2547" stroke="#53619E" strokeDasharray="3 2" />
                  <rect x="220" y="314" width="128" height="22" rx="4" fill="#3B4266" />
                  <rect
                    x="252"
                    y="274"
                    width="64"
                    height="38"
                    rx="5"
                    fill={isDoorsArmored ? "#0F3D33" : "#4D1028"}
                    stroke={isDoorsArmored ? "#36D399" : "#FF4D79"}
                    strokeWidth="2.2"
                  />
                  <text x="284" y="291" textAnchor="middle" fill="#FFFFFF" fontSize="9.5" fontWeight="700">
                    {isDoorsArmored ? (isAr ? "مُعطّل ✓" : "Disabled ✓") : "a.samir"}
                  </text>
                  <text x="284" y="304" textAnchor="middle" fill={isDoorsArmored ? "#86F5C8" : "#FFB3C6"} fontSize="8.5" fontWeight="700">
                    {isDoorsArmored ? "Quarantined" : isAr ? "مفتوح 92 يوم!" : "Open 92 days!"}
                  </text>
                  <text x="284" y="329" textAnchor="middle" fill="#D5DFFF" fontSize="9" fontWeight="700">
                    {isAr ? "مكتب أحمد سمير (مشى)" : "Ahmed's Desk (Left)"}
                  </text>

                  {isShowRisks && (
                    <g>
                      <circle cx="238" cy="264" r="18" fill="#C81E4A" opacity="0.32" className="animate-rogue-pulse" />
                      <rect x="212" y="251" width="58" height="22" rx="11" fill="#C81E4A" stroke="#FFF" strokeWidth="1.3" />
                      <text x="241" y="266" textAnchor="middle" fill="#FFF" fontSize="10" fontWeight="700">
                        {isAr ? "−9% خطر" : "-9% Risk"}
                      </text>
                    </g>
                  )}
                </g>

                {/* SWITCH + ROGUE LAPTOP */}
                <g onClick={() => setActiveHazardId("rogue")} className="cursor-pointer">
                  <rect x="392" y="232" width="92" height="24" rx="4" fill="#0F173D" stroke="#6E85FF" />
                  <circle cx="404" cy="244" r="3" fill="#36D399" className="animate-led-blink" />
                  <circle cx="414" cy="244" r="3" fill={isDoorsArmored ? "#36D399" : "#FF4D79"} className="animate-led-blink" />
                  <text x="450" y="248" textAnchor="middle" fill="#D5DFFF" fontSize="9" fontWeight="700">
                    SW-02 Gi0/14
                  </text>
                  <path
                    d="M414,256 L414,296"
                    stroke={isDoorsArmored ? "#36D399" : "#FF5C8A"}
                    strokeWidth="2.2"
                    strokeDasharray="4 3"
                    className="animate-packet-flow"
                  />
                  <polygon
                    points="386,314 394,292 442,292 436,314"
                    fill={isDoorsArmored ? "#143D37" : "#3A1326"}
                    stroke={isDoorsArmored ? "#36D399" : "#E4572E"}
                    strokeWidth="2"
                  />
                  <rect x="374" y="314" width="84" height="20" rx="4" fill="#2A3052" />
                  <text x="416" y="328" textAnchor="middle" fill="#FFB494" fontSize="8.5" fontWeight="700">
                    {isDoorsArmored ? (isAr ? "تم العزل ✓" : "Isolated ✓") : isAr ? "جهاز غريب .15" : "Rogue PC .15"}
                  </text>

                  {isShowRisks && (
                    <g>
                      <rect x="442" y="274" width="60" height="22" rx="11" fill="#E4572E" stroke="#FFF" strokeWidth="1.3" />
                      <text x="472" y="289" textAnchor="middle" fill="#FFF" fontSize="10" fontWeight="700">
                        {isAr ? "−8% خطر" : "-8% Risk"}
                      </text>
                    </g>
                  )}
                </g>

                {/* MONA (FINANCE & 2ND APPROVER) */}
                <g className="animate-float-gentle">
                  <path d="M566,316 C566,294 610,294 610,316 Z" fill="#0F766E" stroke="#5EEAD4" strokeWidth="1.2" />
                  <circle cx="588" cy="279" r="15" fill="#1E3A8A" />
                  <circle cx="588" cy="280" r="11.5" fill="#F5CBA7" />
                  <circle cx="584" cy="279" r="3.2" fill="none" stroke="#141726" strokeWidth="1.2" />
                  <circle cx="592" cy="279" r="3.2" fill="none" stroke="#141726" strokeWidth="1.2" />
                  <path d="M585,286 Q588,289 591,286" fill="none" stroke="#141726" strokeWidth="1.4" />
                </g>
                <rect x="526" y="314" width="136" height="22" rx="4" fill="#463659" />
                <rect x="542" y="290" width="44" height="24" rx="4" fill="#2440C9" stroke="#93A6FF" />
                <text x="594" y="329" textAnchor="middle" fill="#E9D8FD" fontSize="9" fontWeight="700">
                  {isAr ? "منى (الحسابات • الموافق ٢)" : "Mona (Finance • 2nd Approver)"}
                </text>

                {/* FLOOR 1: SERVER ROOM */}
                <rect x="202" y="352" width="558" height="132" rx="4" fill="url(#roomFloor1)" stroke="#32418C" />
                <rect x="594" y="360" width="158" height="22" rx="6" fill="#0D1333" opacity="0.85" />
                <text x="673" y="375" textAnchor="middle" fill="#B9C3F5" fontSize="10.5" fontWeight="700">
                  {isAr ? "الطابق ١ • السيرفرات وغرفة كريم" : "Floor 1 • Servers & IT Room"}
                </text>

                {/* OUTSIDE ATTACKER */}
                {(isShowRisks || scene.mood === "verified_calm") && (
                  <g>
                    <path
                      d="M52,476 C52,442 108,442 108,476 Z"
                      fill={isDoorsArmored ? "#1F2937" : "#4C0519"}
                      stroke={isDoorsArmored ? "#6B7280" : "#FB7185"}
                      strokeWidth="1.5"
                    />
                    <path
                      d="M62,444 C62,418 98,418 98,444 L92,452 L68,452 Z"
                      fill="#111827"
                      stroke={isDoorsArmored ? "#6B7280" : "#F43F5E"}
                      strokeWidth="1.5"
                    />
                    <line x1="71" y1="437" x2="77" y2="437" stroke="#FF3B6B" strokeWidth="2.2" />
                    <line x1="83" y1="437" x2="89" y2="437" stroke="#FF3B6B" strokeWidth="2.2" />
                    <polygon points="88,468 96,450 128,450 120,468" fill="#E11D48" />
                    <text x="84" y="488" textAnchor="middle" fill="#FDA4AF" fontSize="9.5" fontWeight="700">
                      {isDoorsArmored
                        ? isAr
                          ? "تم صد المخترق ✗"
                          : "Attacker Blocked ✗"
                        : isAr
                          ? "مهاجم خارجي"
                          : "External Attacker"}
                    </text>

                    {isDoorsArmored ? (
                      <g>
                        <path
                          d="M126,455 L184,424 L154,394"
                          fill="none"
                          stroke="#36D399"
                          strokeWidth="3"
                          strokeDasharray="6 4"
                          className="animate-packet-flow"
                        />
                        <circle cx="186" cy="424" r="9" fill="#1A9E6F" stroke="#FFF" strokeWidth="2" />
                      </g>
                    ) : (
                      <path
                        d={isBreachNight ? "M126,455 L220,424 L485,424 L787,424" : "M126,455 L208,424"}
                        fill="none"
                        stroke="#FF3B6B"
                        strokeWidth={isBreachNight ? "3.8" : "2.4"}
                        strokeDasharray="7 5"
                        className="animate-packet-flow"
                      />
                    )}
                  </g>
                )}

                {/* FIREWALL GATEWAY */}
                <g onClick={() => setActiveHazardId("fw")} className="cursor-pointer">
                  <rect
                    x="212"
                    y="394"
                    width="88"
                    height="68"
                    rx="8"
                    fill={isDoorsArmored ? "#0F3D33" : "#4A1026"}
                    stroke={isDoorsArmored ? "#36D399" : "#FF4D79"}
                    strokeWidth="2.2"
                  />
                  <text x="256" y="415" textAnchor="middle" fill="#FFF" fontSize="10" fontWeight="700">
                    {isAr ? "الفايروول" : "Firewall"}
                  </text>
                  <text x="256" y="431" textAnchor="middle" fill={isDoorsArmored ? "#86F5C8" : "#FFB3C6"} fontSize="9" fontWeight="700">
                    {isDoorsArmored ? (isAr ? "RDP مغلق ✓" : "RDP Closed ✓") : "Any-Any + 3389"}
                  </text>
                  <text x="256" y="448" textAnchor="middle" fill="#CBD5E1" fontSize="8.5">
                    {isDoorsArmored ? (isAr ? "مدرّع بالخزنة" : "Vault Armored") : isAr ? "باب مفتوح!" : "Open Door!"}
                  </text>

                  {isShowRisks && (
                    <g>
                      <rect x="221" y="370" width="68" height="22" rx="11" fill="#C81E4A" stroke="#FFF" strokeWidth="1.3" />
                      <text x="255" y="385" textAnchor="middle" fill="#FFF" fontSize="10" fontWeight="700">
                        {isAr ? "−12% خطر" : "-12% Risk"}
                      </text>
                    </g>
                  )}
                </g>

                {/* ACTIVE DIRECTORY RACK */}
                <g>
                  <rect x="316" y="382" width="74" height="80" rx="6" fill="#172358" stroke="#6E85FF" strokeWidth="1.6" />
                  {[394, 408, 422].map((ry, i) => (
                    <g key={ry}>
                      <rect x="324" y={ry} width="58" height="9" rx="2" fill="#0D1438" />
                      <circle
                        cx="331"
                        cy={ry + 4.5}
                        r="2.2"
                        fill="#36D399"
                        className="animate-led-blink"
                        style={{ animationDelay: `${i * 0.35}s` }}
                      />
                    </g>
                  ))}
                  <text x="353" y="447" textAnchor="middle" fill="#FFF" fontSize="9.5" fontWeight="700">
                    AD • 1,240
                  </text>
                  <text x="353" y="458" textAnchor="middle" fill="#A5B4FC" fontSize="8">
                    Windows Server
                  </text>
                </g>

                {/* SANAD SITESENSOR MODULE */}
                {isSensorInstalled && (
                  <g>
                    <rect x="402" y="394" width="68" height="68" rx="12" fill="#2440C9" stroke="#E08256" strokeWidth="2.5" />
                    <circle cx="436" cy="416" r="8" fill="#E08256" className="animate-led-blink" />
                    <text x="436" y="439" textAnchor="middle" fill="#FFFFFF" fontSize="10" fontWeight="700">
                      {isAr ? "سينسور سَنَد" : "SiteSensor"}
                    </text>
                    <text x="436" y="453" textAnchor="middle" fill="#FFD6C2" fontSize="8.5" fontWeight="700">
                      {isAr ? "gMSA • 33 فحص" : "gMSA • 33 Rules"}
                    </text>
                  </g>
                )}

                {/* VEEAM BACKUP VAULT */}
                <g onClick={() => setActiveHazardId("veeam")} className="cursor-pointer">
                  <rect
                    x="482"
                    y="394"
                    width="84"
                    height="68"
                    rx="8"
                    fill={isDoorsArmored ? "#0F3D33" : "#452A0F"}
                    stroke={isDoorsArmored ? "#36D399" : "#F59E0B"}
                    strokeWidth="2"
                  />
                  <text x="524" y="416" textAnchor="middle" fill="#FFF" fontSize="10" fontWeight="700">
                    {isAr ? "خزنة الباك أب" : "Backup Vault"}
                  </text>
                  <text x="524" y="432" textAnchor="middle" fill={isDoorsArmored ? "#86F5C8" : "#FDE68A"} fontSize="9" fontWeight="700">
                    {isDoorsArmored ? (isAr ? "معزول 30/30 ✓" : "Isolated 30/30 ✓") : isAr ? "متوقف 5 أيام!" : "Stale 5 days!"}
                  </text>
                  <text x="524" y="448" textAnchor="middle" fill="#CBD5E1" fontSize="8.5">
                    Veeam Server
                  </text>

                  {isShowRisks && (
                    <g>
                      <rect x="490" y="370" width="68" height="22" rx="11" fill="#D97706" stroke="#FFF" strokeWidth="1.3" />
                      <text x="524" y="385" textAnchor="middle" fill="#FFF" fontSize="10" fontWeight="700">
                        {isAr ? "−11% خطر" : "-11% Risk"}
                      </text>
                    </g>
                  )}
                </g>

                {/* KARIM (IT ENGINEER) */}
                <g className="animate-float-gentle">
                  <path
                    d="M642,456 C642,430 694,430 694,456 Z"
                    fill={isDoorsArmored ? "#1A9E6F" : "#2440C9"}
                    stroke="#FFFFFF"
                    strokeWidth="1.2"
                  />
                  <circle cx="668" cy="413" r="14.5" fill="#F3C6A5" />
                  <path d="M653,410 C654,395 682,395 683,410 C677,403 659,403 653,410 Z" fill="#1B1F30" />
                  <path d="M653,412 C653,394 683,394 683,412" fill="none" stroke="#E08256" strokeWidth="2.4" />
                  <rect x="650" y="409" width="5" height="9" rx="2" fill="#E08256" />
                  <rect x="659" y="410" width="7" height="5" rx="1.5" fill="none" stroke="#141726" strokeWidth="1.3" />
                  <rect x="670" y="410" width="7" height="5" rx="1.5" fill="none" stroke="#141726" strokeWidth="1.3" />
                  <line x1="666" y1="412" x2="670" y2="412" stroke="#141726" strokeWidth="1.2" />
                  {isBreachNight ? (
                    <circle cx="668" cy="421" r="2.8" fill="#991B1B" />
                  ) : isDoorsArmored || isSensorInstalled ? (
                    <path d="M663,420 Q668,425 673,420" fill="none" stroke="#141726" strokeWidth="1.8" strokeLinecap="round" />
                  ) : (
                    <path d="M664,422 Q668,419 672,422" fill="none" stroke="#141726" strokeWidth="1.6" />
                  )}
                </g>

                <rect x="588" y="454" width="154" height="22" rx="4" fill="#3B436B" stroke="#6E85FF" />
                <rect x="598" y="432" width="40" height="22" rx="3" fill="#1E329E" stroke="#93A6FF" />
                <rect x="718" y="442" width="11" height="12" rx="2" fill="#E08256" />
                <path d="M721,439 Q723,434 721,430" fill="none" stroke="#FFFFFF" strokeWidth="1.3" className="animate-steam-rise" />
                <path d="M726,439 Q728,434 726,430" fill="none" stroke="#FFFFFF" strokeWidth="1.3" className="animate-steam-rise" />
                <text x="665" y="469" textAnchor="middle" fill="#FFFFFF" fontSize="9.5" fontWeight="700">
                  {isAr ? "كريم (مهندس الـ IT)" : "Karim (IT Engineer)"}
                </text>

                {scene.mood === "sensor_scan" && (
                  <rect x="202" y="74" width="558" height="36" fill="url(#scanLaserGrad)" className="animate-scan-beam" />
                )}
              </svg>

              {/* Karim's Live Dialogue Strip */}
              <div className="mt-2 rounded-xl bg-white/10 border border-white/15 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-white">
                <span className="font-bold">
                  {isAr
                    ? `كريم (مهندس الشبكة): «${scene.karimBubbleAr}»`
                    : `Karim (IT Engineer): "${scene.karimBubbleEn}"`}
                </span>
                <span className="text-[11px] text-[#FFB494] font-semibold">
                  {isAr
                    ? "اضغط على أي شارة خطر داخل المبنى لفحص وزنها"
                    : "Click any hazard inside the building to inspect its weight"}
                </span>
              </div>
            </div>

            {/* Interactive Hazard Inspector */}
            <div className="rounded-2xl bg-white/[0.06] border border-white/12 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-white">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className="px-2.5 py-0.5 rounded-full font-mono-tech font-bold"
                    style={{
                      backgroundColor: isDoorsArmored ? "rgba(26,158,111,0.3)" : "rgba(200,30,74,0.35)",
                      color: isDoorsArmored ? "#86F5C8" : "#FFB3C6",
                    }}
                  >
                    {isDoorsArmored
                      ? isAr
                        ? `تم استرداد +${selectedHazard.riskWeight}% حصانة ✓`
                        : `Recovered +${selectedHazard.riskWeight}% resilience ✓`
                      : isAr
                        ? `وزن الخطر في المعادلة: −${selectedHazard.riskWeight}%`
                        : `Risk weight in formula: -${selectedHazard.riskWeight}%`}
                  </span>
                  <span className="text-[#B9BDD4]">
                    {isAr ? selectedHazard.floorAr : selectedHazard.floorEn}
                  </span>
                </div>
                <div className="font-bold text-sm">
                  {isAr ? selectedHazard.titleAr : selectedHazard.titleEn}
                </div>
                <p className="text-[#C7CBE2]">
                  {isDoorsArmored
                    ? isAr
                      ? selectedHazard.fixAr
                      : selectedHazard.fixEn
                    : isAr
                      ? selectedHazard.detailAr
                      : selectedHazard.detailEn}
                </p>
              </div>

              <div className="flex sm:flex-col gap-1.5 shrink-0">
                {STORY_HAZARDS.map((h) => (
                  <button
                    key={h.id}
                    type="button"
                    onClick={() => setActiveHazardId(h.id)}
                    className={`px-3 min-h-[34px] rounded-lg font-mono-tech text-[11px] font-bold cursor-pointer transition ${
                      h.id === selectedHazard.id
                        ? "bg-[#E08256] text-white"
                        : "bg-white/10 text-[#C7CBE2] hover:bg-white/20"
                    }`}
                  >
                    -{h.riskWeight}%
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* RIGHT COLUMN: STORY NARRATIVE + LIVE MATHEMATICAL HUD (5 COLS) */}
          <div className="lg:col-span-5 space-y-5 text-white">
            <div className="rounded-2xl bg-black/30 border border-white/15 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#C7CBE2]">
                <span className="font-bold flex items-center gap-1.5">
                  <Calculator className="w-3.5 h-3.5 text-[#E08256]" />
                  <span>
                    {isAr ? "قياس سَنَد الحي (٣٣ فحص = ١٠٠ نقطة)" : "Live Sanad Math (33 checks = 100 pts)"}
                  </span>
                </span>
                <span className="font-mono-tech">
                  {isAr ? "100% − خطر = حصانة" : "100% - Risk = Score"}
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2.5 text-center">
                <div className="rounded-xl bg-[#C81E4A]/20 border border-[#FF5C8A]/35 p-2.5">
                  <div className="text-[10px] text-[#FFB3C6] font-bold">
                    {isAr ? "نسبة الخطر" : "Active Risk"}
                  </div>
                  <div className="font-display text-2xl font-bold tabular-nums text-[#FF85A6] mt-0.5">
                    {liveRisk}%
                  </div>
                </div>

                <div className="rounded-xl bg-[#1A9E6F]/20 border border-[#36D399]/35 p-2.5">
                  <div className="text-[10px] text-[#86F5C8] font-bold">
                    {isAr ? "تم علاجه" : "Remediated"}
                  </div>
                  <div className="font-display text-2xl font-bold tabular-nums text-[#5CE6B5] mt-0.5">
                    {liveRemediation}%
                  </div>
                </div>

                <div className="rounded-xl bg-[#3A55E0]/25 border border-[#8095FF]/40 p-2.5">
                  <div className="text-[10px] text-[#D2DCFF] font-bold">
                    {isAr ? "الحصانة" : "Resilience"}
                  </div>
                  <div className="font-display text-2xl font-bold tabular-nums text-white mt-0.5">
                    {liveResilience}%
                  </div>
                </div>
              </div>

              <div className="text-[11px] text-[#D5DFFF] bg-white/[0.05] rounded-lg px-3 py-2 font-medium">
                {isAr ? scene.formulaNoteAr : scene.formulaNoteEn}
              </div>
            </div>

            <div className="space-y-3">
              <h3 className="font-display text-xl sm:text-3xl font-bold leading-snug">
                {isAr ? scene.titleAr : scene.titleEn}
              </h3>
              <p className="text-sm text-[#D0D5EC] leading-relaxed">
                {isAr ? scene.narrativeAr : scene.narrativeEn}
              </p>
            </div>

            {scene.mood === "passkey_seal" && (
              <div className="rounded-2xl bg-white/10 border-2 border-[#E08256] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-bold">
                    {isAr
                      ? "بطاقة الأقفال الثلاثة — إغلاق الأبواب الأربعة (−40% خطر)"
                      : "3-Lock Card — Seal All 4 Doors (-40% Risk)"}
                  </span>
                  <span className="font-mono-tech text-[#FFB494]">WebAuthn</span>
                </div>

                {!sealedByUser ? (
                  <button
                    type="button"
                    onClick={() => setSealedByUser(true)}
                    className="w-full min-h-[48px] py-3 px-4 rounded-xl bg-[#2440C9] hover:bg-[#3A55E0] text-white font-bold text-xs sm:text-sm flex items-center justify-center gap-2.5 shadow-lg cursor-pointer transition active:scale-[0.99]"
                  >
                    <Fingerprint className="w-5 h-5 text-[#FFB494] shrink-0" />
                    <span>
                      {isAr
                        ? "اضغط هنا لتوقيع بصمة كريم وقفل الـ ٤ ثغرات فوراً"
                        : "Click to sign Karim's Passkey & seal all 4 gaps"}
                    </span>
                  </button>
                ) : (
                  <div className="animate-stamp-pop p-3 rounded-xl bg-[#1A9E6F]/30 border border-[#36D399] text-[#86F5C8] text-xs font-bold flex flex-wrap items-center justify-between gap-2">
                    <span className="flex items-center gap-2">
                      <CheckCircle2 className="w-5 h-5 shrink-0" />
                      <span>
                        {isAr
                          ? "نزل الخطر من 60% إلى 20% وارتفعت المعالجة إلى 75% ✓"
                          : "Risk dropped 60% -> 20% and remediation hit 75% ✓"}
                      </span>
                    </span>
                    <button
                      type="button"
                      onClick={() => selectScene(5)}
                      className="underline text-white cursor-pointer shrink-0"
                    >
                      {isAr ? "المشهد الأخير ←" : "Final Scene ->"}
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Navigation Buttons */}
            <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-white/10">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    selectScene(Math.max(0, sceneIdx - 1));
                    setPlaying(false);
                  }}
                  disabled={sceneIdx === 0}
                  className="inline-flex items-center gap-1 px-3.5 min-h-[40px] rounded-xl bg-white/10 hover:bg-white/20 disabled:opacity-35 text-xs font-bold cursor-pointer"
                >
                  <PrevIcon className="w-4 h-4" />
                  <span>{isAr ? "السابق" : "Previous"}</span>
                </button>

                {sceneIdx < SCENES.length - 1 ? (
                  <button
                    type="button"
                    onClick={() => {
                      selectScene(sceneIdx + 1);
                      setPlaying(false);
                    }}
                    className="inline-flex items-center gap-1.5 px-4 min-h-[40px] rounded-xl bg-[#E08256] hover:bg-[#C2643A] text-white text-xs font-bold shadow-md cursor-pointer"
                  >
                    <span>{isAr ? "المشهد التالي" : "Next Scene"}</span>
                    <NextIcon className="w-4 h-4" />
                  </button>
                ) : (
                  <Link
                    href="/t/nile-trading/today"
                    className="inline-flex items-center gap-1.5 px-4 min-h-[40px] rounded-xl bg-[#1A9E6F] hover:opacity-95 text-white text-xs font-bold shadow-md"
                  >
                    <span>
                      {isAr ? "جرّب لوحة النيل للتجارة بنفسك" : "Explore Nile Trading Console"}
                    </span>
                  </Link>
                )}
              </div>

              <span className="font-mono-tech text-xs text-[#B9BDD4]">
                {isAr ? `مشهد ${scene.id} من ${SCENES.length}` : `Scene ${scene.id} of ${SCENES.length}`}
              </span>
            </div>
          </div>
        </div>

        {/* Bottom Architectural Guarantees Footer */}
        <div className="bg-black/25 border-t border-white/10 px-4 sm:px-6 py-3.5 grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-[11px] text-[#C7CBE2]">
          <div className="flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-[#E08256] shrink-0" />
            <span>{isAr ? "بدون مشاركة كلمات السر الرئيسية" : "No master passwords shared"}</span>
          </div>
          <div className="flex items-center gap-2">
            <Calculator className="w-3.5 h-3.5 text-[#86F5C8] shrink-0" />
            <span>{isAr ? "نسب حقيقية من أوزان ٣٣ قاعدة فحص" : "Real metrics across 33 weighted rules"}</span>
          </div>
          <div className="flex items-center gap-2">
            <Fingerprint className="w-3.5 h-3.5 text-[#8095FF] shrink-0" />
            <span>{isAr ? "٣ أقفال تشفيرية ببصمة WebAuthn" : "3 cryptographic WebAuthn Passkey locks"}</span>
          </div>
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-3.5 h-3.5 text-[#36D399] shrink-0" />
            <span>{isAr ? "استرجاع فوري Rollback من الخزنة" : "1-click Vault Rollback protection"}</span>
          </div>
        </div>
      </div>
    </section>
  );
}
