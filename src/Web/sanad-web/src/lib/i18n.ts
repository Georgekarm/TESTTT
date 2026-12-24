import type { Lang } from "./sanad-store";

export function t(lang: Lang, ar: string, en: string): string {
  return lang === "ar" ? ar : en;
}

export function toLatinDigits(input: string): string {
  return input
    .replace(/[\u0660-\u0669]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[\u06F0-\u06F9]/g, (d) => String(d.charCodeAt(0) - 0x06f0));
}

export function localizeSite(lang: Lang, site: string): string {
  if (lang === "ar") return site;
  const trimmed = site.trim();
  switch (trimmed) {
    case "كل الفروع":
      return "All Branches";
    case "القاهرة":
    case "فرع القاهرة":
    case "المقر الرئيسي — القاهرة":
    case "المقر الرئيسي - القاهرة":
      return "Cairo HQ";
    case "الإسكندرية":
    case "فرع الإسكندرية":
      return "Alexandria Branch";
    case "فرع المعادي الجديد":
    case "فرع المعادي":
      return "Maadi Branch";
    default:
      return localizeText(lang, trimmed);
  }
}

export function localizePersonName(lang: Lang, name: string): string {
  if (lang === "ar") return name;
  return name
    .replaceAll("كريم عادل (بصمة WebAuthn)", "Karim Adel (WebAuthn Passkey)")
    .replaceAll("كريم عادل", "Karim Adel")
    .replaceAll("منى الشاذلي", "Mona El-Shazly")
    .replaceAll("أحمد سمير", "Ahmed Samir")
    .replaceAll("مصطفى حسن", "Mostafa Hassan")
    .replaceAll("سلمى نبيل", "Salma Nabil")
    .replaceAll("طارق المنصوري", "Tarek El-Mansoury")
    .replaceAll("مسؤول النظام", "System Administrator")
    .replaceAll("الموافق الثاني (Four-Eyes)", "Second Approver (Four-Eyes)")
    .replaceAll("تغيير مباشر من السيرفر", "Direct Server Change")
    .replaceAll("فرع القاهرة", "Cairo HQ")
    .replaceAll("فرع الإسكندرية", "Alexandria Branch");
}

export function localizeRelativeTime(lang: Lang, time: string): string {
  if (lang === "ar") return time;
  return toLatinDigits(time)
    .replaceAll("الآن", "Just now")
    .replaceAll("اليوم •", "Today •")
    .replaceAll("أمس •", "Yesterday •")
    .replaceAll(" ص", " AM")
    .replaceAll(" م", " PM")
    .replace(/منذ\s+(\d+)\s+دقائق?/g, "$1 min ago")
    .replace(/منذ\s+(\d+)\s+دقيقة/g, "$1 min ago")
    .replace(/منذ\s+(\d+)\s+ساعات?/g, "$1 hr ago")
    .replace(/منذ\s+(\d+)\s+يوماً/g, "$1 days ago")
    .replace(/منذ\s+(\d+)\s+أيام/g, "$1 days ago")
    .replace(/منذ\s+(\d+)\s+أشهر/g, "$1 months ago");
}

const KNOWN_AR_TO_EN_PHRASES: Array<[string, string]> = [
  ["حسابات المغادرين معزولة تلقائياً", "Ex-employee accounts isolated automatically"],
  ["مُدار بواسطة سَنَد", "Managed by Sanad"],
  ["تعديل يدوي خارج سَنَد", "Out-of-Band Manual Drift"],
  ["مقروء ومتوافق", "Read-Only & Compliant"],
  ["متزامن ✓", "Synced ✓"],
  ["مستقر ✓", "Healthy ✓"],
  ["تم الربط للقراءة فقط ✓", "Read-Only Paired ✓"],
  ["الحالية — مرصود بها تعديل خارجي", "Current — External Drift Detected"],
  ["نسخة سَنَد المعتمدة في الخزنة", "Sanad Vault Approved Baseline"],
  ["النسخة الأولية في الخزنة", "Initial Vault Snapshot"],
  ["الدومين الرئيسي للشركة", "Primary Company Domain"],
  ["إدارات الشركة (نطاق تفويض سَنَد)", "Corporate Departments (Sanad Delegated Scope)"],
  ["الإدارة المالية والحسابات", "Finance & Accounting"],
  ["أجهزة الموظفين المعتمدة", "Managed Staff Workstations"],
  ["موظفو وأجهزة فرع الإسكندرية", "Alexandria Branch Staff & Devices"],
  ["الحسابات المعزولة والمنتهية", "Quarantined & Offboarded Accounts"],
  ["الحسابات (موظف سابق)", "Finance (Former Employee)"],
  ["محاسب موردين", "Accounts Payable Specialist"],
  ["تقنية المعلومات", "IT Infrastructure"],
  ["مدير الشبكات والبنية التحتية", "Network & Infrastructure Manager"],
  ["المراجعة والأمن", "Audit & Security"],
  ["مراجع ضوابط تقنية (الموافق الثاني)", "IT Controls Reviewer (2nd Approver)"],
  ["الدعم الفني", "IT Support"],
  ["مهندس دعم فني", "Helpdesk Engineer"],
  ["المبيعات والتوزيع", "Sales & Distribution"],
  ["مشرفة مبيعات فرع الإسكندرية", "Alexandria Sales Supervisor"],
  ["صلاحية قراءة وكتابة ملفات المالية", "Finance Files Read/Write Access"],
  ["مستخدمو الدخول عن بُعد (SSL-VPN)", "Remote Access Users (SSL-VPN)"],
  ["فريق الدعم الفني وتهيئة الأجهزة", "Helpdesk & Endpoint Provisioning Team"],
  ["المعتمدون للتوقيع بالبصمة في سَنَد", "Sanad Passkey Approvers"],
  ["وصول لمجلدات الميزانيات والفواتير على SRV-FILE-01", "Access to budget & invoice shares on SRV-FILE-01"],
  ["المصرح لهم بالاتصال عبر FortiGate VPN", "Authorized for FortiGate SSL-VPN remote access"],
  ["تفويض إعادة تعيين كلمات المرور لأجهزة الموظفين (مرصود بها مسار Shadow Admin)", "Delegated workstation password reset (Shadow Admin path detected)"],
  ["مسؤولو اعتماد الأوامر الحساسة بنظام البصمتين", "Authorized two-person hardware passkey signers"],
  ["اكتمل اختبار Canary لسياسة SANAD-Block-SMBv1 بنجاح", "Canary validation completed for SANAD-Block-SMBv1"],
  ["تم التحقق من 5 أجهزة اختبار دون أي انقطاع في الطباعة أو مشاركة الملفات.", "Verified on 5 pilot endpoints with zero printing or file-share disruption."],
  ["رصد Drift خارجي في سياسة Corp-Logon-Security-Policy", "Out-of-band drift detected in Corp-Logon-Security-Policy"],
  ["انخفض MinimumPasswordLength من 12 إلى 6 خارج مظلة موافقات سَنَد.", "MinimumPasswordLength dropped from 12 to 6 outside Sanad approvals."],
  ["مزامنة تفاضلية ناجحة لـ 1,240 كائن في الدليل و 63 جهازاً", "Delta sync completed for 1,240 directory objects and 63 endpoints"],
  ["زمن القراءة 1.8 ثانية باستخدام صلاحية gMSA للقراءة فقط.", "Read cycle finished in 1.8s using read-only gMSA delegation."],
  ["هيتضاف ربط سياسة إغلاق SMBv1 على وحدة الحسابات فقط لحماية ملفات الميزانيات من التشفير الشبكي.", "Links the SMBv1 lockdown policy strictly to OU=Finance to shield financial shares from lateral ransomware."],
  ["سيتم إنشاء وحدة OU=Laptops تحت OU=Corp لتطبيق سياسة تشفير BitLocker وتقييد USB.", "Creates OU=Laptops under OU=Corp for BitLocker encryption and USB storage controls."],
  ["فحص CVE المباشر: تأكد من تحديث واجهة Cisco ASDM/SSL لتجنب ثغرات CISA KEV المعروفة.", "Live CVE Advisory: Update Cisco ASDM/SSL interface to mitigate known CISA KEV vulnerabilities."],
  ["تسجيل دخول ناجح للمستخدم", "Successful user sign-in"],
  ["تمت المصادقة عبر جلسة مؤمّنة", "Authenticated via hardened session"],
  ["تم إنشاء طلب موافقة جديد", "New approval request created"],
  ["تم توقيع طلب الموافقة", "Approval request cryptographically signed"],
  ["تم تسجيل جهاز SiteSensor جديد", "New SiteSensor agent enrolled"],
  ["تم إلغاء توكن SiteSensor", "SiteSensor token revoked"],
  ["تحديث سياسة GPO", "GPO policy updated"],
  ["تم تسجيل خروج المستخدم", "User signed out"],
  ["مجموعة حساسة — يتطلب تعديل عضويتها بصمتين (Two-Person Rule).", "Privileged group — membership updates require two-person hardware approval."],
  ["تم عبر السحب والإفلات في لوحة سَنَد", "Applied via drag-and-drop in Sanad console"],
  ["غير معزول — عضو في nile.local!", "Not isolated — joined to nile.local!"],
  ["استجابة LLMNR / NetBIOS غير مصرحة", "Unauthorized LLMNR / NetBIOS responder activity"],
  ["عرضة لهجمات NTLM Relay", "Exposed to NTLM Relay attacks"],
  ["مكشوف", "Exposed"],
  ["مسار التصعيد (ACL Path)", "Escalation Path (ACL)"],
  ["عدد القفزات", "Hop Count"],
  ["إلى سيطرة كاملة على الدومين", "to full domain control"],
  ["الجهاز", "Appliance"],
  ["المصدر", "Source"],
  ["آخر نسخة سليمة", "Last Healthy Backup"],
  ["عزل الفدية (Domain Isolation)", "Ransomware Domain Isolation"],
  ["المسار الشبكي", "Network Path"],
  ["موقع السويتش (SNMP)", "Switch Location (SNMP)"],
  ["إشارة التهديد", "Threat Signal"],
  ["اسم السياسة", "Policy Name"],
  ["الإعداد المتغير", "Modified Setting"],
  ["وقت الرصد", "Detection Time"],
  ["السيرفر", "Server"],
  ["امتلأ نطاق DHCP", "DHCP Scope Utilization"],
  ["السياسة المطبقة", "Applied Policy"],
  ["الحالة الحالية", "Current State"],
  ["تغطية الأجهزة", "Endpoint Coverage"],
  ["مفتاح الريجستري", "Registry Key"],
  ["من الأجهزة المنضمة للدومين", "of domain-joined devices"],
  ["مستخدم (باقي 18 عنوان IP فقط)", "used (only 18 IPs remaining)"],
  ["حجم 1.42 TB", "1.42 TB size"],
  ["لوحة النهارده — النيل للتجارة", "Today Overview — Nile Trading"],
  ["النيل للتجارة", "Nile Trading"],
];

export function localizeText(lang: Lang, text: string | undefined | null): string {
  if (!text) return "";
  if (lang === "ar") return text;

  let result = text;
  for (const [ar, en] of KNOWN_AR_TO_EN_PHRASES) {
    if (result.includes(ar)) {
      result = result.replaceAll(ar, en);
    }
  }
  result = localizePersonName(lang, result);
  result = localizeRelativeTime(lang, result);
  result = result
    .replaceAll("القاهرة", "Cairo HQ")
    .replaceAll("الإسكندرية", "Alexandria")
    .replaceAll("كل الفروع", "All Branches")
    .replaceAll("سَنَد", "Sanad")
    .replaceAll("سند", "Sanad")
    .replaceAll("بصمة WebAuthn", "WebAuthn Passkey")
    .replaceAll("قراءة فقط", "Read-Only")
    .replaceAll("،", ",");

  result = toLatinDigits(result);
  // Strip any residual isolated Arabic words if backend generated dynamic Arabic text
  if (/[\u0600-\u06FF]/.test(result)) {
    const cleaned = result
      .replace(/[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF]+/g, "")
      .replace(/\s{2,}/g, " ")
      .replace(/^[\s•\-:()]+|[\s•\-:()]+$/g, "")
      .trim();
    return cleaned || "System security event recorded";
  }

  return result;
}
