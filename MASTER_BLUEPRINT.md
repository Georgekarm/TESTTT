# MASTER BLUEPRINT — V4 (Focused Product Architecture & 30-Day Execution Plan)
**Sanad (سَنَد) — Cyber-First IT Automation, AD Security & Evidence-Based Compliance Platform (MENA)**
آخر تحديث: 18 ديسمبر 2026

---

## 0. القرارات المحسومة (Decision Log)

| # | القرار | السبب |
|---|---|---|
| D1 | **PostgreSQL 17** (مش SQL Server) | مجاني بالكامل، فيه RLS و `pgvector`، وخفيف على السيرفرات الصغيرة، ومن غير رخص عند العميل |
| D2 | **.NET 10 (LTS)** للباك إند والـ Agent، و **Next.js** للواجهات (بهوية **Sanad / Calm Command**) | نسخة دعم طويل، وأداء عالي، والـ Agent بيكلم Windows مباشرة |
| D3 | **Vertical Modular Monolith**: كل موديول ليه Schema مستقل في Postgres | فصل حقيقي بين الموديولات، وسهل نفصلهم بعدين |
| D4 | **مش هنبني محرك Backup**. هنبني بداله **Config Vault** و **Backup Guardian** (يراقب Veeam و Windows Server Backup) | قيمة عالية من غير ما نشيل مسؤولية بيانات العميل |
| D5 | الـ **Site Sensor يتسطب على Member Server أو جهاز إدارة**، مش على الـ Domain Controller | ثقة أعلى عند العميل وأقل خطورة |
| D6 | **الأوامر عليها توقيع مزدوج**: المنصة + بصمة المهندس (Passkey)، وفيه **موافقة شخص تاني** للأوامر عالية الخطورة | حتى لو سيرفرنا اتخترق، مايقدرش يشغّل أوامر عند العميل |
| D7 | **Zero Raw Shell**: كل أمر عبارة عن `ActionCode` ليه Handler مكتوب ومترجم جوه الـ Agent | مستحيل المنصة تتحول لسلاح ضد العميل |
| D8 | الإشعارات **بتكلفة صفر**: Web Push و Telegram و Teams Webhook وإيميل من SMTP العميل. **من غير WhatsApp أو SMS** | من غير أي تكلفة على كل رسالة |
| D9 | الـ AI مودل واحد: **NVIDIA Nemotron Nano 9B v2**، والـ AI **طبقة إضافية مش أساسية** | المنصة تشتغل كاملة حتى لو الـ AI واقف |
| D10 | التقنيات اللي هنحتفظ بيها: gRPC مع SignalR كبديل، و Redis، و MinIO/R2، و WebAuthn، و Audit Chain | قرار صاحب المشروع، وهتتبني صح من أول يوم |
| D11 | **ممنوع الكود الوهمي**: أي ميزة بتتختبر على معمل حقيقي (AD و GPO و FortiGate-VM) | عشان نطلع منتج نقدر ننشره بجد |
| D12 | **منتج برمجي صافي (`Pure B2B SaaS`) بدون وساطة صيانة أو مسؤولية عقود مقاولات** | نبيع البرنامج باشتراك شهري ثابت للشركات ولشركات الـ MSP، مع إمكانية دعوة مهندس خارجي بصلاحية قابلة للإلغاء دون تحمل مسؤولية قانونية عن أعمال الغير |
| D13 | **محركات معالجة عميقة (Deep-Tech Solvers & Cyber Digital Twin)** داخل `.NET 10`: `Effective GPO RSOP Solver`، `5-Tuple Firewall Shadowing/Conflict Solver`، و **`Digital Twin Attack-Path & Min-Cut Choke-Point Simulator`** مربوط بتغذية `NVD / CISA KEV / FIRST EPSS` | يحوّل سَنَد إلى Power Tool عصية على التقليد، تتنبأ بمسارات الاختراق قبل حدوثها وتثبت أثر الإصلاح رياضياً دون لمس السيرفرات |
| D14 | **بنية هجينة موثوقة (`Neuro-Symbolic AI`) + تدريب `Sanad-SecLM` بـ `QLoRA` على `Colab Pro`** | المحركات الحتمية والجراف تمنع هلوسة الـ AI وتوفر البرهان الرياضي، بينما الموديل المتدرّب يفسر التهديدات المركبة ويولّد Playbooks قابلة للتنفيذ عبر الأقفال الثلاثة بتكلفة تشغيل \$0 |

---

## 1. الفكرة في سطرين
منصة **سَنَد (Sanad)** بتركّب **Site Sensor** على سيرفر واحد في شبكة الشركة يفحص الـ Active Directory والـ GPO والشبكة والفايروول والباك أب بدقة 100% من داخل السيرفر (بدليل رقمي حي، مش استبيانات ورقية)، وبيخلّي مهندس الـ IT ينفّذ أوامر الأتمتة والتحصين **بموافقة موقّعة ببصمة جهازه (Passkey)** مع تزامن لحظي وتراجع فوري. وصاحب الشركة (`CEO`) بيشوف كل ده في بوابة وتقارير امتثال جاهزة للتفتيش بلغة البيزنس، مربوطة بضوابط الرقابة المالية المصرية (`FRA/CBE`) و `NCA ECC` و `CIS`.

---

## 2. نطاق الـ MVP (خطة الـ 30 يوماً)

| داخل الـ MVP | بعد الـ MVP |
|---|---|
| الفحص الصامت بالقراءة فقط في 15 دقيقة (AD و GPO والشبكة والفايروول والباك أب) | Agent على كل جهاز موظف (Endpoint) |
| مرآة للـ AD + Sync لحظي + كشف التعديلات اللي بتحصل برا المنصة (Drift) | أتمتة كاملة لسياسات FortiGate (كتابة) |
| أوامر AD و GPO بموافقات موقّعة (3 أقفال) + Canary + Rollback | Sophos و MikroTik |
| رادار شبكة قوي (Passive و Active وتصنيف الأجهزة وكشف الغرباء) | Fine-tuning للمودل (بعد ما نجمع داتا حقيقية من المعمل) |
| FortiGate بالقراءة + Syslog + Config Diff | فخاخ الخداع (Honeypot و Canary Files) |
| Config Vault + Backup Guardian (`Veeam` و `Windows Server Backup`) | دليل ترشيح شركات IT معتمدة (إحالة فقط بدون عقود وساطة) |
| محرك قواعد حتمي + درجة الحصانة + ربط بالامتثال الحي (`FRA/CBE` و `NCA ECC` و `CIS`) | White-label كامل للـ MSP |
| AI Copilot (`Nemotron Nano 9B v2`): يشرح ويربط الثغرات ويكتب Playbook (بشكل JSON مقيّد) | |
| بوابة الـ IT/MSP وبوابة الـ CEO + تقارير PDF عربي وإنجليزي | |
| إشعارات مجانية (`Web Push`, `Telegram`, `Teams`, `Customer SMTP`) | |

---

## 3. الصورة الكاملة للنظام (System Context)

```mermaid
flowchart LR
    subgraph Site["Customer Network (Outbound 443 only)"]
        DC["Domain Controllers (AD DS, DNS, DHCP)"]
        FW["FortiGate"]
        BK["Veeam / Windows Server Backup"]
        NET["Switches, Printers, Cameras, PCs"]
        SENSOR["Site Sensor Agent (.NET 10 Windows Service on Member Server, runs as gMSA)"]
        SENSOR -->|"LDAP signed/sealed, RSAT GPO"| DC
        SENSOR -->|"REST API read + Syslog"| FW
        SENSOR -->|"Remote Event Log read"| BK
        SENSOR -->|"DHCP, ARP, SNMP, safe scans"| NET
    end

    subgraph Cloud["Sanad Control Plane"]
        GW["Agent Gateway (gRPC + SignalR fallback, mTLS)"]
        API["ASP.NET Core API (Modular Monolith)"]
        WK["Background Workers (Outbox, Rules, Reports)"]
        PG[("PostgreSQL 17 + pgvector, RLS")]
        RD[("Redis")]
        S3[("MinIO / Cloudflare R2 - Config Vault")]
        AI["AI Worker (Nemotron Nano 9B v2 via llama.cpp/Ollama)"]
        GW --> API
        API --> PG
        API --> RD
        WK --> PG
        WK --> S3
        WK -->|"async jobs"| AI
    end

    subgraph People["Users"]
        ENG["IT / MSP Engineer (Web + Passkey)"]
        ADM["Customer IT Admin (Second Approver)"]
        CEO["CEO Portal"]
    end

    SENSOR <-->|"mTLS, signed envelopes"| GW
    ENG --> API
    ADM --> API
    CEO --> API
    API -->|"Web Push, Telegram, Teams, Email"| People
```

---

## 4. معمارية الـ Control Plane

### 4.1 الموديولات (كل موديول = مشروع + Schema في Postgres + مشروع Contracts عام)

| الموديول | Schema | المسؤولية |
|---|---|---|
| `Tenancy` | `tenancy` | `MSP` (اختياري) ← `Tenant` ← `Site`، والإعدادات، وسياسة المخاطر لكل شركة، ودعوة مهندس/شركة خارجية بصلاحية قابلة للإلغاء |
| `Identity` | `iam` | المستخدمين، و Argon2id، و JWT مع Refresh Rotation، و TOTP، و **Passkeys**، والأدوار |
| `AgentGateway` | `agents` | تسجيل الـ Agent (Enrollment)، وإصدار شهادات mTLS، والاتصال، والـ Heartbeat، وتوصيل الأوامر |
| `Directory` | `dir` | مرآة الـ AD (المستخدمين والمجموعات والـ OUs والأجهزة والـ GPOs)، والـ Sync، وكشف الـ Drift |
| `Actions` | `act` | الـ Playbooks، وتصنيف المخاطر، والموافقات، والتوقيعات، وتتبّع التنفيذ، والـ Rollback |
| `NetworkRadar` | `net` | جرد الأجهزة، وهوية كل جهاز، والتصنيف، والبورتات، والأجهزة الغريبة |
| `Firewall` | `fw` | محوّل FortiGate، ونسخ الإعدادات، والـ Diff، وأحداث الـ Syslog |
| `Vault` | `vault` | الخزنة المشفرة، والإصدارات، و Backup Guardian |
| `Assessment` | `assess` | محرك القواعد، والنتائج، والدرجات، وربط الامتثال بالأدلة الحية |
| `Copilot` | `ai` | طوابير الـ AI، والـ RAG (`pgvector`)، والتحقق من الـ Schema |
| `Notifications` | `notify` | القنوات المجانية، والتفضيلات، ومنع التكرار والإزعاج |
| `Reporting` | `report` | تقارير PDF عربي وإنجليزي، وتقارير الـ CEO |
| `Audit` | `audit` | سجل تدقيق متسلسل بالـ Hash، سلسلة منفصلة لكل Tenant |

### 4.2 قواعد التواصل بين الموديولات
- **ممنوع** أي موديول يقرأ جداول موديول تاني. التواصل يتم بطريقتين بس:
  1. **Contracts** (Interfaces و DTOs عامة) للاستعلامات المتزامنة جوه نفس الـ Process.
  2. **Domain Events عن طريق Transactional Outbox**: الحدث بيتكتب في جدول `outbox` في **نفس الـ Transaction**، وبعدين Background Worker بيوزّعه.
- اختبارات **ArchitectureTests** (`NetArchTest`) بتمنع أي Reference غلط، والـ Build بيفشل لو حصل.

### 4.3 البيانات والعزل
- داتابيز واحدة، و **Schema لكل موديول**، وكل موديول ليه `DbContext` منفصل.
- **RLS إجباري** على كل جدول فيه `tenant_id`: بنستخدم `ENABLE` و `FORCE ROW LEVEL SECURITY`.
- الـ Tenant بيتحدد جوه كل Transaction بالأمر ده:
  `SELECT set_config('app.tenant_id', @id, true)`
- **أدوار منفصلة في Postgres**:
  - `app_runtime`: من غير صلاحية `BYPASSRLS` ومن غير صلاحيات DDL.
  - `app_migrator`: للـ Migrations بس.
  - `app_worker`: للعمليات اللي بتشتغل على كل الـ Tenants، بصلاحيات محدودة ومتسجلة.
- **Redis**: للـ Cache، و Rate Limiting، و SignalR Backplane، و Distributed Locks.
- **MinIO** في التطوير و **Cloudflare R2** في الإنتاج، بنفس كود `S3 API`.

---

## 5. معمارية الـ Site Sensor (الـ Agent)

### 5.1 مكان التسطيب والصلاحيات (Least Privilege)
- يتسطب على **Member Server أو جهاز إدارة (PAW)**، **مش على الـ DC**.
- يشتغل بحساب **gMSA** (Group Managed Service Account).
- **مستويين من الصلاحيات**:
  - **Read-Only Assessor (الافتراضي):** قراءة الـ AD والـ GPO، و `DHCP Users`، و `Event Log Readers` على سيرفر الباك أب، و API Token للقراءة فقط على FortiGate (فحص الـ 15 دقيقة).
  - **Delegated Operator (بقرار العميل):** صلاحيات مفوّضة على OU جذر واحدة تحددها الشركة، وعضوية `Group Policy Creator Owners`، وصلاحية Link على الـ OUs المحددة بس. **ممنوع** طلب `Domain Admins`.

### 5.2 مكونات الـ Agent
```text
Sanad.SiteSensor (Windows Service, .NET 10)
├── Comms          : gRPC stream (أساسي) ← SignalR/WebSockets ← HTTPS long-poll (mTLS client cert)
├── LocalBuffer    : SQLite مشفّر بـ DPAPI وقت انقطاع النت
├── Scheduler      : جدولة الـ Collectors (Full / Delta) مع Jitter
├── Collectors     : AD, GPO, DHCP, DNS, NetworkRadar, Firewall, Backup
├── SyslogListener : يستقبل لوجات FortiGate ويفلترها محلياً
├── ActionExecutor : Verifier ← Precondition Check ← Handler ← Read-back Verify
├── TrustStore     : المفتاح العام للمنصة + المفاتيح العامة للموافقين
└── Updater        : تحديثات موقّعة بـ Ed25519
```

---

## 6. الأوامر والموافقات والتوقيع المزدوج (3 أقفال)
1. **توقيع المنصة (`Ed25519`)**: يثبت أن الأمر صادر من منصتنا ولم يُعدّل.
2. **بصمة المهندس (`Passkey / WebAuthn`)**: يوقّع على `SHA-256` للـ Canonical JSON Envelope (`RFC 8785`).
3. **بصمة موافق تاني (`Two-Person Rule`)**: للأوامر عالية الخطورة (`High Risk`) من شخص مختلف.
- أول موافق يُسجّل وقت التسطيب (`Trust on Enrollment`)، وأي إضافة أو حذف لموافق يتطلب توقيع موافق حالي ببصمته.
- التحقق يشمل `uSNChanged` (`Preconditions`)، و `nonce` (`Anti-Replay`)، وانتهاء الصلاحية (10 دقائق)، وحفظ Snapshot قبل وبعد للـ `Rollback`.

---

## 7. الـ Sync مع الـ AD والـ GPO وأوامر الـ MVP
- **مرآة الـ AD**: `Full Sync` بـ `objectGUID` ثم `Delta Sync` كل دقيقة عبر `uSNChanged` و `invocationId`، مع تعليم أي تعديل خارج المنصة بشارة **`Drift`**.
- **الـ GPOs**: تصدير تلقائي للخزنة وحساب `Diff`، والتحصين دائماً عبر GPOs جديدة باسم `SANAD-*` تبدأ على `Canary Security Group` أولاً ثم `Promote`، والـ `Rollback = Unlink` في ثانية.
- **الأوامر المترجمة (`Compiled Handlers`)**: `AD.OU.Create`, `AD.User.Create/Disable/Enable/Move`, `AD.Group.AddMember/RemoveMember`, `AD.User.Offboard`, `GPO.Create.FromTemplate`, `GPO.Link.Canary`, `GPO.Promote`, `GPO.Unlink`.

---

## 8. رادار الشبكة والفايروول والخزنة وحارس الباك أب والامتثال
- **Network Radar**: دمج `Windows DHCP`، `ARP`، `FortiGate Inventory`، `AD/DNS`، `Broadcasts (mDNS/NetBIOS/LLMNR)`، `SNMP MAC Table`، وفحص البورتات الآمن لبناء `Asset Identity Graph` وكشف الأجهزة الغريبة (`Rogue`) وبروتوكول `SMBv1`.
- **FortiGate (`IFirewallAdapter`)**: قراءة الإعدادات يومياً للخزنة، `Visual Diff`، فحص `Any-Any` و `WAN Admin` و `Disabled UTM`، وفلترة `Syslog` محلياً.
- **Config Vault**: تشفير `AES-256-GCM` عند العميل قبل الرفع، `SHA-256 Manifest`، و `Object Lock (WORM)` (بدون تخزين مفاتيح BitLocker في السحابة).
- **Backup Guardian**: قراءة سجلات `Windows Server Backup` و `Veeam` عن بُعد، كشف غياب النسخ الناجح لأكثر من 24 ساعة، وفحص عزل سيرفر الباك أب عن الدومين.
- **Assessment & Compliance**: قواعد حتمية (`IRule`) مربوطة بالـ `Evidence` الخام لحساب `Ransomware Readiness Score` ونسبة الامتثال الحي لـ `FRA/CBE` (مصر) و `NCA ECC` و `CIS IG1`.

---

## 9. طبقة الـ AI والإشعارات والنشر
- **الـ AI (`NVIDIA-Nemotron-Nano-9B-v2`)**: يعمل كطبقة غير متزامنة إضافية (المنصة تعمل كاملة بدونه) عبر `llama.cpp / Ollama` على `Colab Pro` أو محلياً بنفق `Cloudflare Tunnel` مع `pgvector RAG` وإخراج JSON مقيّد بالـ Schema.
- **الإشعارات المجانية**: `Web Push (VAPID)`، `Telegram Bot`، `Microsoft Teams Webhook`، `Customer SMTP`، و `SignalR`.
- **النشر بتكلفة صفر**: `DigitalOcean / Azure Student` للباك إند والداتابيز، `Vercel / Cloudflare Pages` للواجهات، و `Cloudflare R2` للخزنة.

---

## 10. هيكل المستودع

```text
SanadPlatform/
├── Directory.Build.props / Directory.Packages.props   # .NET 10, Nullable, WarningsAsErrors, Central Package Mgmt
├── docker-compose.dev.yml                             # Postgres 17 + pgvector, Redis, MinIO
├── infra/postgres/init-roles.sql                      # app_migrator, app_runtime (NO BYPASSRLS), app_worker
├── src/
│   ├── BuildingBlocks/
│   │   ├── Sanad.BuildingBlocks.SharedKernel/         # Result, Entity, Clock, Strongly-Typed IDs
│   │   ├── Sanad.BuildingBlocks.Outbox/               # Transactional Outbox contracts & persistence
│   │   └── Sanad.BuildingBlocks.Crypto/               # RFC 8785 Canonical JSON, Ed25519, AES-256-GCM Envelope
│   ├── Modules/
│   │   ├── Tenancy/  Identity/  AgentGateway/  Directory/  Actions/  NetworkRadar/
│   │   ├── Firewall/  Vault/  Assessment/  Copilot/  Notifications/  Reporting/  Audit/
│   ├── Hosts/
│   │   ├── Sanad.Api/                                 # HTTP + SignalR + gRPC Gateway + HealthChecks
│   │   └── Sanad.Workers/                             # Outbox, Rules, Reports, AI jobs
│   ├── Agent/
│   │   ├── Sanad.SiteSensor/                          # Windows Service (.NET 10)
│   │   └── Sanad.SiteSensor.Handlers/                 # Compiled ActionCode whitelist
│   ├── Contracts.Agent/                               # Protobuf + Signed Envelope contracts
│   └── Web/sanad-web/                                 # Next.js (Calm Command UI, RTL/LTR, PWA Push)
└── tests/
    ├── Sanad.ArchitectureTests/                       # NetArchTest module isolation rules
    ├── Sanad.SecurityTests/                           # RLS isolation, Passkey/Ed25519 envelope & Audit chain tests
    └── Sanad.RuleTests/                               # Deterministic assessment rules unit tests
```

---

## 11. خطة التنفيذ والتاسكات اليومية المركزة (30 يوماً — منتج SaaS صافي)

### الأسبوع الأول (الأيام 1 – 7): النواة المعمارية، العزل `RLS`، الأقفال الثلاثة، وبوابة السينسور
- **اليوم 1 (اليوم):** تأسيس Solution المشروع بـ `.NET 10`، مشاريع `BuildingBlocks` (`SharedKernel`, `Outbox`, `Crypto + RFC 8785 Canonical JSON`)، إنشاء الـ 13 موديول المعزولة والـ Hosts والـ Agent، كتابة اختبارات حدود المعمارية `Sanad.ArchitectureTests`، وإعداد `docker-compose.dev.yml` (`Postgres 17 + pgvector`, `Redis`, `MinIO`) بأدوار مفصولة و `HealthChecks` حقيقية.
- **اليوم 2:** بناء موديول `Tenancy` (`MSP` اختياري ← `Tenant` ← `Site`، وإمكانية دعوة مهندس خارجي بصلاحية قابلة للإلغاء) + تفعيل `PostgreSQL RLS` الآمن على مستوى الـ Transaction (`set_config('app.tenant_id', @id, true)`) واختباره فعلياً بـ `Testcontainers`.
- **اليوم 3:** بناء موديول `Identity` (`Argon2id`, `JWT Refresh Rotation`, `TOTP`, **`WebAuthn Passkeys`**) + التوقيع الرقمي `Ed25519` للمنصة ومصفوفة الأقفال الثلاثة.
- **اليوم 4:** بناء `Envelope Encryption` (`AES-256-GCM` لكل `Tenant`) + موديول `Audit` المتسلسل بالـ Hash + آلة حالة موديول `Actions` (`DryRun -> Passkey Approval -> Second Approval -> Execution -> Rollback`).
- **اليوم 5:** بناء `AgentGateway` (تسجيل `Enrollment` لمرة واحدة، إصدار شهادة `mTLS`، وقناة `gRPC` مع التحول التلقائي لـ `SignalR` و `Long-Poll`).
- **اليوم 6:** بناء خدمة الويندوز `Sanad.SiteSensor` (`LocalBuffer` مشفر بـ `DPAPI`، و `TrustStore`، والتحقق من التوقيعات والـ `Nonce`، ووضع `ReadOnlyAssessor`، ورفع الإعدادات المشفرة لـ `Vault`).
- **اليوم 7:** تجهيز المعمل الحقيقي (`Windows Server 2022 DC` + `Member Server gMSA` + `FortiGate-VM`) ورفع النواة الأولى على سيرفر `GitHub Student Pack` وربط السينسور بها عبر `mTLS`.

### الأسبوع الثاني (الأيام 8 – 15): مرآة الـ AD، أوامر التحصين، الشبكة، الفايروول، الباك أب، والقواعد
- **اليوم 8:** مرآة الـ Active Directory (`Full Sync` + `USN Delta Sync` كل دقيقة + كشف التعديلات الخارجية `Drift`).
- **اليوم 9:** جامع الـ GPOs والتصدير التلقائي المشفر للخزنة وحساب الفروقات `GPO Diff`.
- **اليوم 10:** منفذات أوامر الـ AD المترجمة (`Compiled Handlers` بصلاحية `Delegated OU`) مع `Dry-Run` و `Preconditions` و `Rollback`.
- **اليوم 11:** استوديو `Canary GPO Hardening` (قوالب `SANAD-*` منفصلة على مجموعة اختبار أولاً + تراجع فوري `Unlink`).
- **اليوم 12:** محوّل `FortiGate` (`Config Diff` + فحص القواعد الخطرة + فلتر `Syslog` محلي) + `Backup Guardian` (`Veeam` و `Windows Server Backup`).
- **اليوم 13:** رادار الشبكة — الجزء الأول (`DHCP/ARP/AD/FortiGate/Broadcasts` + `Asset Identity Graph` + كشف الأجهزة الغريبة `Rogue` وتسميم `LLMNR`).
- **اليوم 14:** رادار الشبكة — الجزء الثاني (`SNMP Switch Port Mapping` + فحص البورتات الخطرة و `SMBv1` بأمان).
- **اليوم 15:** محرك القواعد الحتمي `Assessment` + ربط الامتثال الحي بالدليل (`FRA/CBE`, `NCA ECC`, `CIS IG1`) وحساب `Ransomware Readiness Score`.

### الأسبوع الثالث (الأيام 16 – 22): الإشعارات، تقارير الـ PDF، واجهات "سَنَد"، وطبقة الـ AI
- **اليوم 16:** موديول الإشعارات المجانية (`Web Push`, `Telegram`, `Teams`, `Customer SMTP`) مع منع التكرار والإزعاج.
- **اليوم 17:** موديول التقارير `Reporting` (تقارير فحص الـ 15 دقيقة وتقرير الـ CEO الشهري الجاهز للتفتيش PDF بالعربي والإنجليزي).
- **اليوم 18:** تأسيس واجهة `sanad-web` بـ Next.js وفق `UI_UX_SPEC.md` (هوية **Calm Command**، دعم `RTL/LTR`، حلقة الحصانة، وتسجيل الدخول بالـ `Passkeys`).
- **اليوم 19:** شاشات الفحص الصامت، لوحة القيادة الرئيسية، مرآة الـ AD، و**كارت الموافقة الرسمي (`Approval Card`)** بالأقفال الثلاثة والختم والتراجع.
- **اليوم 20:** شاشات رادار الشبكة، مقارن الفايروول `Visual Diff`، الخزنة، وحارس الباك أب.
- **اليوم 21:** تشغيل `NVIDIA Nemotron Nano 9B v2` على `Google Colab Pro` عبر `Cloudflare Tunnel` وبناء موديول `Copilot` (`pgvector RAG` + إجبار الـ JSON Schema).
- **اليوم 22:** واجهة المساعد الذكي + بوابة صاحب الشركة **`CEO Portal`**.

### الأسبوع الرابع ويومي الإطلاق (الأيام 23 – 30): تجربة التسطيب، الاعتمادية، الاختبار الأمني، والنشر الرسمي
- **اليوم 23:** إدارة تعدد الشركات للـ MSP (`MSP Multi-Tenant Overview`) ودعوة/إلغاء المهندس الخارجي بضغطة زر ومتتبع تجديد رخص واشتراكات الـ IT في بوابة الـ CEO.
- **اليوم 24:** الصفحة الرئيسية التسويقية التفاعلية وفق `UI_UX_SPEC.md` ونموذج حجز فحص الـ 15 دقيقة المجاني.
- **اليوم 25:** حزمة تسطيب `SiteSensor` الموقعة وسكريبت إعداد `gMSA` وتفويض الـ OU المقروء للعميل.
- **اليوم 26:** اختبارات الاعتمادية وانقطاع الإنترنت (`Offline DPAPI Buffer` و `gRPC Fallback` و `Chaos Testing`).
- **اليوم 27:** النشر السحابي الكامل للإنتاج بتكلفة \$0 (`Student Pack` + `Cloudflare R2` + `Vercel` + `Colab Pro Tunnel`).
- **اليوم 28:** يوم الاختراق الذاتي وفحص الأمان وعزل الشركات (`RLS`, `IDOR`, `Passkey Replay`, `OWASP ZAP`).
- **اليوم 29:** المراجعة النهائية للأداء وتجربة المستخدم `RTL/LTR` والوضع الفاتح/الليلي والموبايل.
- **اليوم 30:** البروفة الحية الكاملة لسيناريو "النيل للتجارة" على بيئة الإنتاج وتسجيل العرض الرسمي للتواصل مع أول شركات الرقابة المالية (`FRA`) وشركات الـ MSP.
