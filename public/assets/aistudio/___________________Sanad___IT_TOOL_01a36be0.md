# مقارنة نسختي مشروع Sanad / IT TOOL

النسخة الحديثة في مستودع `TESTTT` هي الأقوى حاليًا من ناحية الميزات الظاهرة والـSOC والـMCP وتجربة الـdemo. النسخة القديمة في أرشيف `ITTOOL.rar` هي الأنسب كأساس معماري طويل المدى لأنها أكثر اتساقًا حول `.NET + Next.js + PostgreSQL + Site Sensor`. القرار الصحيح هو دمج الميزات، وليس اختيار مجلد واحد وترك الآخر.

## النسخ التي تمت مقارنتها

| النسخة | المصدر | Commit | الشكل العام |
|---|---|---|---|
| القديمة | `/tmp/ITTOOL/IT TOOL`، remote باسم `IT_TOOL` | `0cf20d3` | مشروع `.NET` منظم بموديولات، وواجهة Next.js، وWindows Site Sensor |
| الحديثة | `/tmp/TESTTT`، remote باسم `TESTTT` | `181c68b` | نفس أساس `.NET` تقريبًا، مع إضافة تطبيق React/Vite وExpress/TypeScript وميزات SOC/MCP جديدة |

تم استبعاد `.git` و`node_modules` و`.next` و`.next-prod` و`bin` و`obj` و`.nuget` وملفات cache من عدّ ملفات المصدر. بقيت المقارنة بين نحو 210 ملف مصدر في القديمة ونحو 262 ملفًا في الحديثة.

## الفرق الأساسي في جملة واحدة

القديمة تصف وتبني منصة production منظمة، بينما الحديثة تضيف طبقة تشغيل وتجربة سريعة تجعل المنتج يبدو أقرب إلى SaaS قابل للعرض، وتوسع المجال من IT management إلى SOC platform.

## مقارنة المجالات الرئيسية

| المجال | النسخة القديمة | النسخة الحديثة | الأقوى | القرار |
|---|---|---|---|---|
| المعمارية الأساسية | `.NET` modular monolith، طبقات Contracts وModules وHosts، وواجهة Next.js | نفس الأساس مع إضافة root `server.ts` وExpress وVite | القديمة في الاتساق | الاحتفاظ بالأساس القديم كـproduction architecture وعدم جعل `server.ts` مركز النظام النهائي |
| واجهة المستخدم | Next.js 15 وReact 19، صفحات MSP وpartners وtenant dashboard وcopilot وassessment | نفس صفحات Next.js تقريبًا، مع واجهة React/Vite أخرى في الجذر | تعادل؛ الحديثة أفضل للعرض السريع | اختيار واجهة واحدة فقط. الأفضل اعتماد Next.js كواجهة المنتج الأساسية |
| IT Operations | AD/GPO، Firewall، Network، Backup، Directory، Approvals، Reports، Sensors | نفس المجالات مع validators وAPIs وتجارب إضافية | الحديثة قليلًا في الاتساع، القديمة في التنظيم | نقل التحسينات المفيدة إلى Modules .NET بدل إبقائها في route واحد كبير |
| SOC Analysis | موجود كجزء من Assessment وFindings وCopilot، لكنه ليس مجالًا منفصلًا بوضوح | SOC incidents، triage، IOC hunt، playbooks، incident transitions | الحديثة بوضوح | الاحتفاظ بكل SOC domain الجديد وربطه بموديول Assessment وواجهة Next.js |
| MCP Governance | لا توجد طبقة MCP واضحة | عقود MCP، JSON-RPC validation، tool allowlist، invocation history | الحديثة بوضوح | الاحتفاظ بها، لكن إعادة تنفيذ التخزين والصلاحيات في backend production |
| Site Sensor | Windows Service حقيقي مخصص لـ`.NET`، ووضع افتراضي `ReadOnlyAssessor` | أضاف APIs للتسجيل والـheartbeat والـjobs في TypeScript، مع بقاء Agent .NET | القديمة للـAgent، الحديثة للـcontrol-plane demo | جعل `.NET Site Sensor` هو العميل الحقيقي، واعتبار TypeScript API مؤقتة أو adapter |
| AD/GPO وPowerShell | تصميم واضح للـcompiled handlers وCanary وRollback وleast privilege | أضاف PowerShell guard وcustom GPO validation | تعادل مع أفضلية الحديثة في validators | الاحتفاظ بمحركات التحقق الجديدة، لكن التنفيذ الفعلي يكون عبر signed .NET handlers |
| Firewall | adapters وقراءة configuration وdiff وكشف قواعد خطرة ضمن التصميم والموديولات | أضاف multi-vendor demo وتحليل anomalies وCSV export | الحديثة في العرض، القديمة في abstraction | الاحتفاظ بالـadapter contracts القديمة وإضافة vendor implementations الحديثة تدريجيًا |
| Partner Hub | صفحات partners/apply وpartners/request موجودة بوضوح | حافظ عليها ووسّع بعض الـflows | تعادل | لا تُحذف؛ تبقى commercial module منفصلة عن SOC وIT core |
| AI Copilot | موضعه الصحيح كطبقة إضافية async فوق المنصة، مع تصور RAG وschema output | بقيت الواجهة، وأضافت بعض data flows، لكن لم تتحول إلى AI production | القديمة في القرار المعماري | AI واحد فقط، لكنه لا ينفذ مباشرة. يطلب evidence ويفسر ويقترح playbook، والتنفيذ يمر عبر approvals |
| الاختبارات | توجد مشاريع `ArchitectureTests` و`RuleTests` و`SecurityTests` في الحل، لكن لم يمكن تشغيل .NET لغياب SDK | أضاف اختبارات TypeScript security/engines/soc، و`npm run lint` و`npm run build` نجحا | الحديثة في الاختبارات القابلة للتشغيل هنا، القديمة في نطاق الاختبارات المعماري | دمج الاختبارات. يجب إضافة تشغيلها إلى CI وعدم اعتبار build دليل production security |
| التخزين والعزل | التصميم يهدف إلى PostgreSQL 17 وRLS حقيقي | root demo يستخدم SQLite/seed state مع migration PostgreSQL مضافة | القديمة في production target | PostgreSQL + RLS هما مصدر الحقيقة. لا يُعتمد SQLite كقاعدة العميل |
| حالة الكود | archive يحتوي تغييرات غير committed وملفات build ضخمة | repo أنظف، لكن `package-lock.json` ظهر كملف غير متتبع، وroot app prototype كبير | لا فائز مطلق | تنظيف المستودع قبل الدمج وتثبيت source snapshots واضحة |

## ما الذي أضافته النسخة الحديثة فعليًا؟

أهم إضافة ليست تغيير لون الواجهة، بل انتقال المنتج من منصة IT وإدارة بنية تحتية إلى منصة تجمع IT وSOC في مسار واحد. تظهر هذه الإضافة في ملفات مثل:

- `SocIncidentTriageEngine.cs` و`SocTriageContracts.cs`.
- `McpProtocolContracts.cs` و`SanadMcpProtocolEngine.cs`.
- `src/lib/soc-mcp.ts` مع incident transitions وIOC hunt وSOC playbooks.
- جداول وواجهات incidents وMCP invocations وSiteSensor jobs وheartbeats.
- `PowerShellScriptGuardEngine.cs` وcustom GPO contracts.
- Webhook URL security وcompliance evidence export.
- اختبارات TypeScript لحماية كلمات المرور وTOTP وaudit chain وLDAP وSSRF وCSV injection.

هذا يجعل النسخة الحديثة أقرب إلى المنتج التجاري الذي وصفته: لوحة MSP، مراقبة، تحليل أمني، موافقات، وطبقة SOC قابلة للتوسع.

## ما الذي كان أقوى في النسخة القديمة؟

النسخة القديمة تحافظ على حد فاصل واضح بين الأنظمة الحساسة وواجهة الويب. الـSite Sensor خدمة Windows مستقلة مكتوبة بـ`.NET`، وتبدأ افتراضيًا في وضع `ReadOnlyAssessor`. هذا مناسب لبيئة Active Directory وGPO لأن الكود الذي يتعامل مع Windows لا يعتمد على prototype JavaScript يعمل داخل web server.

كما أن شكل الحل القديم أكثر وضوحًا في تقسيم المسؤوليات: `BuildingBlocks`، و`Contracts`، و`Modules`، و`Hosts`، و`Agent`، و`Tests`. هذا مهم عندما تتحول الفكرة إلى منتج يعمل عند عدة شركات ومئات المواقع.

الوثائق القديمة والجديدة معًا تحمل تصورًا جيدًا لـPostgreSQL وRLS وtenant isolation وcompiled action handlers وsigned approvals. هذه الأجزاء يجب ألا تضيع أثناء نقل ميزات SOC الحديثة.

## أين توجد مشكلة النسخة الحديثة؟

النسخة الحديثة تحتوي على root `server.ts` يقارب 1900 سطر ويجمع authentication وtenancy وapprovals وfirewall وGPO وSOC وsensor APIs في ملف واحد. هذا مفيد للـprototype والعرض السريع، لكنه سيصبح نقطة صيانة واختبار وخطر أمني عندما يكبر عدد العملاء.

الـroot app يعتمد على seed data وSQLite أو state محلي في أجزاء من التشغيل. هذا مناسب لمحاكاة المنتج، لكنه ليس بديلًا عن PostgreSQL وRLS وoutbox وworker architecture.

ظهر في مسار الموافقات أن `isSecondApprover` و`secondApproverName` يمكن أن يقدمهما العميل في الطلب. يجب ألا يُعتبر الاسم المرسل من المستخدم دليلًا على وجود شخص ثانٍ. الموافقة الثانية يجب أن ترتبط بحساب authenticated مختلف، وWebAuthn أو Passkey مختلف، وقرار محفوظ في audit ledger.

كما أن job completion للـsensor يحتاج إلى ربط قوي بـsensor المحدد، وnonce أو one-time state transition، ومنع إعادة الإرسال. مفتاح Ed25519 الموجود في الذاكرة فقط لا يكفي بعد restart أو في بيئة متعددة النسخ.

لذلك لا أنصح بتشغيل root Express app كـproduction control plane قبل إعادة توزيع مسؤولياته داخل `.NET` modules وربط كل شيء بقاعدة PostgreSQL حقيقية.

## ما معنى TypeScript في مشروعك؟

TypeScript هي JavaScript مع أنواع واضحة. في مشروعك هي لغة مناسبة لبناء الواجهة التي يراها المستخدم، مثل dashboard وcharts وforms وSOC screens. وهي تساعد الفريق على اكتشاف أخطاء كثيرة قبل تشغيل الموقع.

وجود TypeScript لا يعني أن Windows Agent أو AD engine يجب أن يُكتب بها. في التصميم المناسب لك:

```text
Next.js + TypeScript
        ↓ HTTPS / typed API contracts
.NET Control Plane
        ↓ signed jobs
.NET Windows Site Sensor
        ↓
AD / GPO / Firewall / Backup / Network
```

يمكن استخدام TypeScript أيضًا لبناء prototype API أو BFF صغير، لكن لا تجعل ذلك سببًا لتكرار authentication وtenant isolation وapproval rules في نظامين مختلفين.

الخلاصة العملية: أبقِ TypeScript. اجعله مسؤولًا أساسًا عن web experience وclient-side validation وواجهة SOC وMSP. اجعل `.NET` مسؤولًا عن control plane الحساس، وWindows integrations، وSite Sensor، وعمليات التنفيذ الموقعة.

## الحكم حسب نوع القرار

| السؤال | الإجابة |
|---|---|
| أي نسخة أقوى كمنتج يمكن عرضه الآن؟ | الحديثة `TESTTT` |
| أي نسخة أقوى كمعمارية production طويلة المدى؟ | القديمة `IT TOOL` |
| أي نسخة أقرب إلى رؤيتك التجارية IT + SOC + Partner Hub؟ | الحديثة بعد إعادة تنظيمها |
| هل نحذف TypeScript؟ | لا |
| هل نجعل TypeScript بديلًا عن .NET؟ | لا |
| هل نستخدم root `server.ts` كما هو في الإنتاج؟ | لا، نستخدمه كـprototype أو adapter مؤقت |
| هل نختار نسخة واحدة ونرمي الأخرى؟ | لا |

## ما الذي يجب الاحتفاظ به من كل نسخة؟

### من النسخة القديمة

احتفظ بالـ`.NET solution` وبهيكل `Modules/Contracts/Hosts`. احتفظ بـ`Sanad.SiteSensor` كخدمة Windows مستقلة. احتفظ بفكرة `ReadOnlyAssessor` الافتراضية و`DelegatedOperator` المشروطة. احتفظ بتصميم PostgreSQL وRLS وoutbox وworkers وsigned compiled handlers. احتفظ بصفحات Next.js والـPartner Hub والـtenant dashboard، بعد تنظيفها وربطها بالـAPIs الرسمية.

### من النسخة الحديثة

احتفظ بكل domain logic الجديد الخاص بـSOC incidents وIOC hunt وplaybooks وMCP governance وinvocation history. احتفظ بحراس PowerShell وcustom GPO وwebhook security وcompliance export. احتفظ بفكرة multi-vendor firewall وdigital twin وresilience scoring إذا أصبحت مبنية على evidence حقيقي. احتفظ باختبارات TypeScript كاختبارات unit إضافية، مع نقل قواعد الأمان المهمة إلى اختبارات backend أيضًا.

لا تحتفظ بتكرار كامل للواجهة داخل Next.js وVite. اختر Next.js كواجهة رسمية، واستخدم واجهة Vite الحالية كمرجع prototype أو احذفها بعد نقل الشاشات المطلوبة.

## خطة الدمج المقترحة

### المرحلة الأولى: تثبيت المصدر

أنشئ branch باسم `integration` من النسخة الحديثة. انقل منه فقط ملفات SOC وMCP والعقود والاختبارات الجديدة. لا تنقل `node_modules` أو `.next` أو `.next-prod` أو `bin` أو `obj` أو `.nuget` أو state files. سجّل commit واضحًا للنسخة القديمة وآخر للنسخة الحديثة قبل أي merge.

### المرحلة الثانية: backend واحد

أضف عقود SOC وMCP إلى `.NET Modules`. اجعل `Sanad.Api` هو بوابة HTTP الرسمية. انقل storage من `server/db.ts` إلى PostgreSQL repositories مع RLS. انقل قواعد tenant access وrole permissions إلى policy layer واحدة.

### المرحلة الثالثة: sensor execution آمن

اجعل TypeScript ينشئ job فقط. يجب أن يوقع الـbackend job، ويحدد sensor target وnonce وexpiry. ينفذ `.NET Site Sensor` الأمر إذا كان action code موجودًا في allowlist وإذا كانت الموافقات مكتملة. يعود sensor بالنتيجة مع signature وsequence number. أي duplicate أو job موجه إلى sensor آخر يُرفض.

### المرحلة الرابعة: واجهة واحدة

احتفظ بـNext.js كـweb product. انقل صفحات SOC الجديدة إلى مسارات tenant مثل `/t/[tenant]/soc/incidents` و`/t/[tenant]/soc/playbooks` و`/t/[tenant]/soc/mcp`. استخدم TypeScript types مشتركة من OpenAPI أو generated contracts بدل نسخ models يدويًا.

### المرحلة الخامسة: AI مضبوط

استخدم موديلًا واحدًا فقط. اجعله طبقة تحليل واقتراح، وليس منفذًا مباشرًا. يجب أن يقرأ evidence الموثق، ويعيد JSON schema، ويقترح triage أو playbook. لا ينفذ playbook إلا بعد policy check والموافقة والتوقيع والتنفيذ عبر Site Sensor.

## القرار النهائي

اعتمد النسخة الحديثة كـfeature branch ومصدر للتقدم التجاري والـSOC demo. اعتمد النسخة القديمة كمرجع معماري للـproduction. لا تبنِ منتجًا نهائيًا على root Express/Vite server كما هو، ولا تعُد إلى النسخة القديمة وحدها لأنك ستفقد توسعات SOC وMCP التي جعلت الفكرة أكثر تميزًا.

الصورة النهائية التي أنصح بها هي منصة واحدة باسم Sanad تجمع IT Operations وSOC Analysis وAuthorized Security Assessment وAI Copilot وPartner Hub. الواجهة تكون Next.js وTypeScript. الـcontrol plane والـWindows integrations تكون `.NET`. قاعدة البيانات تكون PostgreSQL مع RLS. الـSite Sensor يكون `.NET Windows Service`. ويظل كل إجراء تغييري محكومًا بموافقة قابلة للتدقيق وsigned job وrollback.

## المصادر المحلية ومراجع المشروع

- النسخة الحديثة المفحوصة: `/tmp/TESTTT`، commit `181c68b`، والمستودع [Georgekarm/TESTTT](https://github.com/Georgekarm/TESTTT).
- النسخة القديمة المفحوصة: `/tmp/ITTOOL/IT TOOL`، commit `0cf20d3`، والأرشيف المرفق `ITTOOL.rar`، والـremote المسجل `https://github.com/Georgekarm/IT_TOOL.git`.
- وثائق المعمارية داخل النسختين: `MASTER_BLUEPRINT.md` و`Report.md`.
