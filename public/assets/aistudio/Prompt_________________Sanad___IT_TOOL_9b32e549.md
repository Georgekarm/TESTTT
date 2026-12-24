# Prompt جاهز لدمج نسختي Sanad / IT TOOL

أنت تعمل الآن على النسخة الحديثة من مشروع Sanad / IT TOOL الموجودة في:

```text
/tmp/TESTTT
```

هناك نسخة أقدم من المشروع موجودة في:

```text
/tmp/ITTOOL/IT TOOL
```

المطلوب هو بناء **نسخة MVP واحدة قوية ومنظمة** تجمع أفضل ما في النسخة الحديثة وأفضل ما في النسخة القديمة، بدون فقدان الـfeatures أو الـbusiness logic أو الرؤية التجارية للمشروع.

لا تتعامل مع المهمة على أنها مجرد copy/paste بين مجلدين. اعتبر النسخة الحديثة هي نقطة البداية الحالية، واعتبر النسخة القديمة مصدرًا لاستعادة التصميم والـproduction architecture والأجزاء التي أصبحت أضعف أو أقل اتساقًا في النسخة الحديثة.

---

## 1. الهدف التجاري الذي يجب ألا يتغير

المنتج النهائي اسمه Sanad، وهو منصة واحدة تجمع:

1. **IT Operations Platform** للشركات وMSPs.
2. إدارة ومراقبة Active Directory وUsers وGroups وOUs وGPOs.
3. إدارة Network وFirewall وBackup وCompliance وReports.
4. **SOC Analysis** يشمل incidents وtriage وIOC hunt وplaybooks وalerts.
5. **Authorized Security Assessment / Pentest Workspace** للاستخدام المصرح به فقط.
6. **AI Copilot واحد** لتحليل الأدلة وشرح المخاطر واقتراح الإجراءات، وليس لتنفيذ أوامر مباشرة بدون ضوابط.
7. **Partner Hub** يربط العملاء بشركاء IT وMSP وsecurity providers.
8. Multi-tenant SaaS بحيث يستطيع MSP إدارة عدة شركات وعملاء من لوحة واحدة.

لا تغيّر هذه الرؤية. لا تحول المنتج إلى مجرد dashboard أو مجرد SOC tool. المطلوب هو نظام واحد يضم IT management وSOC وauthorized assessment وAI وPartner Hub.

---

## 2. القرار المعماري المطلوب

اعتمد هذا التقسيم كقاعدة نهائية:

```text
Next.js + React + TypeScript
        |
        | HTTPS / authenticated typed APIs
        v
.NET Control Plane / API / Workers
        |
        | signed jobs + approvals + audit trail
        v
.NET Windows Site Sensor
        |
        v
Active Directory / GPO / Windows / Firewall / Backup / Network
```

### دور TypeScript

TypeScript تبقى موجودة ولا يتم حذفها. استخدمها أساسًا في:

- Web UI.
- MSP dashboard.
- SOC screens.
- Forms وclient-side validation.
- API client وshared types.
- Prototype أو BFF محدود إذا كان هناك سبب واضح.

لا تجعل TypeScript بديلًا عن `.NET` في التعامل الحساس مع Windows وAD وGPO وSite Sensor والتنفيذ الأمني.

### دور .NET

اجعل `.NET` هو المصدر الرسمي للـbackend الحساس:

- Authentication وauthorization.
- Tenant isolation.
- PostgreSQL repositories.
- SOC domain.
- MCP governance.
- Approval workflow.
- Audit ledger.
- Workers وbackground jobs.
- Windows Site Sensor.
- AD/GPO/PowerShell/Firewall integrations.
- Signed action execution وrollback.

---

## 3. ما الذي نحتفظ به من النسخة الحديثة؟

ابدأ من النسخة الحديثة، واحتفظ بالـfeatures التالية لأنها تمثل التوسع التجاري المطلوب:

### SOC

احتفظ وادمج بشكل production:

- SOC incidents.
- Incident triage.
- Incident status transitions.
- IOC hunt.
- SOC playbooks.
- Alerts وfindings.
- Evidence timeline.
- SOC reports.

يجب أن تكون هذه أجزاء حقيقية من domain modules، وليست functions متجمعة داخل ملف واحد كبير.

### MCP Governance

احتفظ بالآتي، ولكن انقله إلى backend منظم:

- MCP protocol contracts.
- JSON-RPC validation.
- Tool allowlist.
- MCP invocation history.
- Tool permissions.
- Tenant access checks.
- Audit logging لكل invocation.

أي MCP tool يجب أن يكون محددًا في allowlist. ممنوع تنفيذ arbitrary shell commands أو raw PowerShell أو raw SQL من خلال MCP.

### Security Guards

احتفظ بالـvalidators الموجودة في النسخة الحديثة وطوّرها:

- Password validation.
- TOTP validation وreplay protection.
- Session verification.
- SSRF protection.
- Path traversal protection.
- LDAP escaping.
- CSV formula injection protection.
- PowerShell script analysis.
- Custom GPO validation.
- Webhook URL validation.
- Tenant authorization.
- ActionCode allowlist.

لكن لا تكتفِ باختبارات TypeScript فقط. يجب أن تكون القواعد الحساسة موجودة أيضًا في `.NET` backend حتى لا يستطيع مستخدم تجاوزها باستدعاء API مباشر.

### Firewall وDigital Twin

احتفظ بالميزات الموجودة في النسخة الحديثة مثل:

- Multi-vendor firewall model.
- Firewall anomaly analysis.
- Rule conflict/shadowing analysis.
- Configuration diff.
- Safe CSV export.
- Digital twin simulation.
- Resilience score.
- Compliance evidence export.

اجعل النتائج مبنية على evidence حقيقي عندما يتصل النظام ببيئة العميل. لا تعرض بيانات seed على أنها live production data.

### Site Sensor APIs

احتفظ بفكرة:

- Sensor enrollment.
- Heartbeat.
- Sensor job queue.
- Job status.
- Job completion.
- Sensor revocation.

لكن يجب أن تكون هذه العمليات مرتبطة بالـ`.NET Site Sensor` الحقيقي، وليس مجرد تغييرات state في JavaScript أو SQLite.

---

## 4. ما الذي نستعيده من النسخة القديمة؟

استخدم النسخة القديمة كمصدر لاستعادة هذه الأجزاء:

### Modular .NET architecture

احتفظ بهيكل:

```text
src/BuildingBlocks
src/Contracts.Agent
src/Modules
src/Hosts
src/Agent
tests
src/Web/sanad-web
```

حافظ على الفصل بين:

- Contracts.
- Application logic.
- Infrastructure.
- API hosts.
- Workers.
- Agent.
- Tests.

لا تضع كل business logic في `server.ts` واحد.

### Next.js كواجهة المنتج الرسمية

النسخة القديمة تحتوي على Next.js tenant dashboard وصفحات:

- MSP.
- Partners.
- Assessment.
- Approvals.
- Directory.
- GPO.
- Firewall.
- Network.
- Backup.
- Compliance.
- Findings.
- Reports.
- Copilot.
- Sensors.
- CEO view.

احتفظ بهذه الواجهة، وانقل إليها شاشات SOC وMCP الجديدة من النسخة الحديثة. لا تجعل المنتج النهائي يحتوي على واجهتين متكررتين، واحدة Next.js وواحدة Vite، إلا مؤقتًا أثناء migration.

### PostgreSQL وRLS

استعد التصميم الإنتاجي الموجود في النسخة القديمة:

- PostgreSQL هو مصدر الحقيقة.
- كل جدول tenant-aware يحتوي على `tenant_id`.
- تفعيل `ENABLE ROW LEVEL SECURITY` و`FORCE ROW LEVEL SECURITY`.
- لا يملك runtime user صلاحية `BYPASSRLS`.
- Tenant context يضبط داخل transaction.
- اختبار IDOR وcross-tenant access.

لا تعتمد على SQLite أو in-memory state في النسخة النهائية. يمكن الاحتفاظ بهما فقط للـdemo المحلي والاختبارات السريعة، مع فصل واضح يمنع استخدامهما في production.

### Site Sensor

استعد من النسخة القديمة:

- `.NET Windows Service`.
- `ReadOnlyAssessor` كـdefault mode.
- `DelegatedOperator` فقط بعد تفعيل صريح وسياسات واضحة.
- Local encrypted buffer.
- DPAPI أو Windows protected storage.
- Signed requests.
- Nonce وexpiry.
- Sequence numbers.
- Compiled ActionCode handlers.
- Least privilege.

لا تجعل الويب ينفذ مباشرة على AD أو Windows. الويب يطلب job، والـbackend يوقعه، والـsensor يتحقق منه وينفذه إذا كان مسموحًا.

### Approval workflow

استعد فكرة الـ3 locks، لكن أصلحها بالكامل:

1. Platform policy signature.
2. Authenticated user approval.
3. Second distinct authenticated approver أو Passkey مختلف، حسب risk tier.

لا تقبل `isSecondApprover` أو `secondApproverName` كدليل على وجود شخص ثانٍ. يجب أن يكون الـsecond approver:

- User account مختلفًا عن requester.
- Authenticated فعلًا.
- مرتبطًا بـtenant نفسه.
- لديه permission مناسبة.
- يستخدم Passkey أو WebAuthn أو MFA موثقًا.
- محفوظًا في audit ledger.

---

## 5. ما الذي لا يجب دمجه كما هو؟

### لا تدمج root server.ts كملف production واحد

الـ`server.ts` الموجود في النسخة الحديثة مفيد كـprototype وdemo، لكنه كبير ويجمع auth وtenancy وapprovals وfirewall وGPO وSOC وsensor APIs.

قم بتقسيمه إلى modules وcontrollers وservices وrepositories داخل `.NET`. إذا احتجت إلى إبقائه مؤقتًا، اجعله adapter أو BFF رقيقًا يستدعي API الرسمي، ولا تكرر فيه business rules.

### لا تنقل SQLite أو seed state إلى production

يمكن استخدام seed data للـdemo فقط. يجب أن تكون كل شاشة تميز بوضوح بين:

- Demo data.
- Live tenant data.
- Assessment evidence.
- SOC evidence.

### لا تنقل ملفات build أو caches

ممنوع إدخال أي من الآتي في source أو commit النهائي:

```text
.next
.next-prod
node_modules
bin
obj
.nuget
packages
dist
coverage
cache files
local database files
logs
.env
```

أنشئ `.gitignore` موحدًا، ونظف المستودع، ولا تستخدم الملفات المولدة كدليل على أن feature تعمل.

---

## 6. Security requirements غير القابلة للتفاوض

### Secrets وEnvironment variables

- لا تضع أي password أو API key أو JWT secret أو database credential في source.
- لا تعرض secrets في frontend bundle أو logs أو error messages.
- استخدم `.env.example` بأسماء فقط وقيم placeholder.
- استخدم secret manager أو environment variables في deployment.
- لا تسمح للـfrontend بقراءة server-only secrets.
- لا تجعل endpoint يعيد database connection string أو internal file paths أو stack traces.

### API security

لا يمكن جعل API “مخفية” بشكل مطلق. الحل الصحيح هو أن تكون API غير قابلة للاستخدام بدون حماية:

- لا تعتمد على إخفاء endpoint أو تغيير اسمه.
- Authentication إلزامي لكل private endpoint.
- Authorization وtenant isolation إلزاميان.
- استخدم short-lived access tokens وrefresh rotation عند الحاجة.
- أضف rate limiting للـlogin وregistration وwebhooks وexpensive actions.
- أضف request size limits.
- استخدم strict CORS.
- استخدم security headers وsecure cookies عند استخدام cookies.
- لا تعرض تفاصيل داخلية في 404 و500 responses.
- افصل public health endpoint عن admin diagnostics.
- وثّق API داخليًا عبر OpenAPI لكن لا تعرض admin/debug routes للعامة.

### Input validation

كل input من المستخدم أو sensor أو webhook غير موثوق حتى يمر validation:

- Validate type.
- Validate length.
- Validate format.
- Validate allowed values.
- Normalize قبل المقارنة.
- Sanitize قبل العرض.
- Escape حسب السياق.
- لا تستخدم string concatenation في SQL أو LDAP أو shell commands.
- استخدم parameterized queries.
- لا تسمح raw command execution.
- استخدم ActionCode allowlist.

### Sensor وjob security

كل job يجب أن يحتوي على:

- `jobId`.
- `tenantId`.
- `sensorId`.
- `actionCode`.
- `canonicalPayloadHash`.
- `nonce`.
- `issuedAt`.
- `expiresAt`.
- `requiredApprovalLevel`.
- `signature`.

يجب أن يرفض الـsensor:

- Job موجهًا إلى sensor آخر.
- Job منتهي الصلاحية.
- Job تم استخدامه من قبل.
- Job غير موقع.
- Job خارج allowlist.
- Job من tenant مختلف.
- Job لا يطابق الحالة الحالية.

كل completion يجب أن يكون one-time state transition، ويجب حفظ signature وsequence number وexecution result في audit ledger.

### Audit وrollback

كل عملية حساسة يجب أن تسجل:

- من طلبها.
- من وافق عليها.
- ما هو الهدف.
- ما هو ActionCode.
- ما هو evidence السابق.
- ما هو التغيير.
- النتيجة.
- الوقت.
- sensor المستخدم.
- correlation ID.
- rollback snapshot إن أمكن.

لا تغيّر tenant state قبل اكتمال authorization والموافقة والتحقق من sensor execution. لا تعتبر mutation في database دليلًا على نجاح التنفيذ الحقيقي.

---

## 7. Business logic يجب الحفاظ عليه

لا تحذف أو تغير هذه القواعد:

- MSP يستطيع إدارة أكثر من tenant.
- كل tenant معزول عن الآخر.
- العميل يستطيع استخدام IT management بدون تفعيل AI.
- SOC يعمل بالـevidence والـrules وليس بتخمين AI فقط.
- Authorized assessment لا يعمل إلا داخل scope مصرح به.
- AI يقترح ويشرح ولا ينفذ مباشرة.
- كل remediation عالية الخطورة تحتاج approval.
- Site Sensor يبدأ Read-Only.
- التغيير يمر عبر compiled action handlers.
- توجد dry-run قبل التنفيذ.
- توجد audit trail.
- توجد rollback حيث يسمح نوع العملية.
- Partner Hub منفصل عن صلاحيات tenant operations.
- CEO يرى business reports، بينما engineer يرى technical evidence.
- Security findings تظهر معها evidence وseverity وrecommended action.
- المنصة تعمل حتى لو كان AI غير متاح.

---

## 8. المطلوب منك قبل تعديل الكود

نفذ هذه الخطوات بالترتيب:

1. افحص النسخة الحديثة كاملة، مع استبعاد build artifacts وcaches.
2. افحص النسخة القديمة كاملة، مع استبعاد build artifacts وcaches.
3. أنشئ inventory للملفات والـmodules والـroutes والـpages والـtests.
4. أنشئ جدولًا يوضح لكل feature:
   - هل هي في القديمة؟
   - هل هي في الحديثة؟
   - أي تنفيذ أفضل؟
   - أين يجب أن تعيش في architecture الجديدة؟
5. لا تبدأ merge قبل كتابة خطة migration قصيرة.
6. لا تحذف أي feature لأنك لم تجدها بسرعة. ابحث في modules وcontracts وpages والوثائق والاختبارات.
7. لا تعتبر compiled artifacts دليلًا على أن الكود الأصلي production-ready.
8. حافظ على Git history واضحًا، واستخدم commits صغيرة مفهومة.

---

## 9. شكل الـMVP النهائي المطلوب

يجب أن يحتوي الـMVP على الأقل على:

### Identity وtenancy

- Signup وlogin.
- MFA/TOTP أو Passkey foundation.
- Roles.
- MSP fleet.
- Tenant isolation.
- Audit events.

### IT management

- Directory overview.
- AD/GPO assessment.
- Firewall assessment.
- Network radar.
- Backup view.
- Findings.
- Approvals.
- Reports.
- Site Sensor enrollment وheartbeat.

### SOC

- Incidents list.
- Incident detail.
- Triage.
- IOC hunt.
- Playbook catalog.
- Evidence timeline.
- SOC audit history.
- MCP governance page.

### Authorized assessment

- Define scope.
- Record authorization.
- Run read-only assessment.
- Store findings.
- Produce report.
- Prevent actions خارج scope.

### AI Copilot

- Explain finding.
- Correlate evidence.
- Summarize incident.
- Suggest playbook.
- Produce schema-validated output.
- Never run privileged action directly.

### Partner Hub

- Partner application.
- Service request.
- Partner assignment.
- Visibility and approval boundaries.

---

## 10. Definition of done

لا تعتبر المهمة مكتملة إلا إذا تحققت الشروط التالية:

- يوجد backend رسمي واحد أو gateway واضح لا يكرر business logic.
- توجد واجهة web رسمية واحدة، والأفضل Next.js + TypeScript.
- لا توجد secrets في repository أو frontend bundle.
- لا توجد build artifacts أو caches في source.
- private APIs تحتاج authentication وauthorization.
- tenant isolation مختبر ضد IDOR وcross-tenant access.
- second approval مربوط بمستخدم مختلف موثق، وليس باسم من request body.
- sensor job مربوط بـtenant وsensor وnonce وexpiry وone-time completion.
- لا يتم اعتبار database mutation تنفيذًا ناجحًا قبل تأكيد sensor.
- PostgreSQL وRLS هما التصميم الإنتاجي.
- SQLite وseed data محصوران في demo/test.
- SOC وIT وassessment وPartner Hub كلها موجودة في نفس المنتج.
- AI واحد ومساعد، وليس منفذًا مباشرًا.
- توجد tests للـsecurity وdomain rules وtenant isolation.
- `npm run lint` ينجح.
- `npm run build` ينجح.
- .NET build وtests ينجحان عندما يتوفر .NET SDK.
- يوجد README يشرح كيف يشغل developer النسخة الموحدة.
- يوجد migration document يشرح ما تم نقله من القديمة وما تم الإبقاء عليه من الحديثة.

---

## 11. طريقة التعامل مع العمل online وoffline

اعتبر Git هو مصدر الحقيقة الوحيد. لا تعمل على نسختين مستقلتين بدون مزامنة.

استخدم workflow مشابهًا:

```text
main
 └── integration
      ├── feature/soc-mcp
      ├── feature/site-sensor
      ├── feature/frontend-next
      └── feature/security-hardening
```

القواعد:

- لا تستخدم نفس branch لتعديلات online وoffline في نفس الوقت.
- قبل بدء العمل نفذ `git pull` أو استخدم branch محدثًا.
- بعد نهاية كل جزء نفذ commit برسالة واضحة.
- ادفع commit إلى remote قبل الانتقال لجهاز آخر.
- لا تعتمد على ملفات موجودة فقط في جهاز واحد.
- لا تستخدم archive كنسخة عمل مستمرة بعد الدمج.
- إذا حدث conflict، حلّه حسب هذا الـprompt والـbusiness logic، وليس حسب “آخر ملف تم حفظه”.
- بعد كل merge نفذ lint وbuild والاختبارات.
- احتفظ بـmigration log يوضح الملفات التي تم نقلها أو إعادة كتابتها.

لا تقل إن العمل مكتمل لمجرد أن الصفحة تفتح. العمل مكتمل فقط عندما تعمل feature من UI إلى API إلى database أو sensor مع authorization وaudit trail.

---

## المطلوب في ردك الأول قبل كتابة أي كود

أرسل لي أولًا:

1. جدول مقارنة بين النسخة الحديثة والقديمة.
2. قائمة features التي ستبقى كما هي من الحديثة.
3. قائمة features أو architecture التي ستُستعاد من القديمة.
4. قائمة الملفات التي ستُعاد كتابتها أو نقلها.
5. خطة migration على مراحل.
6. مخاطر الدمج، خصوصًا security وtenant isolation وduplicate business logic.
7. Definition of done مطابقًا لما ورد هنا.

لا تغيّر الكود قبل أن تعرض هذه الخطة. بعد الموافقة على الخطة، نفذ الدمج تدريجيًا، واختبر كل مرحلة، واذكر بوضوح أي feature لم تستطع نقلها ولماذا.
