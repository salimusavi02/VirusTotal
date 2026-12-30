**نسخهٔ نیازمندی‌ها: ۱.۶**

**تاریخ بازنگری:** ۳۰ دسامبر ۲۰۲۶
**وضعیت:** مبنای پیاده‌سازی MVP
**زبان:** فارسی / English terms where necessary

---

## ۱. Project Charter

### ۱.۱. نام پروژه
**VirusTotal Core**  
یک Python Package مستقل، توسعه‌پذیر و قابل استفاده مجدد برای مدیریت تعامل با VirusTotal API (نسخه ۳).

### ۱.۲. چشم‌انداز
ایجاد یک هسته مرکزی (Core) که بتواند:
- فایل یا Hash را دریافت کند
- با VirusTotal ارتباط برقرار کند
- گزارش‌ها را استانداردسازی کند
- فایل را با تأیید صریح کاربر آپلود کند
- وضعیت تحلیل‌ها را به‌صورت قابل اعتماد پیگیری کند

و در عین حال **کاملاً مستقل از رابط کاربری** باشد تا در آینده بدون تغییر منطق اصلی، CLI، UI دسکتاپ یا ماژول Django به آن متصل شود.

### ۱.۳. اهداف اصلی (فازبندی‌شده)

#### **فاز ۱ – MVP (Minimal Viable Product)**
1. پیاده‌سازی هسته کامل با قابلیت‌های:
   - Hash Lookup
   - Lookup فایل از طریق Hash محاسبه‌شده
   - Refresh Report
   - Upload (با تأیید صریح کاربر)
   - Polling وضعیت تحلیل
2. ذخیرهٔ metadata درخواست‌ها و آخرین نتیجهٔ استانداردشده در SQLite، همراه با Cache
3. ارائه CLI ساده به‌عنوان اولین مصرف‌کننده
4. جداسازی Core از CLI و نگه‌داشتن مرزهای توسعه‌پذیر

#### **فاز ۲ – V2 (Full Feature)**
1. Re-analyze کامل
2. History کامل Analysis History و Request History
3. CLI کامل (تمام دستورات)
4. استانداردسازی عمیق نتایج (Engine Results، Tags و …)
5. مدیریت کامل Polling scheduler
6. پشتیبانی از چند API Key و مهاجرت به PostgreSQL (اختیاری)

### ۱.۴. ذی‌نفعان
- توسعه‌دهنده اصلی (Owner)
- مصرف‌کنندگان آینده: CLI، UI، Django Admin/Panel

### ۱.۵. معیارهای موفقیت MVP
- تمام قابلیت‌های فاز ۱ MVP با موفقیت کار کنند.
- با اجرای دوبارهٔ CLI، پیگیری Analysisهای نیمه‌تمام از وضعیت ذخیره‌شده از سر گرفته شود.
- برای یک Hash حداکثر یک Analysis فعال وجود داشته باشد؛ Requestهای تکراری به همان Analysis ارجاع دهند.
- Upload فقط با تأیید آگاهانه کاربر انجام شود.
- خروجی CLI در دو قالب Human-readable و JSON.
- هسته کاملاً مستقل از CLI باشد.

### ۱.۶. محدودیت‌های کلیدی
- استفاده از VirusTotal API v3. سقف‌های ۴ درخواست در دقیقه و ۵۰۰ درخواست در روز، پیش‌فرض قابل تنظیم‌اند و باید با سهمیهٔ واقعی حساب تطبیق داده شوند.
- هر فایل یا شاخصی که از طریق API ارسال یا پرس‌وجو شود ممکن است به Dataset عمومی VirusTotal افزوده و برای جامعه در دسترس شود؛ دادهٔ حساس، محرمانه یا حاوی PII نباید پرس‌وجو یا آپلود شود.
- پیش از نخستین درخواست شبکه، رضایت آگاهانهٔ کاربر برای اشتراک‌گذاری با VirusTotal لازم است؛ رضایت در تنظیم محلی ذخیره و با گزینهٔ CLI قابل لغو است.
- استفاده تجاری از Public API ممنوع است.

### ۱.۷. مراجع رسمی API
- [Upload a file](https://docs.virustotal.com/reference/files-scan): آپلود تا آستانهٔ ۳۲ MB از `POST /files`؛ برای فایل بزرگ‌تر باید Upload URL گرفته شود.
- [Get a URL for uploading large files](https://docs.virustotal.com/reference/files-upload-url): `GET /files/upload_url` برای دریافت URL یک‌بارمصرف؛ سقف مستند API تا ۶۵۰ MB است و MVP حداکثر ۱۰۰ MiB می‌پذیرد. این مرجع همچنین هشدار می‌دهد IoCهای پرس‌وجوشده/ارسال‌شده ممکن است عمومی شوند.
- API Base URL: `https://www.virustotal.com/api/v3`; API key در header با نام `x-apikey`.

---

## ۲. Scope / Out of Scope (فازبندی‌شده)

### ۲.۱. In Scope (MVP – فاز ۱)
- دریافت Hash (MD5 / SHA-1 / SHA-256) و فایل محلی
- اعتبارسنجی فایل، محاسبه Hash، استخراج مشخصات و ذخیره‌سازی نسخه فیزیکی
- Hash Lookup (از جمله Hash محاسبه‌شده از فایل)، Refresh Report
- Upload فایل با تأیید صریح کاربر
- Polling وضعیت تحلیل (`queued` / `in_progress` / `completed` / `failed`)
- Cache قوی + جلوگیری از درخواست‌های تکراری فعال
- Retry هوشمند برای خطاهای قابل بازیابی
- بازیابی pollingهای موعددار پس از Restart و اجرای دوبارهٔ CLI
- CLI ساده (Human-readable + JSON)
- ذخیره‌سازی در SQLite + File Storage بر اساس Request ID
- پشتیبانی از چند فایل و Hash در یک Request واحد؛ هر محتوای یکتا جداگانه بررسی می‌شود
- `Folder-per-Request storage` (نسخه‌های فایل و manifest هر Request در `storage/requests/REQ-xxxxxx/`؛ آخرین گزارش استانداردشده در Cache دیتابیس)
- قرارداد داده و State Machine مشخص برای Requests, Files, Hashes, Analyses و Cache

### ۲.۲. Out of Scope (MVP – فاز ۱)
- Re-analyze کامل
- تاریخچهٔ کامل گزارش‌های Analysis (فقط آخرین گزارش در Cache؛ metadata درخواست‌ها حفظ می‌شوند)
- استانداردسازی عمیق (Engine Results، Tags و …)
- CLI کامل (فقط دستورات پایه)
- مدیریت کامل Polling scheduler (فقط polling ساده)
- پشتیبانی از چند API Key
- استفاده از Background Worker پیشرفته
- مهاجرت به PostgreSQL
- پشتیبانی از API v2
- تحلیل رفتاری (Sandbox) و قابلیت‌های Premium
- عملیات مدیریتی حذف
- Audit Log جداگانه

### ۲.۳. In Scope (V2)
- Re-analyze کامل
- History کامل Analysis History
- CLI کامل
- استانداردسازی کامل نتایج
- مدیریت کامل Polling scheduler
- پشتیبانی از چند API Key و مهاجرت به PostgreSQL (اختیاری)

### ۲.۴. Out of Scope (V2)
- هر چیز دیگری که در MVP حذف شده (مگر درخواست صریح)
- ذخیره یا انتشار پاسخ خام VirusTotal (در همهٔ فازها)

---

## ۳. Functional Requirements (فازبندی‌شده)

### ۳.۱. دریافت ورودی و پردازش فایل (فاز ۱)
| شناسه | نیازمندی |
|-------|---------|
| **FR-001** | سیستم باید Hashهای MD5، SHA-1 و SHA-256 و فایل‌های محلی را به‌عنوان ورودی بپذیرد. Hash ورودی باید از نظر الگوریتم، طول و نویسه‌های hex اعتبارسنجی و به حروف کوچک نرمال شود. |
| **FR-002** | هر اجرای `scan`, `report` یا `report --refresh` یک Request ایجاد می‌کند؛ Upload فقط با `--confirm` یک Request ایجاد می‌کند. Request می‌تواند Hash، یک فایل یا چند Hash/فایل داشته باشد؛ هر Hash یکتا در آن یک واحد پردازش مستقل است. Preview-only در Upload و `status` Request جدید نمی‌سازند. |
| **FR-003** | برای هر فایل محلی، سیستم باید وجود فایل، قابل‌خواندن و regular-file بودن آن و حداکثر اندازه را بررسی کند؛ سپس MD5، SHA-1 و SHA-256 را با خواندن streaming محاسبه کند. |
| **FR-004** | سقف پیش‌فرض هر فایل `104857600` بایت (۱۰۰ MiB) است و با `MAX_FILE_SIZE` قابل تغییر است، اما مقدار تنظیم‌شده نباید از بیشینهٔ فعلی VirusTotal (۶۵۰ MB طبق مرجع رسمی) بیشتر باشد. سقف تجمیعی جداگانه‌ای تعریف نمی‌شود؛ کمبود فضای دیسک باید خطای روشن ایجاد کند. |
| **FR-005** | برای هر فایل، نام پایه، اندازه برحسب بایت، MIME Type حاصل از تشخیص بر پایهٔ نام فایل، و مسیر نسبی ذخیره‌سازی ثبت شود. مسیر در DB/manifest/JSON همیشه با `/` و بدون مسیر مطلق یا `..` باشد. اگر MIME قابل تشخیص نیست، مقدار آن `null` باشد. مسیر مبدأ روی سیستم کاربر ذخیره نشود. |
| **FR-006** | یک نسخهٔ فیزیکی از هر فایل برای هر Request در `storage/requests/REQ-xxxxxx/original_files/` ذخیره شود. نام مقصد باید تولیدشده و امن باشد تا نام تکراری یا مسیر ورودی باعث overwrite/path traversal نشود؛ نام اصلی فقط metadata است. |
| **FR-007** | برای هر Request یک پوشه با شناسهٔ یکتا `REQ-xxxxxx` ساخته شود؛ فایل‌ها در `original_files/` و `manifest.json` با فیلدهای `schema_version`, `request_id`, `request_type`, `status`, `created_at`, `updated_at`, `files` و `analyses` در همان پوشه قرار گیرند. `files` فقط metadata/Hash/مسیر نسبی و `analyses` فقط ID/Hash/وضعیت/error code دارد؛ گزارش snapshot نمی‌شود. Manifest هنگام ایجاد Request و تغییر وضعیت به‌صورت atomic به‌روزرسانی شود. آخرین گزارش استانداردشده فقط در Cache SQLite است؛ پاسخ خام API ذخیره نشود. |
| **FR-008** | تمام ورودی‌های فایل در یک Request با هم اعتبارسنجی شوند؛ خطای اعتبارسنجی یک ورودی مانع ایجاد عملیات نیمه‌کاره برای بقیه می‌شود. در صورت شکست ذخیره‌سازی، اگر DB در دسترس است Request به‌عنوان failed ثبت و فایل ناقص باقی‌مانده پاک‌سازی شود. |

### ۳.۲. مدیریت چرخه بررسی (فاز ۱)
| شناسه | نیازمندی |
|-------|---------|
| **FR-010** | Hash Lookup و File Lookup یک عملیات‌اند: برای فایل محلی از SHA-256 محاسبه‌شده و برای ورودی Hash از همان Hash معتبر VirusTotal API v3 گزارش فایل را با `GET /files/{hash}` درخواست کند. |
| **FR-011** | `report <hash>` ابتدا Cache تازه را برگرداند؛ گزینهٔ `--refresh` باید Cache را دور بزند و گزارش را از API واکشی کند. فراخوانی شبکه فقط پس از رضایت اشتراک‌گذاری انجام شود. |
| **FR-012** | پاسخ موفقِ «گزارش موجود نیست» (HTTP 404 برای Lookup) خطای سیستمی نیست؛ نتیجه با `report_found=false` و وضعیت عملیات `completed` ثبت شود و Upload به کاربر پیشنهاد شود. |
| **FR-013** | Re-analyze خارج از MVP است. Refresh به معنی گرفتن گزارش تازه است و نباید تحلیل جدیدی را در VirusTotal آغاز کند. |
| **FR-014** | هر فراخوانی API از محدودکنندهٔ سراسری سهمیه و بررسی رضایت اشتراک‌گذاری عبور کند؛ عملیاتِ منتظر سهمیه بماند و درخواست بدون رضایت ارسال نشود. |
| **FR-015** | Upload خودکار ممنوع است. در صورت نبود گزارش، پیشنهاد Upload داده شود؛ Upload فایل مشخص فقط با `--confirm` صریح انجام شود. |
| **FR-016** | API Client از `https://www.virustotal.com/api/v3` استفاده و API key را فقط در header `x-apikey` بفرستد؛ Lookup با `GET /files/{hash}` و polling با `GET /analyses/{analysis_id}` انجام شود. |
| **FR-017** | وضعیت VirusTotal `queued` به `queued`، `in-progress` به `in_progress` و `failed` به `failed` نگاشت شود. پس از `completed`، گزارش فایل با `GET /files/{sha256}` واکشی و سپس Analysis محلی `completed` شود. |
| **FR-018** | پاسخ API با ساختار/وضعیت ناشناخته به‌صورت خطای استاندارد `api_error` ثبت و Analysis را `failed` کند؛ بدنهٔ خام ذخیره نشود. 401/403 خطای دائمی‌اند و retry نمی‌شوند. |
| **FR-019** | اگر واکشی گزارش فایل بلافاصله پس از `completed` شدن Upload پاسخ 404 داد، همان GET با سیاست Retry تکرار شود؛ پس از اتمام تلاش‌ها Analysis با `report_not_ready` به `failed` برسد و Cache قبلی حفظ شود. |

### ۳.۳. مدیریت Upload (فاز ۱)
| شناسه | نیازمندی |
|-------|---------|
| **FR-020** | قبل از پیشنهاد Upload، برای Hash فایل Lookup انجام شود؛ اگر گزارش موجود است، دستور Upload عادی آن را ارسال نکند. |
| **FR-021** | Upload فقط برای فایل ذخیره‌شده در Request و مشخص‌شده با `request-id` و SHA-256 آن مجاز است؛ Hash تنها به‌تنهایی برای Upload کافی نیست. |
| **FR-022** | پیش از ارسال، CLI نام اصلی، اندازه، SHA-256 و هشدار عمومی‌شدن فایل را نمایش دهد. بدون `--confirm` هیچ بایتی ارسال نشود؛ با `--confirm` همان نمایش باید پیش از آغاز ارسال روی stdout انجام شود. |
| **FR-023** | بلافاصله پیش از ارسال، SHA-256 نسخهٔ ذخیره‌شده دوباره محاسبه شود. نبودن فایل یا عدم تطابق Hash باید Upload را متوقف و خطای `stored_file_changed` ایجاد کند. |
| **FR-024** | هر Upload تأییدشده یک Request مستقل می‌سازد و فایل را در پوشهٔ همان Request کپی می‌کند. بدنه به‌صورت `multipart/form-data` با فیلد `file` ارسال شود؛ فایل تا ۳۲ MB با `POST /files` و فایل بزرگ‌تر از ۳۲ MB و حداکثر ۱۰۰ MiB پس از `GET /files/upload_url` به URL یک‌بارمصرف فرستاده شود. API key فقط به API Base URL ارسال شود، نه به میزبان URL یک‌بارمصرف؛ URL موقت در DB/log ذخیره نشود. پس از Upload موفق، VirusTotal Analysis ID و وضعیت `queued` در SQLite ذخیره شود؛ وضعیت‌گیری با `GET /analyses/{analysis_id}` و پس از تکمیل با Lookup فایل ادامه یابد. |

### ۳.۴. استانداردسازی نتایج (فاز ۱ – مینیمال)
| شناسه | نیازمندی |
|-------|---------|
| **FR-030** | هیچ پاسخ خام VirusTotal در DB، فایل، JSON خروجی یا log ذخیره نشود. فقط مدل استانداردشدهٔ تعریف‌شده در این سند ذخیره شود. |
| **FR-031** | هر گزارش استانداردشده شامل `schema_version`, `hashes` (MD5/SHA-1/SHA-256), `file` (name, size_bytes, mime_type), `analysis_status`, `statistics` و `verdict` باشد. `Request ID` و شناسهٔ محلی `Analysis ID`/`vt_analysis_id` در Envelope/metadata جداگانه قرار گیرند. |
| **FR-032** | فیلدهای اطلاعاتی ناموجود از VirusTotal باید `null` باشند؛ مقدار شمارشِ واقعاً صفرشده می‌تواند `0` باشد. دادهٔ مفقود هرگز با صفر یا مقدار تخمینی جایگزین نشود. |
| **FR-033** | `verdict` بر اساس آمار معتبر محاسبه شود: `malicious` اگر malicious > 0؛ در غیر این صورت `suspicious` اگر suspicious > 0؛ در غیر این صورت `clean` اگر حداقل یکی از آمارها موجود و malicious/suspicious هر دو صفر باشند؛ اگر آمار موجود نیست `unknown`. |
| **FR-034** | Engine Results، Tags و استانداردسازی عمیق خارج از MVP هستند. |
| **FR-035** | همهٔ تاریخ‌ها در DB و JSON به ISO-8601 UTC با پسوند `Z` ثبت شوند؛ اندازه فایل برحسب بایت و شمارنده‌ها عدد صحیح نامنفی باشند. |

### ۳.۵. Cache و History (فاز ۱ – مینیمال)
| شناسه | نیازمندی |
|-------|---------|
| **FR-040** | Request History شامل metadata عملیات، فایل‌ها/Hashها، زمان‌ها، وضعیت نهایی و کد خطا است و تا حذف دستی DB باقی می‌ماند؛ محتوای کامل گزارش‌های قدیمی نگه‌داری نمی‌شود. |
| **FR-041** | برای هر Hash شناخته‌شده فقط آخرین گزارش استانداردشدهٔ موفق در Cache نگه‌داری شود. گزارش شامل Aliasهای Hash شناخته‌شده باشد و Cache برای همهٔ Aliasهای همان فایل به‌صورت اتمیک به‌روزرسانی شود. Cache در SQLite است؛ پاسخ خام API نیست. |
| **FR-042** | Cache با `CACHE_TTL=21600` ثانیه تازه است. پس از انقضا stale علامت می‌خورد اما حذف نمی‌شود؛ Lookup عادی برای stale را از API تازه می‌کند. |
| **FR-043** | `report` می‌تواند مقدار stale را فقط با نشانگر صریح `cache_status="stale"` برگرداند، اگر واکشی تازه شکست خورد. خطای واکشی هم در خروجی گزارش شود؛ stale نباید به‌عنوان تازه معرفی شود. |
| **FR-044** | Refresh/Upload/Analysis جدید فقط پس از تکمیل موفق و normalization معتبر Cache را جایگزین می‌کند؛ شکست، pending شدن یا Lookup موفقِ بدون گزارش (`report_found=false`) Cache قبلی را حفظ می‌کند. |
| **FR-045** | Request/Analysis metadata به‌صورت دائم نگه‌داری می‌شوند، ولی نسخه‌های قبلی گزارش در تاریخچه ذخیره نمی‌شوند. این جایگزین نیاز قبلی «نگهداری دائمی تمام نتایج» است. |
| **FR-046** | پوشهٔ Request و نسخه‌های ذخیره‌شدهٔ فایل تا پاک‌سازی دستی باقی می‌مانند؛ پاک‌سازی از طریق قابلیت محصول در MVP خارج از دامنه است. |
| **FR-047** | State Machine هر Analysis دقیقاً شامل `queued`, `in_progress`, `completed`, `failed` است. گذار مجاز: `queued → in_progress → completed|failed`; retry می‌تواند `in_progress → queued` برگرداند. `completed` و `failed` terminal هستند. |
| **FR-048** | Cache hit و Lookup با گزارش موجود پس از normalization به `completed` می‌رسند؛ Lookup با پاسخ 404 نیز `completed` است اما `report_found=false` دارد. Polling Upload، `completed` را فقط پس از تکمیل VirusTotal Analysis و واکشی گزارش فایل ثبت می‌کند. |
| **FR-049** | وضعیت Request از Analysisهایش محاسبه می‌شود: همه queued = `queued`؛ حداقل یک فعال = `in_progress`؛ همه completed = `completed`؛ ترکیب completed و failed = `partial_failed`؛ همه failed = `failed`. |

### ۳.۶. مدیریت درخواست‌های تکراری و هم‌زمان (فاز ۱)
| شناسه | نیازمندی |
|-------|---------|
| **FR-050** | Hash هویت‌گذاری‌شده با جفت `(algorithm, lowercase_digest)` است. سیستم Analysis فعال برای همین جفت را تشخیص می‌دهد؛ ادعای یکسان‌بودن Hashهای الگوریتم‌های متفاوت بدون تطبیق شناخته‌شده مطرح نمی‌شود. |
| **FR-051** | حداکثر یک Analysis با وضعیت queued یا in_progress برای هر Hash مجاز است. هر Request جدید طبق FR-002 به Analysis فعال موجود link می‌شود و API call جدید نمی‌سازد؛ خروجی Request ID جدید و Analysis ID فعال را برمی‌گرداند. |
| **FR-052** | تضمین یکتایی بین‌پردازه‌ای با SQLite transaction و unique partial index روی `hash_id` برای statusهای فعال انجام شود؛ محدودیت صرفاً در سطح Python پذیرفته نیست. |
| **FR-053** | هر Request ID از کلید integer یکتای SQLite ساخته و برای نمایش به `REQ-{id:06d}` قالب‌بندی شود؛ شناسهٔ ذخیره‌شده ثابت است و با restart تغییر نمی‌کند. |

### ۳.۷. Retry، سهمیه و بازیابی polling (فاز ۱)
| شناسه | نیازمندی |
|-------|---------|
| **FR-060** | برای هر API operation از نوع Lookup، Refresh یا Poll، تلاش اولیه به‌علاوه حداکثر ۳ retry مجاز است (`RETRY_COUNT=4` کل تلاش‌ها). خطاهای network/timeout، HTTP 408، 429 و 5xx موقت‌اند؛ 4xx دیگر دائمی است، جز 404 در Lookup عادی که نتیجهٔ معتبر «گزارش نیست» است. پاسخ موفق Poll که هنوز `in-progress` است retry محسوب نمی‌شود و شمارنده برای Poll بعدی reset می‌شود. 404 در واکشی گزارش پس از Upload تابع FR-019 است؛ محدودیت امن‌تر Upload در FR-068/069 مقدم است. |
| **FR-061** | برای retry موقت به‌جز 429، backoff نمایی با jitter از ۱۵ ثانیه و سقف ۳۰۰ ثانیه اعمال شود. برای 429، اگر `Retry-After` به‌صورت ثانیه یا HTTP-date معتبر است حداقلِ `max(15 seconds, Retry-After)` رعایت شود؛ در غیر این صورت backoff از ۱۵ ثانیه شروع شود. |
| **FR-062** | API key فقط از متغیر محیطی `VT_API_KEY` خوانده شود؛ در نبود آن، پیام `missing_api_key` نمایش داده شود. مقدار Key هرگز log یا echo نشود. |
| **FR-063** | محدودکنندهٔ سراسری سهمیه در SQLite و به‌صورت اتمیک اعمال شود: پیش‌فرض حداکثر ۴ درخواست API در هر بازهٔ ۶۰ثانیه‌ای و ۵۰۰ درخواست در روز UTC. این اعداد قابل تنظیم‌اند و هر تلاش HTTP، از جمله retry و درخواست Upload URL/ارسال فایل به VirusTotal، یک درخواست حساب می‌شود. |
| **FR-064** | در صورت اتمام سهمیه، عملیات queued می‌ماند و `next_poll_at`/زمان مجاز بعدی ذخیره می‌شود؛ خطای سهمیه نباید باعث retry پرشتاب یا درخواست خارج از محدودیت شود. |
| **FR-065** | Polling پیش‌فرض هر ۲۰ ثانیه انجام شود. تمام Analysisهای queued/in_progress و زمان polling بعدی در SQLite پایدار بمانند. هر اجرای CLI یک نوبت polling برای موارد سررسیدشده انجام می‌دهد؛ هنگامی که CLI خاموش است، اجرای پس‌زمینه تضمین نمی‌شود. |
| **FR-066** | خطای دائمی یا تمام‌شدن retryها، Analysis را `failed` می‌کند و `error_code` و پیام امن و خلاصه ذخیره می‌شود؛ Cache قبلی دست‌نخورده می‌ماند. |
| **FR-067** | بدون رضایت ذخیره‌شده، هیچ Hash یا فایل به VirusTotal ارسال نشود. CLI هشدار عمومی‌بودن شاخص‌ها را نمایش داده و بدون درخواست شبکه متوقف شود؛ با `--accept-public-sharing` ابتدا همان هشدار را نمایش دهد، رضایت را پایدار ثبت و همان عملیات را ادامه دهد. Request و Analysisهای شبکه‌ای در صف باقی بمانند. `--revoke-public-sharing` به‌تنهایی رضایت را حذف می‌کند و با دستور عملیاتی قابل ترکیب نیست؛ رضایت تا زمان لغو معتبر است. Cache تازه و عملیات محلی بدون شبکه به رضایت نیاز ندارند. |
| **FR-068** | Upload فایل به‌صورت خودکار retry نشود، مگر آنکه ثابت باشد اتصال پیش از ارسال هر بایت از بدنه قطع شده است. اگر پس از شروع ارسال، پاسخ گم یا خطای شبکه/HTTP مبهم رخ دهد، Analysis با `failed` و `error_code=upload_result_unknown` ثبت شود؛ ابتدا Lookup انجام شود و Upload مجدد فقط با اجرای آگاهانهٔ دوبارهٔ کاربر و `--confirm` ممکن باشد. |
| **FR-069** | اگر برنامه پس از ارسال فایل و پیش از ذخیرهٔ Analysis ID متوقف شود، در Recovery آن Upload به `failed/upload_result_unknown` تبدیل شود؛ فایل به‌صورت خودکار دوباره ارسال نشود. |

### ۳.۸. قرارداد دادهٔ SQLite (فاز ۱)
| جدول | فیلدهای الزامی و قیود |
|-------|------------------------|
| `requests` | `id INTEGER PRIMARY KEY AUTOINCREMENT`, `request_type` (`scan`,`report`,`refresh`,`upload`), `status` (`queued`,`in_progress`,`completed`,`partial_failed`,`failed`), `created_at`, `updated_at`. شناسهٔ قابل نمایش `REQ-{id:06d}` است. |
| `files` | `id INTEGER PRIMARY KEY AUTOINCREMENT`, `request_id` FK, `original_name`, `size_bytes`, `mime_type NULL`, `storage_relpath`, `created_at`. شناسهٔ قابل نمایش `FIL-{id:06d}` و مسیر relative به `STORAGE_PATH` است. |
| `hashes` | `id INTEGER PRIMARY KEY AUTOINCREMENT`, `algorithm` (`md5`,`sha1`,`sha256`), `digest` lowercase hex؛ قید `UNIQUE(algorithm,digest)`. |
| `file_hashes` | `file_id` FK و `hash_id` FK با قید مرکب `PRIMARY KEY(file_id,hash_id)`؛ فایل می‌تواند سه Hash داشته باشد و Hash یکسان می‌تواند به چند فایل اشاره کند. |
| `analyses` | `id INTEGER PRIMARY KEY AUTOINCREMENT`, `hash_id` FK, `operation` (`lookup`,`refresh`,`upload`), `status` (`queued`,`in_progress`,`completed`,`failed`), `vt_analysis_id NULL`, `attempt_count`, `next_poll_at NULL`, `error_code NULL`, `error_message NULL`, `created_at`, `updated_at`. شناسهٔ داخلی قابل نمایش `ANL-{id:06d}` است؛ `attempt_count` تعداد تلاش‌های API operation جاری/آخر است و با شروع operation بعدی reset می‌شود. |
| `request_analyses` | `request_id` FK و `analysis_id` FK با قید مرکب `PRIMARY KEY(request_id,analysis_id)`؛ Requestهای متعدد می‌توانند به Analysis فعال deduplicateشده ارجاع دهند. |
| `cache` | `hash_id PRIMARY KEY` FK, `normalized_result_json`, `schema_version`, `fetched_at`, `expires_at`. JSON باید با Schema گزارش این سند معتبر باشد و پاسخ خام در آن ممنوع است. |
| `rate_limit_windows` | `bucket_type` (`minute`,`day`), `window_start_utc`, `request_count INTEGER CHECK(request_count>=0)` با `PRIMARY KEY(bucket_type,window_start_utc)`؛ شمارندهٔ اتمیک هر دقیقه/روز UTC. حدها از config خوانده می‌شوند؛ ردیف‌های قدیمی‌تر از ۲ روز قابل پاک‌سازی‌اند. |
| `settings` | `key TEXT PRIMARY KEY`, `value TEXT`, `updated_at`; برای `public_sharing_consent` مقدار `true/false` و زمان رضایت ذخیره شود. رضایت محلی و در سطح نصب است؛ API key ذخیره نمی‌شود. |

قواعد تراکنش: Foreign Keys فعال باشند؛ ساخت Request، Analysis/link و reservation سهمیه در تراکنش‌های SQLite انجام شود. برای جلوگیری از Analysis تکراری، روی `analyses(hash_id)` یک unique partial index برای statusهای `queued` و `in_progress` وجود داشته باشد. اگر Analysis فعال پیدا شد، Request جدید به همان Analysis link شود. برای هر Hash یکتا در هر Request حداکثر یک link ساخته شود؛ چند File می‌توانند به همان Hash اشاره دهند.

### ۳.۹. Re-analyze و پردازش غیرهم‌زمان (فاز ۲)
| شناسه | نیازمندی |
|-------|---------|
| **FR-080** | پس از Re-analyze، Request ID داخلی و VirusTotal Analysis ID ذخیره شود. |
| **FR-081** | وضعیت تحلیل با فاصلهٔ زمانی قابل تنظیم پیگیری شود. |
| **FR-082** | پس از `completed`، گزارش کامل دریافت، استانداردسازی و ذخیره شود. |
| **FR-083** | Cache فقط پس از تکمیل موفق به‌روزرسانی شود. |
| **FR-084** | پس از راه‌اندازی دوبارهٔ مصرف‌کنندهٔ دائمی، پیگیری Analysisهای نیمه‌تمام ادامه یابد. |
| **FR-085** | خطاهای موقت Retry و خطاهای دائمی با وضعیت `failed` ثبت شوند. |

### ۳.۱۰. CLI (فاز ۱ – مینیمال)
| شناسه | نیازمندی |
|-------|---------|
| **FR-070** | executable CLI برابر `vtcore` است. دستورات: `vtcore scan <path-or-hash>...`, `vtcore report <hash> [--refresh]`, `vtcore status <request-id>`, و `vtcore upload <request-id> <sha256> [--confirm]`. گزینه‌های عمومی `--accept-public-sharing` و اجرای مستقل `--revoke-public-sharing` در دسترس باشند. بدون `--confirm` دستور Upload فقط preview می‌دهد و ارسال نمی‌کند. خروجی پیش‌فرض Human-readable جدولی و `--json` در هر دستور خروجی JSON می‌دهد. |
| **FR-071** | `scan` چند ورودی فایل/Hash می‌پذیرد و یک Request می‌سازد؛ ورودی نامعتبر پیش از شروع عملیات API رد شود. |
| **FR-072** | `status` وضعیت ذخیره‌شدهٔ Request و Analysisهایش را نشان می‌دهد و برای مورد سررسیدشده یک نوبت polling انجام می‌دهد. |
| **FR-073** | تمام خروجی‌های JSON از Envelope ثابت زیر پیروی کنند؛ تمام کلیدها حاضر باشند و فیلد ناموجود `null` یا آرایهٔ خالی مطابق Schema باشد. |
| **FR-074** | Exit codeها: `0` برای تکمیل/پذیرش موفق حتی اگر هنوز pending است؛ `1` برای خطای عملیاتی/API، نیاز به رضایت یا Request دارای failed؛ `2` برای usage/ورودی نامعتبر؛ `3` برای خطای ذخیره‌سازی. JSON و Human-readable همان وضعیت و خطا را گزارش کنند. |

Envelope JSON:
```json
{
  "schema_version": "1.0",
  "request_id": "REQ-000123",
  "command": "scan",
  "status": "completed",
  "data": {
    "files": [],
    "analyses": [],
    "report": null,
    "report_found": null,
    "cache_status": null
  },
  "error": null
}
```

`request_id` در خطاهای پیش از ساخت Request برابر `null` است. در Envelope، `pending` یعنی Request دارای Analysis با وضعیت queued یا in_progress است. تمام کلیدهای تعریف‌شده حاضر باشند. Schema الزام‌آور JSON Schema Draft 2020-12:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "request_id", "command", "status", "data", "error"],
  "properties": {
    "schema_version": {"const": "1.0"},
    "request_id": {"oneOf": [{"type": "string", "pattern": "^REQ-[0-9]{6,}$"}, {"type": "null"}]},
    "command": {"enum": ["scan", "report", "status", "upload"]},
    "status": {"enum": ["completed", "pending", "partial_failed", "failed", "error"]},
    "data": {"$ref": "#/$defs/data"},
    "error": {"oneOf": [{"$ref": "#/$defs/error"}, {"type": "null"}]}
  },
  "$defs": {
    "error": {
      "type": "object",
      "additionalProperties": false,
      "required": ["code", "message", "retryable"],
      "properties": {
        "code": {
          "enum": [
            "missing_api_key",
            "public_sharing_consent_required",
            "invalid_hash",
            "file_not_found",
            "file_too_large",
            "rate_limited",
            "network_error",
            "api_error",
            "report_not_ready",
            "stored_file_changed",
            "upload_result_unknown",
            "storage_error"
          ]
        },
        "message": {"type": "string"},
        "retryable": {"type": "boolean"}
      }
    },
    "hashes": {
      "type": "object",
      "additionalProperties": false,
      "required": ["md5", "sha1", "sha256"],
      "properties": {
        "md5": {"oneOf": [{"type": "string", "pattern": "^[0-9a-f]{32}$"}, {"type": "null"}]},
        "sha1": {"oneOf": [{"type": "string", "pattern": "^[0-9a-f]{40}$"}, {"type": "null"}]},
        "sha256": {"oneOf": [{"type": "string", "pattern": "^[0-9a-f]{64}$"}, {"type": "null"}]}
      }
    },
    "file": {
      "type": "object",
      "additionalProperties": false,
      "required": ["file_id", "name", "size_bytes", "mime_type", "storage_path", "hashes"],
      "properties": {
        "file_id": {"type": "string", "pattern": "^FIL-[0-9]{6,}$"},
        "name": {"type": "string"},
        "size_bytes": {"type": "integer", "minimum": 0},
        "mime_type": {"type": ["string", "null"]},
        "storage_path": {"type": "string", "pattern": "^(?!/)(?![A-Za-z]:/)(?!.*(^|/)\\.\\.(/|$)).+$"},
        "hashes": {"$ref": "#/$defs/hashes"}
      }
    },
    "analysis": {
      "type": "object",
      "additionalProperties": false,
      "required": ["analysis_id", "operation", "hash", "status", "vt_analysis_id", "attempt_count", "next_poll_at", "report_found", "cache_status", "error"],
      "properties": {
        "analysis_id": {"type": "string", "pattern": "^ANL-[0-9]{6,}$"},
        "operation": {"enum": ["lookup", "refresh", "upload"]},
        "hash": {
          "type": "object",
          "additionalProperties": false,
          "required": ["algorithm", "digest"],
          "oneOf": [
            {"properties": {"algorithm": {"const": "md5"}, "digest": {"type": "string", "pattern": "^[0-9a-f]{32}$"}}},
            {"properties": {"algorithm": {"const": "sha1"}, "digest": {"type": "string", "pattern": "^[0-9a-f]{40}$"}}},
            {"properties": {"algorithm": {"const": "sha256"}, "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}
          ]
        },
        "status": {"enum": ["queued", "in_progress", "completed", "failed"]},
        "vt_analysis_id": {"type": ["string", "null"]},
        "attempt_count": {"type": "integer", "minimum": 0},
        "next_poll_at": {"type": ["string", "null"], "format": "date-time"},
        "report_found": {"type": ["boolean", "null"]},
        "cache_status": {"oneOf": [{"enum": ["fresh", "stale", "miss"]}, {"type": "null"}]},
        "error": {"oneOf": [{"$ref": "#/$defs/error"}, {"type": "null"}]}
      }
    },
    "report": {
      "type": "object",
      "additionalProperties": false,
      "required": ["schema_version", "hashes", "file", "analysis_status", "statistics", "verdict"],
      "properties": {
        "schema_version": {"const": "1.0"},
        "hashes": {"$ref": "#/$defs/hashes"},
        "file": {
          "type": "object",
          "additionalProperties": false,
          "required": ["name", "size_bytes", "mime_type"],
          "properties": {
            "name": {"type": ["string", "null"]},
            "size_bytes": {"type": ["integer", "null"], "minimum": 0},
            "mime_type": {"type": ["string", "null"]}
          }
        },
        "analysis_status": {"oneOf": [{"enum": ["queued", "in_progress", "completed", "failed"]}, {"type": "null"}]},
        "statistics": {
          "type": "object",
          "additionalProperties": false,
          "required": ["malicious", "suspicious", "harmless", "undetected"],
          "properties": {
            "malicious": {"type": ["integer", "null"], "minimum": 0},
            "suspicious": {"type": ["integer", "null"], "minimum": 0},
            "harmless": {"type": ["integer", "null"], "minimum": 0},
            "undetected": {"type": ["integer", "null"], "minimum": 0}
          }
        },
        "verdict": {"enum": ["malicious", "suspicious", "clean", "unknown"]}
      }
    },
    "data": {
      "type": "object",
      "additionalProperties": false,
      "required": ["files", "analyses", "report", "report_found", "cache_status"],
      "properties": {
        "files": {"type": "array", "items": {"$ref": "#/$defs/file"}},
        "analyses": {"type": "array", "items": {"$ref": "#/$defs/analysis"}},
        "report": {"oneOf": [{"$ref": "#/$defs/report"}, {"type": "null"}]},
        "report_found": {"type": ["boolean", "null"]},
        "cache_status": {"oneOf": [{"enum": ["fresh", "stale", "miss"]}, {"type": "null"}]}
      }
    }
  }
}
```

کدهای `error.code` که MVP الزاماً پشتیبانی می‌کند: `missing_api_key`, `public_sharing_consent_required`, `invalid_hash`, `file_not_found`, `file_too_large`, `rate_limited`, `network_error`, `api_error`, `report_not_ready`, `stored_file_changed`, `upload_result_unknown`, `storage_error`. Lookup ناموجود در data با `report_found=false` بیان می‌شود و به‌تنهایی Envelope error نیست.

### ۳.۱۱. CLI (فاز ۲ – کامل)
تمام دستورات فاز ۱ + Re-analyze + مشاهده تاریخچه کامل + مشاهده وضعیت تحلیل‌های فعال.

---

## ۴. Non-Functional Requirements (فازبندی‌شده)

### ۴.۱. فاز ۱
| شناسه | نیازمندی |
|-------|---------|
| **NFR-001** | محصول باید Python Package قابل نصب باشد و Core هیچ وابستگی به CLI یا UI نداشته باشد. |
| **NFR-002** | API Key و URL یک‌بارمصرف Upload فقط از پیکربندی/پاسخ API استفاده شوند و هرگز در log، exception، DB یا خروجی کاربر ظاهر نشوند. |
| **NFR-003** | پاسخ خام API، محتوای فایل و مسیر مبدأ روی کاربر log نشوند. پیام خطا باید خلاصه، امن و فاقد secret باشد. |
| **NFR-004** | فایل‌ها به‌صورت streaming خوانده شوند؛ هیچ فایل ورودی با نام کاربر در مقصد نوشته نشود و مسیر ذخیره‌سازی از ریشهٔ `STORAGE_PATH` خارج نشود. مسیر نسبی قابل ارائه در JSON با `/` serialize شود. |
| **NFR-005** | SQLite منبع حقیقت وضعیت عملیات باشد؛ Foreign Key فعال، نوشتن‌های مهم transaction-based و recovery پس از process restart قابل آزمون باشد. |
| **NFR-006** | زمان‌های ذخیره‌شده UTC باشند. Cache، retry و polling فقط از تنظیمات این سند استفاده کنند. تنظیمات جدول از متغیرهای محیطی هم‌نام خوانده و در شروع validate شوند؛ API key فقط از `VT_API_KEY` خوانده شود. مقادیر نامعتبر خطای startup روشن بدهند. |
| **NFR-007** | تمام درخواست‌های API، شامل retry و polling، از limiter اتمیک و ماندگار استفاده کنند؛ چند CLI هم‌زمان نتوانند از حدهای تنظیم‌شده عبور کنند. |
| **NFR-008** | Timeout درخواست‌های metadata پیش‌فرض ۴۵ ثانیه و انتقال فایل پیش‌فرض ۳۰۰ ثانیه باشد؛ خطاها مطابق سیاست Retry امن این سند مدیریت شوند. |
| **NFR-009** | سطح log پیش‌فرض INFO باشد؛ logها باید برای عیب‌یابی کافی ولی فاقد API response، API key و محتوای فایل باشند. |
| **NFR-010** | MVP سرویس پس‌زمینه/daemon ندارد. اجرای polling وابسته به اجرای CLI است و نباید ادعای ادامهٔ کار هنگام خاموشی کند. |
| **NFR-011** | مدل داده باید هم ورودی تک‌فایلی و هم چندفایلی را بدون تغییر در Core پشتیبانی کند. |
| **NFR-012** | تمام خروجی‌های JSON CLI باید با قرارداد ثابت و JSON Schema نسخه‌دار این سند سازگار باشند؛ کلید اضافه ممنوع است. |
| **NFR-013** | تست‌های خودکار باید با Mock API کار کنند و برای آزمون MVP به API Key واقعی یا ارسال فایل واقعی نیاز نداشته باشند. |
| **NFR-014** | حداقل نسخهٔ پشتیبانی‌شده Python برابر 3.11 است. پیاده‌سازی باید با `pathlib` و SQLite سازگار با Python کار کند و به سیستم‌عامل خاصی وابسته نباشد. |

### ۴.۲. تنظیمات MVP
همهٔ تنظیمات جدول به‌جز `VT_API_KEY` از متغیر محیطی هم‌نام قابل override هستند؛ مقادیر API quota باید با سهمیهٔ واقعی حساب تطبیق داده شوند. مسیرهای نسبی از working directory زمان اجرای CLI resolve می‌شوند. تنظیم عددی نامعتبر یا غیرمثبت باید در startup رد شود؛ `MAX_FILE_SIZE` همچنین نباید از بیشینهٔ فعلی Upload API بیشتر باشد. `LOG_LEVEL` فقط `DEBUG`, `INFO`, `WARNING`, `ERROR` را می‌پذیرد.

| تنظیم | پیش‌فرض | معنا |
|-------|---------|------|
| `MAX_FILE_SIZE` | `104857600` bytes | سقف مستقل هر فایل (۱۰۰ MiB) |
| `CACHE_TTL` | `21600` seconds | Cache پس از ۶ ساعت stale می‌شود و حذف نمی‌شود |
| `RETRY_COUNT` | `4` | حداکثر تلاش کل، شامل تلاش اولیه |
| `RETRY_BASE_INTERVAL` | `15` seconds | پایهٔ backoff نمایی |
| `RETRY_MAX_INTERVAL` | `300` seconds | سقف backoff به‌جز `Retry-After` |
| `REQUEST_TIMEOUT` | `45` seconds | Timeout هر HTTP request |
| `UPLOAD_TIMEOUT` | `300` seconds | Timeout انتقال فایل به VirusTotal؛ قابل تنظیم |
| `POLLING_INTERVAL` | `20` seconds | حداقل فاصلهٔ polling برای Analysis در حال اجرا |
| `API_REQUESTS_PER_MINUTE` | `4` | سقف پیش‌فرض درخواست API در ۶۰ ثانیه |
| `API_REQUESTS_PER_DAY` | `500` | سقف پیش‌فرض هر روز UTC |
| `DATABASE_PATH` | `./data/virustotal_core.db` | مسیر SQLite |
| `STORAGE_PATH` | `./storage` | ریشهٔ پوشه‌های Request |
| `LOG_LEVEL` | `INFO` | سطح log |
| `VT_API_KEY` | بدون مقدار پیش‌فرض | فقط متغیر محیطی؛ در log ممنوع |

### ۴.۳. فاز ۲
- NFRهای فاز ۱ همچنان برقرارند.
- جزئیات scheduler/worker و PostgreSQL باید همراه طراحی فاز ۲ مشخص شوند؛ این موارد شرط پذیرش MVP نیستند.

---

## ۵. Acceptance Criteria برای MVP (فاز ۱)

### ۵.۱. معیارهای پذیرش کلی
- [ ] تمام Functional Requirements فاز ۱ MVP با موفقیت کار کنند.
- [ ] هسته به‌صورت یک Python Package قابل نصب و استفاده مستقل باشد.
- [ ] چهار دستور `scan`, `report`, `status`, `upload` مطابق قرارداد CLI کار کنند.
- [ ] خروجی JSON با Envelope و JSON Schema این سند اعتبارسنجی شود.
- [ ] پس از Restart و اجرای CLI، Analysisهای موعددار از DB بازیابی و polling شوند؛ وقتی CLI خاموش است، polling انجام نشود.
- [ ] برای یک Hash حداکثر یک Analysis فعال وجود داشته باشد؛ Requestهای هم‌زمان/تکراری به آن link شوند.
- [ ] Upload بدون `--confirm` هیچ بایتی ارسال نکند؛ تغییر Hash نسخهٔ ذخیره‌شده Upload را متوقف کند.
- [ ] پاسخ خام API در DB، فایل، log یا JSON ذخیره/نمایش داده نشود.
- [ ] API Key در هیچ خروجی یا لاگ ظاهر نشود.
- [ ] بدون رضایت اشتراک‌گذاری، هیچ HTTP request به VirusTotal ارسال نشود؛ رضایت پذیرفته‌شده پس از restart حفظ و با `--revoke-public-sharing` لغو شود.
- [ ] Upload بالاتر از ۳۲ MB مسیر upload URL را طی کند و URL یک‌بارمصرف در DB/log ثبت نشود.
- [ ] محدودیت‌های سراسری API در اجرای هم‌زمان CLI رعایت شوند؛ 429 باعث رعایت `Retry-After` یا backoff حداقل ۱۵ثانیه‌ای شود.
- [ ] Cache stale مشخص باشد و تا موفقیت نتیجهٔ تازه حفظ شود.
- [ ] Request چندفایلی با یک فایل نامعتبر به‌صورت نیمه‌کاره اجرا نشود.

### ۵.۲. معیارهای پذیرش فنی
- [ ] تست‌های Unit برای Hash Processing، Normalization و Cache.
- [ ] تست‌های Integration با Mock کردن VirusTotal API.
- [ ] تست Restart نشان دهد `queued/in_progress` و `next_poll_at` از SQLite بازیابی می‌شوند.
- [ ] تست دو process هم‌زمان نشان دهد فقط یک Analysis فعال برای Hash یکسان ساخته و یک API operation ثبت می‌شود.
- [ ] تست شمارندهٔ سهمیه نشان دهد درخواست‌های هم‌زمان از حد دقیقه/روز عبور نمی‌کنند.
- [ ] تست state transition وضعیت‌های مجاز را می‌پذیرد و transition از terminal را رد می‌کند.
- [ ] فایل‌های بزرگ‌تر از `MAX_FILE_SIZE` رد شوند.
- [ ] در نبود API Key، خروجی `missing_api_key` باشد و کلید در هیچ خروجی/log ظاهر نشود.
- [ ] بدون رضایت، Hash lookup و polling شبکه‌ای انجام نشوند؛ با `--accept-public-sharing` رضایت ثبت شود و عملیات صف‌شده قابل ادامه باشد.
- [ ] خروجی موفق، pending، partial failure و خطا با JSON Schema اعتبارسنجی شود.
- [ ] تست Upload بدون تأیید و تست تغییر SHA-256 هر دو ثابت کنند که HTTP Upload انجام نمی‌شود.
- [ ] تست Upload بالاتر از ۳۲ MB فراخوانی upload URL و سپس ارسال به URL موقت را تأیید کند.
- [ ] تست قطع اتصال Upload پس از شروع بدنه نشان دهد retry خودکار رخ نمی‌دهد و وضعیت `upload_result_unknown` ثبت می‌شود.
- [ ] تست تأیید consent نشان دهد API key فقط به VirusTotal API Base URL فرستاده و به URL یک‌بارمصرف ارسال نمی‌شود.
- [ ] تست‌های Cache ثابت کنند stale در شکست واکشی حفظ می‌شود و فقط نتیجهٔ موفق آن را جایگزین می‌کند.

### ۵.۳. معیارهای پذیرش فاز ۲
- [ ] تمام Functional Requirements فاز ۲ با موفقیت پیاده‌سازی شوند.
- [ ] CLI کامل تمام دستورات را پشتیبانی کند.
- [ ] استانداردسازی عمیق نتایج کار کند.
- [ ] مدیریت کامل Polling scheduler پیاده شود.

---

## ۶. وضعیت سند

نسخهٔ ۱.۶ جایگزین نسخهٔ ۱.۵ است. تناقض نگهداری Cache/History، تعریف ناقص State Machine، چندفایلی، هم‌زمانی SQLite، سهمیه/Retry، بازیابی polling و قرارداد JSON در این نسخه تعیین تکلیف شده‌اند. این سند قرارداد MVP برای پیاده‌سازی است؛ جزئیات package structure و انتخاب کتابخانهٔ HTTP می‌توانند هنگام پیاده‌سازی تعیین شوند، بدون تغییر رفتارهای الزام‌آور این سند.

---