## 3.0.0-core.9 (إصلاح المشاركة كملف)
- shareFile: إلغاء مؤقّت الحذف السابق (كان يحذف ملف مشاركة جديدة قبل أوانها)، ClipData صريحة مع صلاحية القراءة، إطلاق نافذة المشاركة على الخيط الرئيسي، مهلة الحذف 30 دقيقة، رسالة خطأ share_failed.
- SharedFileProvider: getType يرجع application/octet-stream (الافتراضي كان image/png فتُضغط الصورة في واتساب/تيليغرام) + ClipData بنوع صريح.
- غير مُختبر على جهاز ولا مُترجم هنا (لا Android SDK).

# Changelog

## 3.0.0-core.8 (File engine hardening)
- commitNoReplace: النشر والتنظيف خطوتان منفصلتان. كان فشل حذف الاسم المؤقت بعد نجاح الربط يُحوَّل خطأً إلى فشل/«الوجهة موجودة» رغم نشر الملف؛ الآن يُتجاهل (ويُنظَّف لاحقاً).
- الملفات المؤقتة باسم مميّز (`.scf5.<name>.<random>.scf5tmp`) وتُتتبَّع داخل العملية؛ release() يحذف الاسم المؤقت دائماً بعد النشر أو الفشل.
- cleanupTemp: لا يحذف إلا ملفات عادية (لا يتبع الروابط الرمزية) بنمط الاسم الخاص بالمكتبة، غير النشطة في هذه العملية، وأقدم من ساعة (قابل للضبط). لا يمسّ ملفات `.part` أو ملفات المستخدم الأخرى.
- 8 اختبارات جديدة (FileEngineTests): 8 كتّاب متزامنين لنفس الوجهة (فائز واحد فقط والباقي DEST_EXISTS ومحتوى سليم)، 6 فاكّين متزامنين، إلغاء في منتصف التشفير، مدخل/مجلد غير موجود، نشر مع وجود الوجهة، سياسة cleanupTemp، الروابط الرمزية. كُرّر اختبار التزامن 6 مرات بلا تذبذب.
- النتائج هنا: النواة 49/49، سطح المكتب 15/15 (JDK 21، BouncyCastle 1.77).
- لم يُنجز: cleanupTemp غير مستدعى من أي واجهة بعد؛ لا اختبارات Android فعلية لـ java.nio (أضيفت قائمة فحص يدوية في TEST_PLAN_ANDROID)؛ كلمات المرور كـ String لا يمكن مسحها من الذاكرة (النواة تمسح النسخ والمفاتيح المشتقة فقط)؛ لا محاكاة kill -9 حقيقية.
- versionCode=10، versionName=3.0.0-core.8.

## 3.0.0-core.7 (Key rotation hardening)
- منطق التدوير انتقل إلى core/KeyRotation.kt خلف واجهة KeyStorage: commit واحد للقديم والجديد، فحص النتيجة وقراءة التحقق بعدها، تراجع إلى الحالة السابقة عند الفشل، اسم القديم فريد دائماً، وتسلسل التدوير المتزامن (synchronized على التخزين). KeyRing.rotatePair أصبح غلافاً رقيقاً فوقه.
- 8 اختبارات JVM بحقن الأعطال (commit يرجع false، commit يغيّر الذاكرة ثم يفشل، commit يرمي استثناء، فشل التراجع نفسه، مفتاح غير موجود، تدوير متكرر، 8 خيوط متزامنة × 10 دورات بلا فقدان أي جيل).
- versionCode=9، versionName=3.0.0-core.7.
- تم التحقق هنا: النواة 41/41 (بمترجم Kotlin 2.0.20 وJDK 21). لم يُترجم KeyRing.kt نفسه (يحتاج Android SDK) ولم يُجرَّب على جهاز: يبقى سلوك SharedPreferences.commit() الفعلي عند امتلاء القرص غير مختبر.
- غير مُنجز: إلغاء المفاتيح (Revocation) وسجل الأجيال في الواجهة.

## 3.0.0-core.6 (Transactional File Engine)
- لا استبدال للملفات أبداً: النشر عبر hard link ذري يفشل إن وُجدت الوجهة (مع بديل Files.move بلا REPLACE_EXISTING عند أنظمة لا تدعم الروابط). خطأ جديد Scf5Error.DEST_EXISTS يشمل التشفير وفك SCF5 وفك الصيغ القديمة، ويعمل في CLI وGUI.
- ملفات مؤقتة حصرية: Files.createTempFile (O_EXCL، صلاحيات المالك فقط) بدل nanoTime؛ تُحذف عند أي فشل.
- Gui (Swing): كل قيم المكوّنات تُقرأ على EDT قبل المهمة الخلفية؛ تحديث شريط التقدم عبر invokeLater؛ مسح مصفوفة كلمة المرور (نسخة String تبقى حتى GC).
- اختبارات جديدة: filesNeverOverwriteExistingDestination، tempFilesAreExclusiveAndUnique، legacyDecryptNeverOverwrites؛ أُصلح اختبار قديم كان يعيد الكتابة فوق نفس الملف.
- versionCode=8، versionName=3.0.0-core.6.
- تم التحقق هنا بمترجم Kotlin 2.0.20 وJDK 21 وBouncyCastle 1.77 الحقيقي (مع بديل JUnit بسيط): النواة 33/33، سطح المكتب 15/15 (يشمل Argon2id الحقيقي).
- لم يُتحقق: بناء Gradle/APK، واجهة Compose، نافذة Swing فعلياً، اختبارات Android (CoreTest) لأنها تحتاج SDK، وفشل التخزين لـ rotatePair.

## 3.0.0-core.4 (تثبيت الأساس — تعديلات لاحقة)
- KeyRing.rotatePair: معاملة واحدة (commit واحد للقديم والجديد) مع فحص النتيجة وتراجع عند الفشل؛ رسالة خطأ keys_rotate_failed.
- زر الإلغاء يظهر الآن لعمليات الملفات فقط (عمليات النصوص فورية في الذاكرة ولا تمرّر Hooks).
- versionCode=7، versionName=3.0.0-core.4.
- إضافة Gradle Wrapper (Gradle 8.9). غير مجرَّب هنا: لم يُشغَّل أي بناء.
- غير مُنجز بعد: اختبار فشل التخزين لـ rotatePair (يحتاج Robolectric/جهاز)، ملفات جزئية عند مزودات لا تدعم deleteDocument، إلغاء المفاتيح، اختبارات Android الفعلية.

## 3.0.0-core.4 (desktop)
Desktop: opens legacy ENC2/3/4 (decrypt only) with the same KDF bounds as Android; reads/writes the Android key text format; GUI now supports several recipients (;-separated), optional signing, legacy files, never overwrites; `inspect` identifies legacy files.
Verification this time: compiled and ran with a real Kotlin compiler. SCF5 core 31/31, desktop 14/14, Android logic (CoreTest) 47/48. The one failure is the ENC4 Argon2id known-answer test, which needs real BouncyCastle (a stand-in was used). Fixed along the way: an old ENC4 test assumed encryptStream still wrote ENC4; it now calls encryptLegacy.
Still NOT verified: Gradle/Android build, UI code (Compose), Swing window, real BouncyCastle paths.

## 3.0.0-core.3
Added: working Cancel button (Encrypt/Decrypt) wired to SCF5 `Hooks`; partial output file is deleted on cancel/failure; key-pair rotation in Keys screen (`KeyRing.rotatePair`, old pair kept as "<name> (old)"); key backups, locked private-key files and steganography payloads now written as SCF5 (reading ENC2/3/4 of all of them still works — files made by this version are NOT readable by 2.3.1 / core.1).
Tests added: cancellation, key backup via SCF5.
NOT verified: same as core.2 (no compiler available here). Not done: multi-recipient / signing UI, key revocation, Material 3 redesign, on-device tests. See docs/TEST_PLAN_ANDROID.md.

## 3.0.0-core.2 (SCF5 wired into the app's crypto facade)
Changed: `Crypto.encryptStream/encryptText` now write SCF5 by default (password, saved/pasted symmetric key, X25519 public key). `Crypto.decryptStream/decryptBytes/peek/schemeOf` auto-detect SCF5 vs legacy ENC2/3/4 by magic, so old files still open. `schemeOfText` sniffs 4096 chars (SCF5 headers are longer than ENC4's). Authentication failures keep the old contract (`GeneralSecurityException`). The "legacy compatibility" checkbox still produces ENC2.
Deliberately left on ENC4: `encryptBytes` (key backups, locked key files, steganography payloads) — their formats are pinned for compatibility until a migration is tested with real files. Added `encryptLegacy` / `encryptBytesScf5`.
Tests added (CoreTest): SCF5 default for all three secret types, extension round trip, tamper / wrong key / truncation, text round trip + scheme detection, ENC4 still decrypts, ENC2 flag.
NOT verified: nothing here was compiled or run (no Android SDK / Maven access in the build environment). Run `./gradlew :core:test :app:testDebugUnitTest` first.
Already present in 3.0.0-core.1 (the earlier comparison understated this): Android Keystore Vault v2 (StrongBox + unlock-required fallback chain) and KeyRing migration v1 -> v2.
Still not done: Compose UI redesign, UI for multi-recipient / signing, SCF5 for stego payloads and key backups, key rotation / recovery / revocation, cancellation hooks wired to the UI job, on-device test and benchmarks, independent audit.

## 3.0.0-core.1 (this delivery)
Added: `core` module (SCF5 v1 engine, multi-recipient wrapping, optional Ed25519 sender signature, key commitment, transactional file API, cancellation/progress hooks); normative format spec; security argument; Tamarin + TLA+ models with recorded results; independent Python decryptor; test vectors; 31 tests; `Scf5Bridge.kt` (BouncyCastle Curve25519 + Argon2id); Gradle wiring for `:core`.
Unchanged: legacy ENC2/3/4, KeyRing, STG3, UI.
Not done (planned in the roadmap, not delivered): Android build/APK, UI redesign and integration, Key Vault with Keystore/StrongBox, rotation/recovery/revocation, steganography redesign, Room data layer, on-device benchmarks, independent audit.

---

# Earlier Android release notes (2.x)

## الجديد في 2.2
- **ENC4 (صيغة التشفير الجديدة الافتراضية):** كلمة السر تمرّ عبر **Argon2id** (64 MiB، 3 تكرارات)، ومعاملات الـKDF مخزّنة في الترويسة (يمكن رفعها مستقبلاً دون كسر التوافق). **امتداد الملف الأصلي صار مشفّراً** داخل البيانات ولا يظهر في الترويسة. ملفات ENC2/ENC3 القديمة تُفتح كما هي، وخيار «متوافق مع نسخة الحاسوب» يكتب ENC2 عند الحاجة.
- **فك تشفير الملفات آمن:** يُفكّ إلى ملف مؤقت ويُتحقق من كل القطع، ثم يُنسخ إلى وجهته بزر «حفظ الملف» (لا يُكتب ناتج جزئي أبداً). خيار «اسم عشوائي» للملف المشفّر يُخفي اسمه الأصلي.
- **STG3: إخفاء موزَّع بالمفتاح:** عند حماية البيانات تُوزَّع على الصورة كلها بترتيب شبه عشوائي مشتق من كلمة السر/المفتاح، بلا ترويسة ظاهرة، مع مطابقة ±1 (LSB matching) عند عمق 1. للكشف أدخل كلمة السر/المفتاح ثم «بحث وكشف». بلا حماية تبقى الصيغة القديمة STG2 (ويُنبَّه لذلك). صور STG1/STG2 القديمة ما زالت تُقرأ.
  - في وضع المفتاح العام يُشتق التوزيع من المفتاح العام للمستلم، فهو يوزّع البيانات لكنه لا يُخفي موضعها عمّن يعرف ذلك المفتاح.
- **قفل التطبيق:** بصمة/وجه أو قفل الجهاز، عند الفتح وبعد 30 ثانية في الخلفية (تبويب أدوات ▸ الخصوصية). تصدير المفاتيح الخاصة/السرية يطلب التحقق دائماً.
- **Keystore v2:** مفتاح التغليف يشترط فتح الجهاز (`setUnlockedDeviceRequired`)، والمفاتيح القديمة تُرحَّل تلقائياً عند أول تشغيل.
- **نسخة احتياطية للمفاتيح:** «تصدير الكل» ينتج ملف `.sckr` مشفّراً بكلمة سر (أسماء المفاتيح نفسها مخفية)، و«استعادة» تُرجعها على جهاز آخر وتتخطى الموجود.
- **اختبارات:** 41 اختباراً، منها متجهات إجابة ENC4 مولّدة بتنفيذ Python مستقل، واختبارات التبديل (bijection) والتوزيع الإحصائي والنسخ الاحتياطي.

## الجديد في 2.1
- **حفظ ومشاركة ناتج الإخفاء:** صورة PNG أو الملف المستخرج ← «حفظ في التنزيلات» (أندرويد 10+ بلا أي إذن)، أو «مشاركة كملف» (تُرسَل كملف لا كصورة فلا تُضغط)، أو «حفظ في مكان آخر».
- **حماية الشاشة:** منع لقطات الشاشة والمعاينة في التطبيقات الأخيرة (قابل للإيقاف من تبويب أدوات ▸ الخصوصية).
- **الحافظة:** تُعلَّم الأسرار كحساسة (أندرويد 13+) وتُمسح بعد 30 ثانية.
- **Keystore:** مفتاح التغليف يُنشأ داخل StrongBox إن توفّر (المفاتيح المحفوظة سابقاً تبقى كما هي).
- **R8:** تصغير وتعتيم نسخة release. يتوقف بناء release الآن إذا لم يُضبط مفتاح توقيع خاص عبر `app/keystore.properties`؛ لم يعد يُسمح بالتوقيع التلقائي بمفتاح debug.
- **حدود KDF:** تشديد حدود Argon2id وscrypt في ترويسات ENC4 غير الموثوقة لمنع استنزاف الذاكرة والمعالج قبل بدء اشتقاق المفتاح.
- **اختبارات:** متجهات إجابة معروفة لـ ENC2 وENC3 مولّدة بتنفيذ Python مستقل، وحدود القطع.

