# SecureCrypt

[English](README.md) | **العربية**

تشفير النصوص والملفات وإخفاء البيانات دون إنترنت، على أندرويد والحاسوب و iOS.

> [!WARNING]
> لم يخضع SecureCrypt **لأي تدقيق أمني مستقل**. لا تعتمد عليه لحماية بيانات عالية الخطورة. راجع [حالة الأمان](README.md#security-status) أولاً.

## المنصات

| المنصة | المجلد | الحالة |
|---|---|---|
| أندرويد (8.0 فأعلى) | [`app/`](app) | التطبيق الأساسي. ملف APK المبني متوفر في [الإصدارات](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases) |
| الحاسوب (Windows وLinux وmacOS) | [`desktop/`](desktop) | سطر أوامر ونافذة بسيطة |
| iOS (16 فأعلى) | [`ios/`](ios) | **تجريبي.** ملف IPA المبني متوفر في [الإصدارات](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases)، وقد اختُبر على iPhone فعلي |

## التنزيلات

التطبيقان المبنيان لنظامي Android وiOS متوفران في [آخر إصدار على GitHub](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/latest):

- تطبيق Android بصيغة APK: [`SecureCrypt-3.0.0-core.8-android.apk`](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/download/v3.0.0-core.8/SecureCrypt-3.0.0-core.8-android.apk)
- تطبيق iOS بصيغة IPA غير موقعة: [`SecureCrypt-3.0.0-core.8-ios-unsigned.ipa`](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/download/v3.0.0-core.8/SecureCrypt-3.0.0-core.8-ios-unsigned.ipa)
- ملفات التحقق: [`SHA256SUMS.txt`](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/download/v3.0.0-core.8/SHA256SUMS.txt)

حزمة iOS غير موقعة، وتحتاج إلى طريقة التوقيع والتثبيت المناسبة للجهاز المستهدف.

## الميزات

- تشفير النصوص والملفات بكلمة سر أو مفتاح سري أو مفتاح عام (X25519).
- صيغة **SCF5** للبيانات الجديدة: AES-GCM على قطع، مع كشف التعديل وإعادة الترتيب والبتر. ملفات ENC2 / ENC3 / ENC4 القديمة تبقى قابلة للفتح.
- إخفاء البيانات داخل النصوص أو صور PNG، مع حماية اختيارية.
- إدارة المفاتيح على الهاتف: إنشاء واستيراد وتصدير وتدوير ونسخ احتياطي.
- أدوات على الهاتف: بصمات الملفات، مولّد كلمات سر، فحص الصور وتعديلها.

## البناء

```sh
./gradlew :app:assembleDebug        # أندرويد
./gradlew :desktop:installDist      # الحاسوب
cd ios && swift test                # اختبارات نواة iOS
```

**iOS:** يمكن اختبار حزمة Swift على نظام مثبت عليه Swift. تم بناء التطبيق واختباره على iPhone فعلي.

## حدود الأمان

- البراهين والنماذج الصورية تغطي تصميم SCF5 ونواته، **لا التطبيق كاملاً**.
- تم بناء تطبيقي Android وiOS واختبارهما على هاتفين حقيقيين، كما تم اختبار تبادل الملفات بينهما بنجاح دون مشاكل توافق معروفة.
- الإخفاء لا يقاوم التحليل الإحصائي ولا يغني عن التشفير.
- كلمة السر أو المفتاح المفقود لا يمكن استرجاعه.

التفاصيل (بالإنجليزية والعربية) في مجلد [`docs/`](docs).

## الإبلاغ عن ثغرة

لا تفتح Issue علنياً. استعمل **Security ▸ Report a vulnerability** في صفحة المستودع.
