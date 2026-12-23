# Comprehensive test plan (run in this order)

1. Build: `./gradlew :core:test :app:testDebugUnitTest :app:assembleDebug` — fix compile errors first (nothing was compiled in the delivery environment).
2. Formal/ref: `tools/verify_all.sh` (Python reference decryptor vs Kotlin vectors).
3. Device (real phone, Android 9+ and 13+): text + file encrypt/decrypt for password, saved symmetric, saved pair, pasted key; 1 KB, 5 MB, 500 MB file; large-file memory/battery.
4. Cancel: cancel mid-way on a 500 MB encrypt -> no leftover file in destination; decrypt cancel -> no temp file left.
5. Legacy: decrypt real ENC2/ENC3/ENC4 files and old key backups / locked key files / stego images made by 2.3.1.
6. Keys: add/export/import backup, rotate pair, decrypt an old file with "(old)" key, delete; app lock + biometric prompts; reboot and re-open (Keystore wrap survives).
7. Tamper: flip one byte, truncate, drop last chunk, wrong key/password, huge header -> clean error, nothing written.
8. Stego: hide encrypted file in image, share through messenger (expect recompression to destroy it — document), extract from original PNG.
9. Interop: desktop CLI <-> Android SCF5 files both directions (password mode uses same Argon2id params).
10. Release: signed release APK installs and starts; R8/proguard does not strip BouncyCastle classes used by reflection.

## java.nio.file على الأجهزة المستهدفة (يدوي، لم يُنفَّذ بعد)
`Scf5Files.commitNoReplace` يعتمد على `Files.createLink` (hard link) مع بديل `Files.move` بلا استبدال. المطلوب على أجهزة حقيقية (API 26 وما فوق، تخزين داخلي وبطاقة/تخزين مشترك):
- هل يرمي createLink استثناءً من نوع IOException/UnsupportedOperationException (المتوقع على FUSE/FAT) فيعمل البديل؟
- هل يرفض البديل الاستبدال فعلاً عند وجود الوجهة؟
- هل يُنشأ الملف المؤقت بصلاحيات المالك فقط؟
- ملاحظة: تطبيق Android الحالي يكتب عبر ContentResolver/SAF ولا يستعمل Scf5Files.encryptFile؛ هذه الفحوص تخص مسارات سطح المكتب أو أي استعمال مستقبلي لـ Scf5Files على Android.
