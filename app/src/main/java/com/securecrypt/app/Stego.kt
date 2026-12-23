package com.securecrypt.app

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color

/** غلاف أندرويد حول PixelStego: يتعامل مع Bitmap. يجب حفظ الناتج بصيغة PNG (دون فقد). */
object ImageStego {
    fun capacity(bmp: Bitmap, bpc: Int = 1): Int = PixelStego.capacity(bmp.width * bmp.height, bpc)

    /** stegoKey != null → STG3 (موزَّع ومعتَّم، للبيانات المحمية)؛ null → STG2 بترويسة ظاهرة. */
    fun embed(src: Bitmap, payload: ByteArray, bpc: Int = 1, stegoKey: ByteArray? = null): Bitmap {
        val cap = capacity(src, bpc)
        if (payload.size > cap)
            throw AppError("stego_data_exceeds_capacity", payload.size, cap)
        // نسخة معتمة sRGB كي لا تتلف البتات بسبب الشفافية أو تحويل الألوان
        val bmp = Bitmap.createBitmap(src.width, src.height, Bitmap.Config.ARGB_8888)
        Canvas(bmp).apply { drawColor(Color.WHITE); drawBitmap(src, 0f, 0f, null) }
        val px = IntArray(bmp.width * bmp.height)
        bmp.getPixels(px, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        if (stegoKey != null) PixelStego.embedKeyed(px, payload, bpc, stegoKey) else PixelStego.embed(px, payload, bpc)
        bmp.setPixels(px, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        return bmp
    }

    fun extract(bmp: Bitmap, stegoKey: ByteArray): ByteArray {
        val px = IntArray(bmp.width * bmp.height)
        bmp.getPixels(px, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        return PixelStego.extractKeyed(px, stegoKey)
    }

    fun extract(bmp: Bitmap): ByteArray {
        val px = IntArray(bmp.width * bmp.height)
        bmp.getPixels(px, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        return PixelStego.extract(px)
    }

    // توافق مع الإصدار السابق: نص + كلمة سر اختيارية
    fun embed(src: Bitmap, secret: String, pw: String?): Bitmap = embed(src, Payload.pack(secret, pw), 1)

    fun extract(bmp: Bitmap, pw: String?): String = Payload.unpack(extract(bmp), pw)
}
