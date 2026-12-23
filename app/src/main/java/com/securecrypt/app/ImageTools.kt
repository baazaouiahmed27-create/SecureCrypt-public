package com.securecrypt.app

import android.graphics.*

data class Adjust(
    val brightness: Float = 0f,   // -100..100
    val contrast: Float = 1f,     // 0.5..1.5
    val saturation: Float = 1f,   // 0..2
    val gray: Boolean = false
)

object ImageTools {
    /** مصفوفة ألوان 4x5 (تُستخدم للمعاينة الحية وللتطبيق النهائي). */
    fun matrix(a: Adjust): FloatArray {
        val s = if (a.gray) 0f else a.saturation
        val c = a.contrast
        val t = (1 - c) * 128f + a.brightness
        val lr = 0.213f; val lg = 0.715f; val lb = 0.072f
        fun row(r: Float, g: Float, b: Float) = floatArrayOf(r * c, g * c, b * c, 0f, t)
        return row(lr + (1 - lr) * s, lg * (1 - s), lb * (1 - s)) +
            row(lr * (1 - s), lg + (1 - lg) * s, lb * (1 - s)) +
            row(lr * (1 - s), lg * (1 - s), lb + (1 - lb) * s) +
            floatArrayOf(0f, 0f, 0f, 1f, 0f)
    }

    fun apply(src: Bitmap, a: Adjust): Bitmap {
        val out = Bitmap.createBitmap(src.width, src.height, Bitmap.Config.ARGB_8888)
        val paint = Paint().apply { colorFilter = ColorMatrixColorFilter(ColorMatrix(matrix(a))) }
        Canvas(out).drawBitmap(src, 0f, 0f, paint)
        return out
    }

    fun rotate90(src: Bitmap): Bitmap =
        Bitmap.createBitmap(src, 0, 0, src.width, src.height, Matrix().apply { postRotate(90f) }, true)

    fun flipH(src: Bitmap): Bitmap =
        Bitmap.createBitmap(src, 0, 0, src.width, src.height, Matrix().apply { postScale(-1f, 1f) }, true)

    /** قص من المنتصف بنسبة w:h */
    fun cropCenter(src: Bitmap, w: Int, h: Int): Bitmap {
        val target = w.toFloat() / h
        val cur = src.width.toFloat() / src.height
        val nw: Int; val nh: Int
        if (cur > target) { nh = src.height; nw = (nh * target).toInt() } else { nw = src.width; nh = (nw / target).toInt() }
        return Bitmap.createBitmap(src, (src.width - nw) / 2, (src.height - nh) / 2, nw, nh)
    }
}
