package com.molienda.s23shield.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.util.TypedValue
import android.view.MotionEvent
import android.view.View
import androidx.core.content.ContextCompat
import com.molienda.s23shield.R

private fun View.dp(v: Float) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, resources.displayMetrics)
private fun View.sp(v: Float) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, v, resources.displayMetrics)

/** Path for a bar with a 4dp rounded data-end and a square baseline. */
private fun roundedBar(l: Float, t: Float, r: Float, b: Float, radius: Float, vertical: Boolean): Path {
    val rad = radius.coerceAtMost(if (vertical) (r - l) / 2 else (b - t) / 2)
        .coerceAtMost(if (vertical) b - t else r - l).coerceAtLeast(0f)
    val radii = if (vertical) floatArrayOf(rad, rad, rad, rad, 0f, 0f, 0f, 0f)   // round the top
    else floatArrayOf(0f, 0f, rad, rad, rad, rad, 0f, 0f)                          // round the right end
    return Path().apply { addRoundRect(RectF(l, t, r, b), radii, Path.Direction.CW) }
}

/**
 * Single-series column chart (blocked connections per hour/day).
 * Tap a column to select it (the touch equivalent of a hover tooltip); tap again to clear.
 */
class BarChartView @JvmOverloads constructor(c: Context, attrs: AttributeSet? = null) : View(c, attrs) {

    var values: IntArray = IntArray(0)
        set(v) { field = v; if (selected >= v.size) selected = -1; invalidate() }
    var labels: List<String> = emptyList()
        set(v) { field = v; invalidate() }
    var selected = -1
        private set
    var onSelect: ((Int) -> Unit)? = null

    private val series = ContextCompat.getColor(c, R.color.chart_series)
    private val barPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = series }
    private val axisPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(c, R.color.chart_axis); strokeWidth = dp(1f)
    }
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(c, R.color.chart_axis); strokeWidth = dp(1f)
        style = Paint.Style.STROKE; pathEffect = DashPathEffect(floatArrayOf(dp(4f), dp(4f)), 0f)
    }
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(c, R.color.chart_text); textSize = sp(11f)
    }

    fun select(i: Int) { selected = i; invalidate() }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val n = values.size
        val left = paddingLeft.toFloat()
        val right = (width - paddingRight).toFloat()
        val top = paddingTop + sp(14f)                 // room for the max label
        val bottom = height - paddingBottom - sp(16f)  // room for x labels
        val plotH = bottom - top
        canvas.drawLine(left, bottom, right, bottom, axisPaint)
        if (n == 0) return
        val max = (values.maxOrNull() ?: 0).coerceAtLeast(1)

        // One recessive gridline at the maximum, labelled with its value.
        canvas.drawLine(left, top, right, top, gridPaint)
        textPaint.textAlign = Paint.Align.LEFT
        canvas.drawText("%,d".format(max), left, top - sp(3f), textPaint)

        val slot = (right - left) / n
        val bw = (slot - dp(2f)).coerceAtMost(dp(24f)).coerceAtLeast(dp(1f))
        for (i in 0 until n) {
            val v = values[i]
            if (v <= 0) continue
            val cx = left + slot * i + slot / 2
            val h = (v.toFloat() / max * plotH).coerceAtLeast(dp(2f))
            barPaint.alpha = if (selected >= 0 && selected != i) 90 else 255
            canvas.drawPath(roundedBar(cx - bw / 2, bottom - h, cx + bw / 2, bottom, dp(4f), true), barPaint)
        }

        // Sparse x labels: first, middle, last (plus the selected column).
        val idx = sortedSetOf(0, n / 2, n - 1).filter { it < labels.size }
        for (i in idx) {
            val cx = left + slot * i + slot / 2
            textPaint.textAlign = when (i) { 0 -> Paint.Align.LEFT; n - 1 -> Paint.Align.RIGHT; else -> Paint.Align.CENTER }
            val x = when (i) { 0 -> left; n - 1 -> right; else -> cx }
            if (selected < 0 || kotlin.math.abs(i - selected) > n / 6) canvas.drawText(labels[i], x, height - paddingBottom - sp(2f), textPaint)
        }
        if (selected in 0 until n && selected < labels.size) {
            val cx = left + slot * selected + slot / 2
            textPaint.textAlign = Paint.Align.CENTER
            val tw = textPaint.measureText(labels[selected]) / 2
            canvas.drawText(labels[selected], cx.coerceIn(left + tw, right - tw), height - paddingBottom - sp(2f), textPaint)
        }
    }

    override fun onTouchEvent(e: MotionEvent): Boolean {
        val n = values.size
        if (n == 0) return false
        when (e.action) {
            MotionEvent.ACTION_DOWN -> return true
            MotionEvent.ACTION_UP -> {
                val slot = (width - paddingLeft - paddingRight).toFloat() / n
                val i = ((e.x - paddingLeft) / slot).toInt().coerceIn(0, n - 1)
                selected = if (selected == i) -1 else i
                invalidate()
                performClick()
                onSelect?.invoke(selected)
                return true
            }
        }
        return super.onTouchEvent(e)
    }

    override fun performClick(): Boolean = super.performClick()
}

/** Thin horizontal bar showing [fraction] of the full width (used in the "top" lists). */
class HBarView @JvmOverloads constructor(c: Context, attrs: AttributeSet? = null) : View(c, attrs) {
    var fraction = 0f
        set(v) { field = v.coerceIn(0f, 1f); invalidate() }
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = ContextCompat.getColor(c, R.color.chart_series) }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (fraction <= 0f) return
        val w = (width * fraction).coerceAtLeast(dp(3f))
        canvas.drawPath(roundedBar(0f, 0f, w, height.toFloat(), dp(4f), false), paint)
    }
}
