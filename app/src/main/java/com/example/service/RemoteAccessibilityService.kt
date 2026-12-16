package com.example.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.DisplayMetrics
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import kotlin.math.max
import kotlin.math.min

class RemoteAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile
        var instance: RemoteAccessibilityService? = null
            private set

        @Volatile
        var onAvailabilityChanged: ((Boolean) -> Unit)? = null

        fun isRunning(): Boolean = instance != null
    }

    private lateinit var windowManager: WindowManager
    private val mainHandler = Handler(Looper.getMainLooper())

    private var cursorView: CursorDotView? = null
    private var cursorParams: WindowManager.LayoutParams? = null
    private var dotSizePx: Int = 48

    private var screenWidth: Float = 1080f
    private var screenHeight: Float = 1920f
    private var cursorX: Float = 540f
    private var cursorY: Float = 960f

    // Continuous drag state machine
    private var isDragSessionActive = false
    private var isGestureInFlight = false
    private var activeStroke: GestureDescription.StrokeDescription? = null
    private var lastDispatchedX = 0f
    private var lastDispatchedY = 0f
    private var pendingLift = false

    private val fadeOutRunnable = Runnable {
        cursorView?.animate()?.alpha(0f)?.setDuration(350L)?.start()
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        windowManager = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        updateScreenBounds()
        cursorX = screenWidth / 2f
        cursorY = screenHeight / 2f
        setupCursorOverlay()
        instance = this
        onAvailabilityChanged?.invoke(true)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        updateScreenBounds()
        cursorX = cursorX.coerceIn(0f, screenWidth)
        cursorY = cursorY.coerceIn(0f, screenHeight)
        updateCursorPositionOnMain(show = false)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Screen content retrieval is disabled (canRetrieveWindowContent="false").
    }

    override fun onInterrupt() {
        cancelActiveGestures()
    }

    override fun onDestroy() {
        super.onDestroy()
        instance = null
        onAvailabilityChanged?.invoke(false)
        mainHandler.removeCallbacks(fadeOutRunnable)
        removeCursorOverlay()
    }

    private fun updateScreenBounds() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bounds = windowManager.maximumWindowMetrics.bounds
            screenWidth = max(1, bounds.width()).toFloat()
            screenHeight = max(1, bounds.height()).toFloat()
        } else {
            val dm = DisplayMetrics()
            @Suppress("DEPRECATION")
            windowManager.defaultDisplay.getRealMetrics(dm)
            screenWidth = max(1, dm.widthPixels).toFloat()
            screenHeight = max(1, dm.heightPixels).toFloat()
        }
        val density = resources.displayMetrics.density
        dotSizePx = (24f * density).toInt().coerceAtLeast(32)
    }

    private fun setupCursorOverlay() {
        mainHandler.post {
            if (cursorView != null) return@post
            val view = CursorDotView(this)
            view.alpha = 0f
            val params = WindowManager.LayoutParams(
                dotSizePx,
                dotSizePx,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.START
                x = (cursorX - dotSizePx / 2f).toInt()
                y = (cursorY - dotSizePx / 2f).toInt()
            }
            try {
                windowManager.addView(view, params)
                cursorView = view
                cursorParams = params
            } catch (_: Exception) {
                cursorView = null
                cursorParams = null
            }
        }
    }

    private fun removeCursorOverlay() {
        mainHandler.post {
            cursorView?.let { view ->
                try {
                    windowManager.removeViewImmediate(view)
                } catch (_: Exception) {
                }
            }
            cursorView = null
            cursorParams = null
        }
    }

    fun hideCursor() {
        mainHandler.post {
            mainHandler.removeCallbacks(fadeOutRunnable)
            cursorView?.animate()?.cancel()
            cursorView?.alpha = 0f
        }
    }

    fun moveCursorBy(dx: Float, dy: Float) {
        mainHandler.post {
            cursorX = (cursorX + dx).coerceIn(0f, screenWidth)
            cursorY = (cursorY + dy).coerceIn(0f, screenHeight)
            updateCursorPositionOnMain(show = true)
            if (isDragSessionActive && !isGestureInFlight) {
                dispatchDragContinueLocked()
            }
        }
    }

    fun performTap() {
        mainHandler.post {
            if (isDragSessionActive) {
                endDrag()
                return@post
            }
            updateCursorPositionOnMain(show = true)
            val path = Path().apply { moveTo(cursorX, cursorY) }
            val stroke = GestureDescription.StrokeDescription(path, 0L, 55L)
            val gesture = GestureDescription.Builder().addStroke(stroke).build()
            dispatchGesture(gesture, null, null)
        }
    }

    fun startDrag() {
        mainHandler.post {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                // API 24-25 fallback: perform a long-press at cursor
                updateCursorPositionOnMain(show = true)
                val path = Path().apply { moveTo(cursorX, cursorY) }
                val stroke = GestureDescription.StrokeDescription(path, 0L, 600L)
                dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
                return@post
            }

            if (isDragSessionActive) return@post
            isDragSessionActive = true
            pendingLift = false
            cursorView?.setDragging(true)
            updateCursorPositionOnMain(show = true)

            lastDispatchedX = cursorX
            lastDispatchedY = cursorY
            val path = Path().apply { moveTo(cursorX, cursorY) }
            val stroke = GestureDescription.StrokeDescription(path, 0L, 60L, true)
            activeStroke = stroke
            isGestureInFlight = true
            val ok = dispatchGesture(
                GestureDescription.Builder().addStroke(stroke).build(),
                object : GestureResultCallback() {
                    override fun onCompleted(gestureDescription: GestureDescription?) {
                        onDragSegmentCompleted()
                    }

                    override fun onCancelled(gestureDescription: GestureDescription?) {
                        resetDragState()
                    }
                },
                mainHandler
            )
            if (!ok) {
                resetDragState()
            }
        }
    }

    fun dragMoveBy(dx: Float, dy: Float) {
        mainHandler.post {
            cursorX = (cursorX + dx).coerceIn(0f, screenWidth)
            cursorY = (cursorY + dy).coerceIn(0f, screenHeight)
            updateCursorPositionOnMain(show = true)
            if (isDragSessionActive && !isGestureInFlight) {
                dispatchDragContinueLocked()
            }
        }
    }

    fun endDrag() {
        mainHandler.post {
            if (!isDragSessionActive) return@post
            pendingLift = true
            if (!isGestureInFlight) {
                dispatchDragLiftLocked()
            }
        }
    }

    private fun onDragSegmentCompleted() {
        isGestureInFlight = false
        if (!isDragSessionActive) return
        if (pendingLift) {
            dispatchDragLiftLocked()
        } else if (cursorX != lastDispatchedX || cursorY != lastDispatchedY) {
            dispatchDragContinueLocked()
        }
    }

    private fun dispatchDragContinueLocked() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val stroke = activeStroke ?: return
        val nextX = cursorX
        val nextY = cursorY
        val path = Path().apply {
            moveTo(lastDispatchedX, lastDispatchedY)
            lineTo(nextX, nextY)
        }
        lastDispatchedX = nextX
        lastDispatchedY = nextY
        val nextStroke = stroke.continueStroke(path, 0L, 28L, true)
        activeStroke = nextStroke
        isGestureInFlight = true
        val ok = dispatchGesture(
            GestureDescription.Builder().addStroke(nextStroke).build(),
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    onDragSegmentCompleted()
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    resetDragState()
                }
            },
            mainHandler
        )
        if (!ok) {
            resetDragState()
        }
    }

    private fun dispatchDragLiftLocked() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            resetDragState()
            return
        }
        val stroke = activeStroke
        if (stroke == null) {
            resetDragState()
            return
        }
        val path = Path().apply {
            moveTo(lastDispatchedX, lastDispatchedY)
            lineTo(cursorX, cursorY)
        }
        val liftStroke = stroke.continueStroke(path, 0L, 20L, false)
        isGestureInFlight = true
        val ok = dispatchGesture(
            GestureDescription.Builder().addStroke(liftStroke).build(),
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    resetDragState()
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    resetDragState()
                }
            },
            mainHandler
        )
        if (!ok) {
            resetDragState()
        }
    }

    private fun resetDragState() {
        isDragSessionActive = false
        isGestureInFlight = false
        activeStroke = null
        pendingLift = false
        cursorView?.setDragging(false)
    }

    fun performScroll(direction: String, stepScale: Float = 1f) {
        mainHandler.post {
            if (isDragSessionActive) return@post
            updateCursorPositionOnMain(show = true)

            val pad = 48f
            val startX = cursorX.coerceIn(pad, max(pad, screenWidth - pad))
            val startY = cursorY.coerceIn(pad, max(pad, screenHeight - pad))
            val distV = min(screenHeight * 0.24f, 340f) * stepScale.coerceIn(0.4f, 1.5f)
            val distH = min(screenWidth * 0.28f, 300f) * stepScale.coerceIn(0.4f, 1.5f)

            var endX = startX
            var endY = startY
            when (direction) {
                // Arrow Up = reveal content above = swipe finger downward
                "up" -> endY = (startY + distV).coerceIn(pad, max(pad, screenHeight - pad))
                // Arrow Down = reveal content below = swipe finger upward
                "down" -> endY = (startY - distV).coerceIn(pad, max(pad, screenHeight - pad))
                // Arrow Left = reveal content left = swipe finger rightward
                "left" -> endX = (startX + distH).coerceIn(pad, max(pad, screenWidth - pad))
                // Arrow Right = reveal content right = swipe finger leftward
                "right" -> endX = (startX - distH).coerceIn(pad, max(pad, screenWidth - pad))
                else -> return@post
            }

            if (startX == endX && startY == endY) return@post
            val path = Path().apply {
                moveTo(startX, startY)
                lineTo(endX, endY)
            }
            val stroke = GestureDescription.StrokeDescription(path, 0L, 140L)
            dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
        }
    }

    fun performBack(): Boolean {
        return performGlobalAction(GLOBAL_ACTION_BACK)
    }

    fun cancelActiveGestures() {
        mainHandler.post {
            if (isDragSessionActive) {
                pendingLift = true
                if (!isGestureInFlight) {
                    dispatchDragLiftLocked()
                }
            }
            hideCursor()
        }
    }

    private fun updateCursorPositionOnMain(show: Boolean) {
        val view = cursorView ?: return
        val params = cursorParams ?: return
        params.x = (cursorX - dotSizePx / 2f).toInt()
        params.y = (cursorY - dotSizePx / 2f).toInt()
        try {
            windowManager.updateViewLayout(view, params)
        } catch (_: Exception) {
        }
        if (show) {
            mainHandler.removeCallbacks(fadeOutRunnable)
            view.animate().cancel()
            view.alpha = 1f
            if (!isDragSessionActive) {
                mainHandler.postDelayed(fadeOutRunnable, 2500L)
            }
        }
    }

    private class CursorDotView(context: Context) : View(context) {
        private var dragging = false
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.FILL
            color = 0xCC34D399.toInt()
        }
        private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 3.5f
            color = 0xEEF1F5F9.toInt()
        }

        fun setDragging(active: Boolean) {
            if (dragging != active) {
                dragging = active
                fillPaint.color = if (active) 0xE6F59E0B.toInt() else 0xCC34D399.toInt()
                invalidate()
            }
        }

        override fun onDraw(canvas: Canvas) {
            val cx = width / 2f
            val cy = height / 2f
            val r = min(cx, cy) - 4f
            if (r > 2f) {
                canvas.drawCircle(cx, cy, r, fillPaint)
                canvas.drawCircle(cx, cy, r, ringPaint)
            }
        }
    }
}
