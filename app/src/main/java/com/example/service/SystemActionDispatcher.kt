package com.example.service

import android.content.Context
import android.media.AudioManager
import android.os.SystemClock
import android.view.KeyEvent
import org.json.JSONObject

class SystemActionDispatcher(context: Context) {
    private val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager

    fun dispatchCommand(json: JSONObject): Boolean {
        val type = json.optString("type", "")
        val service = RemoteAccessibilityService.instance

        return when (type) {
            "move" -> {
                val dx = json.optDouble("dx", 0.0).toFloat()
                val dy = json.optDouble("dy", 0.0).toFloat()
                service?.moveCursorBy(dx, dy)
                service != null
            }
            "tap" -> {
                service?.performTap()
                service != null
            }
            "drag_start" -> {
                service?.startDrag()
                service != null
            }
            "drag_move" -> {
                val dx = json.optDouble("dx", 0.0).toFloat()
                val dy = json.optDouble("dy", 0.0).toFloat()
                service?.dragMoveBy(dx, dy)
                service != null
            }
            "drag_end" -> {
                service?.endDrag()
                service != null
            }
            "scroll" -> {
                val dir = json.optString("dir", "")
                val scale = json.optDouble("scale", 1.0).toFloat()
                service?.performScroll(dir, scale)
                service != null
            }
            "back" -> {
                service?.performBack() ?: false
            }
            "media_toggle" -> {
                dispatchMediaPlayPause()
                true
            }
            "vol_up" -> {
                audioManager.adjustStreamVolume(
                    AudioManager.STREAM_MUSIC,
                    AudioManager.ADJUST_RAISE,
                    AudioManager.FLAG_SHOW_UI
                )
                true
            }
            "vol_down" -> {
                audioManager.adjustStreamVolume(
                    AudioManager.STREAM_MUSIC,
                    AudioManager.ADJUST_LOWER,
                    AudioManager.FLAG_SHOW_UI
                )
                true
            }
            "ping" -> true
            else -> false
        }
    }

    private fun dispatchMediaPlayPause() {
        val now = SystemClock.uptimeMillis()
        val down = KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE, 0)
        val up = KeyEvent(now, now, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE, 0)
        audioManager.dispatchMediaKeyEvent(down)
        audioManager.dispatchMediaKeyEvent(up)
    }

    fun cancelAll() {
        RemoteAccessibilityService.instance?.cancelActiveGestures()
    }
}
