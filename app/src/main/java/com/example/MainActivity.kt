package com.example

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.example.network.WifiNetworkHelper
import com.example.security.PendingPairRequest
import com.example.service.HostRuntime
import com.example.service.HostUiState
import com.example.service.RemoteAccessibilityService
import com.example.service.RemoteHostService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class MainActivity : Activity() {

    private object Palette {
        val BG = Color.parseColor("#0D0F12")
        val SURFACE = Color.parseColor("#161920")
        val SURFACE_ALT = Color.parseColor("#1D222B")
        val BORDER = Color.parseColor("#262B36")
        val TEXT = Color.parseColor("#F1F5F9")
        val MUTED = Color.parseColor("#94A3B8")
        val ACCENT = Color.parseColor("#34D399")
        val ACCENT_TEXT = Color.parseColor("#041E14")
        val WARN = Color.parseColor("#F59E0B")
        val ERROR = Color.parseColor("#F87171")
        val ERROR_BG = Color.parseColor("#3B161B")
        val RIPPLE = Color.parseColor("#33FFFFFF")
    }

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var tickerJob: Job? = null
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null

    private var activeDialogRequestId: String? = null
    private var activeDialog: AlertDialog? = null

    private lateinit var statusPill: TextView
    private lateinit var wifiStatusText: TextView
    private lateinit var a11yStatusText: TextView
    private lateinit var a11yButton: Button
    private lateinit var notifRow: LinearLayout
    private lateinit var notifButton: Button
    private lateinit var toggleServerBtn: Button
    private lateinit var statusBanner: TextView
    private lateinit var serverDetailsBox: LinearLayout
    private lateinit var urlValueText: TextView
    private lateinit var pinValueText: TextView
    private lateinit var refreshPinBtn: Button
    private lateinit var lockoutText: TextView
    private lateinit var fingerprintValueText: TextView
    private lateinit var controllersContainer: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(buildRootView())
        configureEdgeToEdgeDark()

        uiScope.launch {
            HostRuntime.uiState.collect { state ->
                renderState(state)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        RemoteAccessibilityService.onAvailabilityChanged = {
            uiScope.launch { HostRuntime.refreshState(applicationContext) }
        }
        wifiCallback = WifiNetworkHelper.registerWifiMonitor(applicationContext) {
            uiScope.launch { HostRuntime.refreshState(applicationContext) }
        }
        HostRuntime.refreshState(applicationContext)

        tickerJob?.cancel()
        tickerJob = uiScope.launch {
            while (isActive) {
                delay(1000L)
                HostRuntime.refreshState(applicationContext)
            }
        }
    }

    override fun onPause() {
        super.onPause()
        tickerJob?.cancel()
        tickerJob = null
        RemoteAccessibilityService.onAvailabilityChanged = null
        WifiNetworkHelper.unregisterWifiMonitor(applicationContext, wifiCallback)
        wifiCallback = null
    }

    override fun onDestroy() {
        activeDialog?.dismiss()
        activeDialog = null
        uiScope.cancel()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun configureEdgeToEdgeDark() {
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            window.decorView.post {
                window.insetsController?.setSystemBarsAppearance(
                    0,
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                        WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                )
            }
        } else {
            window.decorView.systemUiVisibility = (
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                )
        }
    }

    private fun buildRootView(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Palette.BG)
            isFillViewport = true
            clipToPadding = false
        }

        val outerFrame = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val maxW = dp(600)
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_HORIZONTAL
            ).apply {
                val screenW = resources.displayMetrics.widthPixels
                if (screenW > maxW) width = maxW
            }
            setPadding(dp(16), dp(16), dp(16), dp(24))
        }

        scroll.setOnApplyWindowInsetsListener { v, insets ->
            val topPad: Int
            val bottomPad: Int
            val leftPad: Int
            val rightPad: Int
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val sys = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                topPad = sys.top
                bottomPad = sys.bottom
                leftPad = sys.left
                rightPad = sys.right
            } else {
                @Suppress("DEPRECATION")
                topPad = insets.systemWindowInsetTop
                @Suppress("DEPRECATION")
                bottomPad = insets.systemWindowInsetBottom
                @Suppress("DEPRECATION")
                leftPad = insets.systemWindowInsetLeft
                @Suppress("DEPRECATION")
                rightPad = insets.systemWindowInsetRight
            }
            v.setPadding(leftPad, topPad, rightPad, bottomPad)
            insets
        }

        // Header Row
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(4), dp(2), dp(12))
        }
        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        titleCol.addView(TextView(this).apply {
            text = getString(R.string.app_name)
            setTextColor(Palette.TEXT)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
            setTypeface(Typeface.DEFAULT_BOLD)
        })
        titleCol.addView(TextView(this).apply {
            text = "Local Wi-Fi remote host"
            setTextColor(Palette.MUTED)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        })
        statusPill = TextView(this).apply {
            text = "Stopped"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        header.addView(titleCol)
        header.addView(statusPill)
        column.addView(header)

        // Status Banner (errors / Wi-Fi auto-shutdown notices)
        statusBanner = TextView(this).apply {
            visibility = View.GONE
            setTextColor(Palette.WARN)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            background = cardDrawable(Palette.SURFACE_ALT, Palette.WARN)
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        column.addView(statusBanner, spaceBelow(12))

        // Readiness Card
        val readyCard = makeCard().apply {
            addView(sectionLabel("READINESS"))

            wifiStatusText = TextView(this@MainActivity).apply {
                setTextColor(Palette.TEXT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            }
            addView(wifiStatusText, spaceBelow(10))

            val a11yRow = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            a11yStatusText = TextView(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            }
            a11yButton = makeSecondaryButton("Enable").apply {
                setOnClickListener {
                    startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                }
            }
            a11yRow.addView(a11yStatusText)
            a11yRow.addView(a11yButton)
            addView(a11yRow)

            notifRow = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                visibility = View.GONE
            }
            val notifLabel = TextView(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                text = "Notifications needed for Stop Server bar"
                setTextColor(Palette.MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            }
            notifButton = makeSecondaryButton("Allow").apply {
                setOnClickListener { requestNotificationPermission() }
            }
            notifRow.addView(notifLabel)
            notifRow.addView(notifButton)
            addView(notifRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) })
        }
        column.addView(readyCard, spaceBelow(12))

        // Server Control & Pairing Card
        val serverCard = makeCard().apply {
            addView(sectionLabel("HOST SERVER & PAIRING"))

            toggleServerBtn = Button(this@MainActivity).apply {
                isAllCaps = false
                minHeight = dp(48)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                setTypeface(Typeface.DEFAULT_BOLD)
                setOnClickListener {
                    val state = HostRuntime.uiState.value
                    if (state.isRunning) {
                        RemoteHostService.stop(this@MainActivity)
                    } else {
                        RemoteHostService.start(this@MainActivity)
                    }
                }
            }
            addView(toggleServerBtn, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ))

            serverDetailsBox = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                visibility = View.GONE
            }

            serverDetailsBox.addView(TextView(this@MainActivity).apply {
                text = "Browser URL (tap to copy)"
                setTextColor(Palette.MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }, spaceTop(14))

            urlValueText = TextView(this@MainActivity).apply {
                setTextColor(Palette.ACCENT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
                typeface = Typeface.MONOSPACE
                background = rippleCardDrawable(Palette.SURFACE_ALT, Palette.BORDER)
                minHeight = dp(48)
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(12), dp(10), dp(12), dp(10))
                setOnClickListener {
                    val url = HostRuntime.uiState.value.serverUrl ?: return@setOnClickListener
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("Remote URL", url))
                    Toast.makeText(this@MainActivity, "Copied URL", Toast.LENGTH_SHORT).show()
                }
            }
            serverDetailsBox.addView(urlValueText, spaceTop(6))

            // 3-digit PIN row
            val pinRow = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val pinCol = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            pinCol.addView(TextView(this@MainActivity).apply {
                text = "3-Digit Pairing PIN (rotates per pairing)"
                setTextColor(Palette.MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            })
            pinValueText = TextView(this@MainActivity).apply {
                setTextColor(Palette.TEXT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 30f)
                typeface = Typeface.MONOSPACE
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                letterSpacing = 0.2f
            }
            pinCol.addView(pinValueText)

            refreshPinBtn = makeSecondaryButton("New PIN").apply {
                setOnClickListener { HostRuntime.rotatePin(this@MainActivity) }
            }
            pinRow.addView(pinCol)
            pinRow.addView(refreshPinBtn)
            serverDetailsBox.addView(pinRow, spaceTop(14))

            lockoutText = TextView(this@MainActivity).apply {
                visibility = View.GONE
                setTextColor(Palette.ERROR)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }
            serverDetailsBox.addView(lockoutText, spaceTop(4))

            serverDetailsBox.addView(TextView(this@MainActivity).apply {
                text = "TLS SHA-256 Fingerprint"
                setTextColor(Palette.MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }, spaceTop(12))

            fingerprintValueText = TextView(this@MainActivity).apply {
                setTextColor(Palette.TEXT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = Typeface.MONOSPACE
                minHeight = dp(48)
                gravity = Gravity.CENTER_VERTICAL
                setOnClickListener {
                    val full = HostRuntime.uiState.value.fullFingerprint
                    if (full.isNotEmpty()) {
                        AlertDialog.Builder(this@MainActivity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                            .setTitle("Certificate SHA-256")
                            .setMessage(full)
                            .setPositiveButton("Close", null)
                            .show()
                    }
                }
            }
            serverDetailsBox.addView(fingerprintValueText, spaceTop(2))

            addView(serverDetailsBox)
        }
        column.addView(serverCard, spaceBelow(12))

        // Active Controllers Card
        val controllersCard = makeCard().apply {
            addView(sectionLabel("ACTIVE CONTROLLERS"))
            controllersContainer = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
            }
            addView(controllersContainer)
        }
        column.addView(controllersCard)

        outerFrame.addView(column)
        scroll.addView(outerFrame)
        return scroll
    }

    private fun renderState(state: HostUiState) {
        if (state.isRunning) {
            statusPill.text = "Hosting"
            statusPill.setTextColor(Palette.ACCENT_TEXT)
            statusPill.background = pillDrawable(Palette.ACCENT)
        } else {
            statusPill.text = "Stopped"
            statusPill.setTextColor(Palette.MUTED)
            statusPill.background = pillDrawable(Palette.SURFACE_ALT)
        }

        if (!state.statusMessage.isNullOrBlank()) {
            statusBanner.text = state.statusMessage
            statusBanner.visibility = View.VISIBLE
        } else {
            statusBanner.visibility = View.GONE
        }

        wifiStatusText.text = if (state.wifiIp != null) {
            "Wi-Fi: ${state.wifiIp}"
        } else {
            "Wi-Fi: Disconnected (connect to local Wi-Fi)"
        }
        wifiStatusText.setTextColor(if (state.wifiIp != null) Palette.TEXT else Palette.WARN)

        if (state.accessibilityEnabled) {
            a11yStatusText.text = "Accessibility Control: Ready"
            a11yStatusText.setTextColor(Palette.ACCENT)
            a11yButton.text = "Settings"
        } else {
            a11yStatusText.text = "Accessibility Control: Required"
            a11yStatusText.setTextColor(Palette.WARN)
            a11yButton.text = "Enable"
        }

        val needsNotifPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        notifRow.visibility = if (needsNotifPerm) View.VISIBLE else View.GONE

        if (state.isRunning) {
            toggleServerBtn.text = "Stop Server (Kill Switch)"
            toggleServerBtn.setTextColor(Palette.ERROR)
            toggleServerBtn.background = rippleCardDrawable(Palette.ERROR_BG, Palette.ERROR)
            serverDetailsBox.visibility = View.VISIBLE
            urlValueText.text = state.serverUrl ?: ""
            pinValueText.text = state.pin
            fingerprintValueText.text = "${state.shortFingerprint}  (tap for full)"

            if (state.lockoutRemainingSeconds > 0L) {
                lockoutText.visibility = View.VISIBLE
                lockoutText.text = "PIN locked due to failed attempts (${state.lockoutRemainingSeconds}s)"
            } else {
                lockoutText.visibility = View.GONE
            }
        } else {
            toggleServerBtn.text = "Start Server"
            toggleServerBtn.setTextColor(Palette.ACCENT_TEXT)
            toggleServerBtn.background = rippleCardDrawable(Palette.ACCENT, Palette.ACCENT)
            toggleServerBtn.isEnabled = state.wifiIp != null
            toggleServerBtn.alpha = if (state.wifiIp != null) 1f else 0.5f
            serverDetailsBox.visibility = View.GONE
        }

        renderControllers(state)
        handlePendingPairingDialogs(state.pendingPairings)
    }

    private fun renderControllers(state: HostUiState) {
        controllersContainer.removeAllViews()
        if (state.activeSessions.isEmpty()) {
            controllersContainer.addView(TextView(this).apply {
                text = if (state.isRunning) {
                    "No controllers paired yet. Open the URL above in any Wi-Fi browser."
                } else {
                    "Start the server to pair browser controllers."
                }
                setTextColor(Palette.MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            })
            return
        }

        val now = System.currentTimeMillis()
        for ((index, session) in state.activeSessions.withIndex()) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = cardDrawable(Palette.SURFACE_ALT, Palette.BORDER)
                setPadding(dp(12), dp(10), dp(10), dp(10))
            }

            val infoCol = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            infoCol.addView(TextView(this).apply {
                text = session.browserName
                setTextColor(Palette.TEXT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                setTypeface(Typeface.DEFAULT_BOLD)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            })
            val agoSec = ((now - session.lastActiveMs).coerceAtLeast(0L)) / 1000L
            val agoText = if (agoSec < 3L) "active now" else "${agoSec}s ago"
            infoCol.addView(TextView(this).apply {
                text = "${session.ip} · $agoText"
                setTextColor(Palette.MUTED)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = Typeface.MONOSPACE
            })

            val revokeBtn = Button(this).apply {
                text = "Revoke"
                isAllCaps = false
                minHeight = dp(48)
                setTextColor(Palette.ERROR)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setTypeface(Typeface.DEFAULT_BOLD)
                background = rippleCardDrawable(Palette.ERROR_BG, Palette.ERROR)
                setPadding(dp(14), 0, dp(14), 0)
                setOnClickListener {
                    HostRuntime.revokeController(this@MainActivity, session.id)
                }
            }

            row.addView(infoCol)
            row.addView(revokeBtn)
            controllersContainer.addView(
                row,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    if (index > 0) topMargin = dp(8)
                }
            )
        }
    }

    private fun handlePendingPairingDialogs(pending: List<PendingPairRequest>) {
        val next = pending.firstOrNull()
        if (next == null) {
            if (activeDialog != null) {
                activeDialog?.dismiss()
                activeDialog = null
                activeDialogRequestId = null
            }
            return
        }
        if (activeDialogRequestId == next.requestId && activeDialog?.isShowing == true) {
            return
        }
        activeDialog?.dismiss()
        activeDialogRequestId = next.requestId
        activeDialog = AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("Approve Controller?")
            .setMessage(
                "IP Address: ${next.ip}\n" +
                    "Browser: ${next.browserName}\n\n" +
                    "User-Agent:\n${next.userAgent}"
            )
            .setCancelable(false)
            .setPositiveButton("Allow") { _, _ ->
                activeDialogRequestId = null
                activeDialog = null
                HostRuntime.resolvePairing(this, next.requestId, true)
            }
            .setNegativeButton("Deny") { _, _ ->
                activeDialogRequestId = null
                activeDialog = null
                HostRuntime.resolvePairing(this, next.requestId, false)
            }
            .show()
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        HostRuntime.refreshState(applicationContext)
    }

    private fun makeCard(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardDrawable(Palette.SURFACE, Palette.BORDER)
            setPadding(dp(16), dp(14), dp(16), dp(16))
        }
    }

    private fun sectionLabel(title: String): TextView {
        return TextView(this).apply {
            text = title
            setTextColor(Palette.MUTED)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(Typeface.DEFAULT_BOLD)
            letterSpacing = 0.08f
            setPadding(0, 0, 0, dp(10))
        }
    }

    private fun makeSecondaryButton(label: String): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            minHeight = dp(48)
            setTextColor(Palette.TEXT)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(Typeface.DEFAULT_BOLD)
            background = rippleCardDrawable(Palette.SURFACE_ALT, Palette.BORDER)
            setPadding(dp(14), 0, dp(14), 0)
        }
    }

    private fun cardDrawable(fillColor: Int, strokeColor: Int): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(12).toFloat()
            setColor(fillColor)
            setStroke(dp(1), strokeColor)
        }
    }

    private fun rippleCardDrawable(fillColor: Int, strokeColor: Int): RippleDrawable {
        return RippleDrawable(
            ColorStateList.valueOf(Palette.RIPPLE),
            cardDrawable(fillColor, strokeColor),
            null
        )
    }

    private fun pillDrawable(fillColor: Int): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(20).toFloat()
            setColor(fillColor)
        }
    }

    private fun spaceBelow(dpVal: Int): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(dpVal) }
    }

    private fun spaceTop(dpVal: Int): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(dpVal) }
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt()
    }
}
