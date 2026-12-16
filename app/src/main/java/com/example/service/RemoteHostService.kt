package com.example.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.os.Build
import android.os.IBinder
import com.example.MainActivity
import com.example.R
import com.example.network.WifiNetworkHelper
import com.example.security.ControllerSession
import com.example.security.PendingPairRequest
import com.example.security.SecurityManager
import com.example.security.TlsCertificateManager
import com.example.server.EmbeddedTlsServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class HostUiState(
    val isRunning: Boolean = false,
    val wifiIp: String? = null,
    val port: Int = 8443,
    val pin: String = "---",
    val lockoutRemainingSeconds: Long = 0L,
    val shortFingerprint: String = "",
    val fullFingerprint: String = "",
    val accessibilityEnabled: Boolean = false,
    val pendingPairings: List<PendingPairRequest> = emptyList(),
    val activeSessions: List<ControllerSession> = emptyList(),
    val statusMessage: String? = null
) {
    val serverUrl: String?
        get() = if (isRunning && !wifiIp.isNullOrBlank()) "https://$wifiIp:$port" else null
}

object HostRuntime {
    val securityManager = SecurityManager()
    private val _uiState = MutableStateFlow(HostUiState())
    val uiState: StateFlow<HostUiState> = _uiState.asStateFlow()

    @Volatile
    internal var activeServer: EmbeddedTlsServer? = null

    @Volatile
    internal var dispatcher: SystemActionDispatcher? = null

    fun refreshState(
        context: Context,
        isRunning: Boolean? = null,
        wifiIp: String? = WifiNetworkHelper.getActiveWifiIpv4(context),
        port: Int? = null,
        shortFp: String? = null,
        fullFp: String? = null,
        statusMessage: String? = null
    ) {
        val prev = _uiState.value
        _uiState.value = prev.copy(
            isRunning = isRunning ?: prev.isRunning,
            wifiIp = wifiIp,
            port = port ?: prev.port,
            pin = securityManager.getPin(),
            lockoutRemainingSeconds = securityManager.getLockoutRemainingSeconds(),
            shortFingerprint = shortFp ?: prev.shortFingerprint,
            fullFingerprint = fullFp ?: prev.fullFingerprint,
            accessibilityEnabled = RemoteAccessibilityService.isRunning(),
            pendingPairings = securityManager.getPendingPairings(),
            activeSessions = securityManager.getActiveSessions(),
            statusMessage = statusMessage
        )
    }

    fun rotatePin(context: Context) {
        securityManager.rotatePin()
        refreshState(context)
    }

    fun resolvePairing(context: Context, requestId: String, allow: Boolean) {
        securityManager.resolvePendingPairing(requestId, allow)
        refreshState(context)
    }

    fun revokeController(context: Context, sessionId: String) {
        securityManager.revokeSessionById(sessionId)
        activeServer?.closeConnectionsForSession(sessionId)
        refreshState(context)
    }
}

class RemoteHostService : Service() {

    companion object {
        const val ACTION_START = "com.example.action.START_HOST"
        const val ACTION_STOP = "com.example.action.STOP_HOST"
        private const val CHANNEL_ID = "simpleremotehost_server"
        private const val NOTIF_ID = 1001
        private const val DEFAULT_PORT = 8443

        fun start(context: Context) {
            val intent = Intent(context, RemoteHostService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, RemoteHostService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private var boundWifiIp: String? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        HostRuntime.dispatcher = SystemActionDispatcher(applicationContext)
        HostRuntime.securityManager.onStateChanged = {
            HostRuntime.refreshState(applicationContext)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                shutdownServer("Server stopped.")
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startServerFlow()
            }
        }
        return START_NOT_STICKY
    }

    private fun startServerFlow() {
        val wifiIp = WifiNetworkHelper.getActiveWifiIpv4(applicationContext)
        if (wifiIp == null) {
            // Must enter foreground briefly or stop cleanly if started via startForegroundService
            postForegroundNotification("Waiting for Wi-Fi", "Connect to Wi-Fi to host")
            shutdownServer("Wi-Fi is not connected. Connect to a Wi-Fi network first.")
            return
        }

        if (HostRuntime.activeServer != null && boundWifiIp == wifiIp) {
            HostRuntime.refreshState(applicationContext, isRunning = true, wifiIp = wifiIp)
            return
        }

        postForegroundNotification(
            getString(R.string.notification_title),
            "Hosting at https://$wifiIp:$DEFAULT_PORT"
        )

        wifiCallback?.let { WifiNetworkHelper.unregisterWifiMonitor(applicationContext, it) }
        wifiCallback = WifiNetworkHelper.registerWifiMonitor(applicationContext) { currentIp ->
            if (currentIp == null) {
                shutdownServer("Wi-Fi disconnected. Server shut down automatically.")
            } else if (boundWifiIp != null && currentIp != boundWifiIp) {
                shutdownServer("Wi-Fi IP changed. Restart server to bind new address.")
            }
        }

        serviceScope.launch {
            try {
                HostRuntime.activeServer?.stop()
                val tls = TlsCertificateManager.getOrCreateForIp(applicationContext, wifiIp)
                val dispatcher = HostRuntime.dispatcher ?: SystemActionDispatcher(applicationContext)
                var chosenPort = DEFAULT_PORT
                var startedServer: EmbeddedTlsServer? = null
                var lastErr: Exception? = null

                for (candidatePort in DEFAULT_PORT..(DEFAULT_PORT + 6)) {
                    try {
                        val srv = EmbeddedTlsServer(
                            wifiIp = wifiIp,
                            port = candidatePort,
                            tlsMaterial = tls,
                            securityManager = HostRuntime.securityManager,
                            dispatcher = dispatcher
                        )
                        srv.start()
                        startedServer = srv
                        chosenPort = candidatePort
                        break
                    } catch (e: Exception) {
                        lastErr = e
                    }
                }

                if (startedServer == null) {
                    throw lastErr ?: IllegalStateException("Unable to bind port")
                }

                boundWifiIp = wifiIp
                HostRuntime.activeServer = startedServer
                HostRuntime.securityManager.rotatePin()
                HostRuntime.refreshState(
                    context = applicationContext,
                    isRunning = true,
                    wifiIp = wifiIp,
                    port = chosenPort,
                    shortFp = tls.sha256ShortFingerprint,
                    fullFp = tls.sha256FullFingerprint,
                    statusMessage = null
                )
                postForegroundNotification(
                    getString(R.string.notification_title),
                    "https://$wifiIp:$chosenPort · PIN ${HostRuntime.securityManager.getPin()}"
                )
            } catch (e: Exception) {
                shutdownServer("Failed to start server: ${e.message ?: "unknown error"}")
            }
        }
    }

    private fun shutdownServer(message: String?) {
        WifiNetworkHelper.unregisterWifiMonitor(applicationContext, wifiCallback)
        wifiCallback = null
        boundWifiIp = null

        HostRuntime.activeServer?.stop()
        HostRuntime.activeServer = null
        HostRuntime.dispatcher?.cancelAll()
        HostRuntime.securityManager.clearAll()

        HostRuntime.refreshState(
            context = applicationContext,
            isRunning = false,
            shortFp = "",
            fullFp = "",
            statusMessage = message
        )

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    override fun onDestroy() {
        WifiNetworkHelper.unregisterWifiMonitor(applicationContext, wifiCallback)
        wifiCallback = null
        HostRuntime.activeServer?.stop()
        HostRuntime.activeServer = null
        HostRuntime.dispatcher?.cancelAll()
        HostRuntime.securityManager.clearAll()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notification_channel_desc)
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun postForegroundNotification(title: String, text: String) {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, RemoteHostService::class.java).setAction(ACTION_STOP)
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val action = Notification.Action.Builder(
            null,
            getString(R.string.notification_stop_action),
            stopPi
        ).build()

        val notification = builder
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(contentPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(action)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }
}
