package com.example.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address

object WifiNetworkHelper {

    fun getActiveWifiIpv4(context: Context): String? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                val ip = extractIpv4(cm.getLinkProperties(active))
                if (ip != null) return ip
            }
        }
        @Suppress("DEPRECATION")
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                val ip = extractIpv4(cm.getLinkProperties(net))
                if (ip != null) return ip
            }
        }
        return null
    }

    private fun extractIpv4(linkProperties: LinkProperties?): String? {
        val addrs = linkProperties?.linkAddresses ?: return null
        for (linkAddr in addrs) {
            val addr = linkAddr.address
            if (addr is Inet4Address && !addr.isLoopbackAddress) {
                val host = addr.hostAddress
                if (!host.isNullOrBlank()) return host
            }
        }
        return null
    }

    fun registerWifiMonitor(
        context: Context,
        onWifiChanged: (String?) -> Unit
    ): ConnectivityManager.NetworkCallback {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                onWifiChanged(getActiveWifiIpv4(context))
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                onWifiChanged(getActiveWifiIpv4(context))
            }

            override fun onLost(network: Network) {
                onWifiChanged(getActiveWifiIpv4(context))
            }
        }
        cm.registerNetworkCallback(request, callback)
        return callback
    }

    fun unregisterWifiMonitor(context: Context, callback: ConnectivityManager.NetworkCallback?) {
        if (callback == null) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (_: Exception) {
        }
    }
}
