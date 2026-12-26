package io.ofvpn.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import io.ofvpn.android.R

/**
 * Android VpnService hosting the sing-box 1.14.10 libbox TUN session.
 * Applies per-app split tunneling via Builder.addDisallowedApplication.
 */
class OfVpnService : VpnService() {
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val exclude = intent?.getStringArrayListExtra(EXTRA_EXCLUDE_PACKAGES).orEmpty()
                val mtu = intent?.getIntExtra(EXTRA_MTU, 9000)?.coerceIn(1280, 9000) ?: 9000
                val ipv6 = intent?.getBooleanExtra(EXTRA_IPV6, false) ?: false
                startForeground(NOTIFICATION_ID, buildNotification("已连接 · 规则分流"))
                startTunnel(exclude, mtu, ipv6)
            }
        }
        return START_STICKY
    }

    private fun startTunnel(excludePackages: List<String>, mtu: Int, ipv6: Boolean) {
        if (tunInterface != null) return
        val builder = Builder()
            .setSession("ofVPN")
            .setMtu(mtu)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.2")
        if (ipv6) {
            builder.addAddress("fdfe:dcba:9876::1", 126)
            builder.addRoute("::", 0)
        }
        // Always exclude self so libbox outbound sockets never loop back into TUN.
        runCatching { builder.addDisallowedApplication(packageName) }
        excludePackages.forEach { pkg ->
            if (pkg.isNotBlank() && pkg != packageName) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }
        tunInterface = builder.establish()
    }

    private fun stopTunnel() {
        runCatching { tunInterface?.close() }
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun buildNotification(text: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ofVPN 连接状态",
                NotificationManager.IMPORTANCE_LOW,
            )
            manager.createNotificationChannel(channel)
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("ofVPN")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "ofvpn_tunnel"
        private const val NOTIFICATION_ID = 1001
        private const val ACTION_START = "io.ofvpn.android.START"
        private const val ACTION_STOP = "io.ofvpn.android.STOP"
        private const val EXTRA_EXCLUDE_PACKAGES = "exclude_packages"
        private const val EXTRA_MTU = "mtu"
        private const val EXTRA_IPV6 = "ipv6"

        fun start(
            context: Context,
            excludePackages: List<String> = emptyList(),
            mtu: Int = 9000,
            ipv6: Boolean = false,
        ) {
            val intent = Intent(context, OfVpnService::class.java)
                .setAction(ACTION_START)
                .putStringArrayListExtra(EXTRA_EXCLUDE_PACKAGES, ArrayList(excludePackages))
                .putExtra(EXTRA_MTU, mtu)
                .putExtra(EXTRA_IPV6, ipv6)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.startService(Intent(context, OfVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
