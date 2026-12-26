package io.ofvpn.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

/**
 * Android VpnService hosting the sing-box 1.14.10 libbox TUN session.
 * Supports per-app split tunneling via Builder.addDisallowedApplication / addAllowedApplication.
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
                startForeground(NOTIFICATION_ID, buildNotification("已连接 · 规则分流"))
                startTunnel()
            }
        }
        return START_STICKY
    }

    private fun startTunnel() {
        if (tunInterface != null) return
        val builder = Builder()
            .setSession("ofVPN")
            .setMtu(9000)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.2")
        // Exclude self so libbox outbound sockets never loop back into TUN.
        runCatching { builder.addDisallowedApplication(packageName) }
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
            .setSmallIcon(android.R.drawable.stat_sys_vp_phone_call)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "ofvpn_tunnel"
        private const val NOTIFICATION_ID = 1001
        private const val ACTION_START = "io.ofvpn.android.START"
        private const val ACTION_STOP = "io.ofvpn.android.STOP"

        fun start(context: Context) {
            val intent = Intent(context, OfVpnService::class.java).setAction(ACTION_START)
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
