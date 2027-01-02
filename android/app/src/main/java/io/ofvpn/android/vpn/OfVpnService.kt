package io.ofvpn.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification as LibboxNotification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import io.ofvpn.android.R
import io.ofvpn.android.core.OfVpnMobileBridge
import io.ofvpn.android.core.RoutingMode
import io.ofvpn.android.core.VpnLogEntry
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android VpnService hosting the pinned `sing-box 1.14.10` `libbox` TUN core.
 *
 * Lifecycle:
 * 1. `Libbox.setup(SetupOptions)` initializes working/cache paths once per process.
 * 2. `Libbox.newCommandServer(handler, platformInterface)` starts the native core and invokes
 *    `PlatformInterface.openTun(TunOptions)` to configure the Android `VpnService.Builder`.
 * 3. `PlatformInterface.autoDetectInterfaceControl(fd)` delegates directly to `protect(fd)`
 *    so outbound proxy sockets never loop back into the TUN interface.
 */
class OfVpnService : VpnService(), PlatformInterface, CommandServerHandler {
    private val worker = Executors.newSingleThreadExecutor()

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var commandServer: CommandServer? = null

    @Volatile
    private var lastConfigJson: String? = null

    @Volatile
    private var lastExcludePackages: List<String> = emptyList()

    @Volatile
    private var lastMtu: Int = 9000

    @Volatile
    private var lastIpv6: Boolean = false

    @Volatile
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var activeInterfaceName: String = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                worker.execute {
                    stopTunnelLocked()
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            else -> {
                val exclude = intent?.getStringArrayListExtra(EXTRA_EXCLUDE_PACKAGES).orEmpty()
                val mtu = intent?.getIntExtra(EXTRA_MTU, 9000)?.coerceIn(1280, 9000) ?: 9000
                val ipv6 = intent?.getBooleanExtra(EXTRA_IPV6, false) ?: false
                val statusText = intent?.getStringExtra(EXTRA_STATUS_TEXT) ?: "已连接 · 规则分流"
                val configJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
                    ?.takeIf { it.isNotBlank() }
                    ?: OfVpnMobileBridge.buildFallbackTunConfigJson(
                        excludePackages = exclude,
                        perAppRules = emptyList(),
                        routingMode = RoutingMode.Rule,
                        mtu = mtu,
                        ipv6 = ipv6,
                    )
                lastExcludePackages = exclude
                lastMtu = mtu
                lastIpv6 = ipv6
                lastConfigJson = configJson

                startForeground(NOTIFICATION_ID, buildNotification(statusText))
                worker.execute { startLibboxLocked(configJson) }
            }
        }
        return START_STICKY
    }

    private fun ensureLibboxSetup() {
        if (!libboxInitialized.compareAndSet(false, true)) return
        val baseDir = File(filesDir, "sing-box").apply { mkdirs() }
        val workDir = File(baseDir, "working").apply { mkdirs() }
        val tempDir = File(cacheDir, "sing-box-tmp").apply { mkdirs() }
        val options = SetupOptions().apply {
            basePath = baseDir.absolutePath
            workingPath = workDir.absolutePath
            tempPath = tempDir.absolutePath
            fixAndroidStack = true
            logMaxLines = 300L
            oomKillerEnabled = true
        }
        runCatching { Libbox.setup(options) }
            .onFailure {
                libboxInitialized.set(false)
                Log.e(TAG, "Libbox.setup failed", it)
            }
    }

    private fun startLibboxLocked(configJson: String) {
        ensureLibboxSetup()
        runCatching {
            val server = commandServer ?: Libbox.newCommandServer(this, this).also {
                it.start()
                commandServer = it
            }
            server.startOrReloadService(configJson, OverrideOptions())
            isRunning.set(true)
            _runningState.value = true
            emitLog("INFO", "sing-box ${Libbox.version()} TUN core active")
            Log.i(TAG, "sing-box ${Libbox.version()} CommandServer started")
        }.onFailure { err ->
            emitLog("ERROR", "sing-box start failed: ${err.message ?: err.javaClass.simpleName}")
            Log.e(TAG, "Failed to start sing-box libbox service", err)
            stopTunnelLocked()
        }
    }

    private fun stopTunnelLocked() {
        val wasRunning = isRunning.getAndSet(false)
        _runningState.value = false
        runCatching { commandServer?.closeService() }
        runCatching { commandServer?.close() }
        commandServer = null
        unregisterDefaultNetworkCallback()
        runCatching { tunInterface?.close() }
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        if (wasRunning) {
            emitLog("INFO", "sing-box TUN core stopped")
        }
    }

    override fun onRevoke() {
        emitLog("WARN", "Android system revoked VPN permission")
        worker.execute {
            stopTunnelLocked()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        worker.execute { stopTunnelLocked() }
        worker.shutdown()
        super.onDestroy()
    }

    // region PlatformInterface (sing-box 1.14.10)

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) {
            throw IllegalStateException("Android VPN permission not granted")
        }
        val builder = Builder()
            .setSession("ofVPN")
            .setMtu(options.mtu.takeIf { it in 1280..9000 } ?: lastMtu)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val inet4 = options.inet4Address
        var hasAddr = false
        while (inet4.hasNext()) {
            val prefix = inet4.next()
            builder.addAddress(prefix.address(), prefix.prefix())
            hasAddr = true
        }
        val inet6 = options.inet6Address
        while (inet6.hasNext()) {
            val prefix = inet6.next()
            builder.addAddress(prefix.address(), prefix.prefix())
            hasAddr = true
        }
        if (!hasAddr) {
            builder.addAddress("172.19.0.1", 30)
            if (lastIpv6) builder.addAddress("fdfe:dcba:9876::1", 126)
        }

        if (options.autoRoute) {
            val dnsIter = runCatching { options.dnsServerAddress }.getOrNull()
            var hasDns = false
            while (dnsIter != null && dnsIter.hasNext()) {
                val dns = dnsIter.next()
                if (dns.isNotBlank()) {
                    builder.addDnsServer(dns)
                    hasDns = true
                }
            }
            if (!hasDns) builder.addDnsServer("172.19.0.2")

            val route4 = options.inet4RouteAddress
            var hasRoute = false
            while (route4.hasNext()) {
                val p = route4.next()
                builder.addRoute(p.address(), p.prefix())
                hasRoute = true
            }
            val route6 = options.inet6RouteAddress
            while (route6.hasNext()) {
                val p = route6.next()
                builder.addRoute(p.address(), p.prefix())
                hasRoute = true
            }
            if (!hasRoute) {
                builder.addRoute("0.0.0.0", 0)
                if (lastIpv6) builder.addRoute("::", 0)
            }

            val includePkg = options.includePackage
            var hasInclude = false
            while (includePkg.hasNext()) {
                val pkg = includePkg.next()
                if (pkg.isNotBlank() && pkg != packageName) {
                    runCatching { builder.addAllowedApplication(pkg) }
                    hasInclude = true
                }
            }
            if (!hasInclude) {
                // Always exclude self so libbox outbound sockets never loop back into TUN.
                runCatching { builder.addDisallowedApplication(packageName) }
                val excludePkg = options.excludePackage
                while (excludePkg.hasNext()) {
                    val pkg = excludePkg.next()
                    if (pkg.isNotBlank() && pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
                lastExcludePackages.forEach { pkg ->
                    if (pkg.isNotBlank() && pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
        tunInterface = pfd
        return pfd.detachFd()
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        if (!protect(fd)) {
            Log.w(TAG, "VpnService.protect($fd) returned false")
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        if (listener == null) return
        unregisterDefaultNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                notifyInterfaceChange(cm, network, listener)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                notifyInterfaceChange(cm, network, listener, linkProperties)
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                notifyInterfaceChange(cm, network, listener, capabilities = networkCapabilities)
            }

            override fun onLost(network: Network) {
                activeInterfaceName = ""
                runCatching { listener.updateDefaultInterface("", -1, false, false) }
                emitLog("WARN", "Underlying network lost; waiting for reconnect")
            }
        }
        runCatching {
            cm.registerDefaultNetworkCallback(callback)
            defaultNetworkCallback = callback
            cm.activeNetwork?.let { active -> notifyInterfaceChange(cm, active, listener) }
        }.onFailure { err ->
            emitLog("WARN", "Default interface monitor unavailable: ${err.message}")
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        unregisterDefaultNetworkCallback()
    }

    private fun unregisterDefaultNetworkCallback() {
        val cb = defaultNetworkCallback ?: return
        defaultNetworkCallback = null
        activeInterfaceName = ""
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    private fun notifyInterfaceChange(
        cm: ConnectivityManager,
        network: Network,
        listener: InterfaceUpdateListener,
        linkProperties: LinkProperties? = null,
        capabilities: NetworkCapabilities? = null,
    ) {
        val lp = linkProperties ?: runCatching { cm.getLinkProperties(network) }.getOrNull() ?: return
        val ifName = lp.interfaceName?.takeIf { it.isNotBlank() } ?: return
        val ifIndex = runCatching { java.net.NetworkInterface.getByName(ifName)?.index ?: -1 }.getOrDefault(-1)
        val caps = capabilities ?: runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        val isExpensive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)?.not() ?: false
        runCatching { listener.updateDefaultInterface(ifName, ifIndex, isExpensive, false) }
        val previous = activeInterfaceName
        activeInterfaceName = ifName
        if (previous.isNotEmpty() && previous != ifName && isRunning.get()) {
            emitLog("INFO", "Network switched ($previous -> $ifName); resetting TUN sockets")
            worker.execute {
                runCatching { commandServer?.resetNetwork() }
                    .onFailure { emitLog("WARN", "resetNetwork failed: ${it.message}") }
            }
        }
    }

    override fun getInterfaces(): NetworkInterfaceIterator = EmptyNetworkInterfaceIterator

    override fun underNetworkExtension(): Boolean = false

    override fun underAppStore(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun clearDNSCache() = Unit

    override fun readWIFIState(): WIFIState? = null

    override fun localDNSTransport(): LocalDNSTransport? = null

    override fun registerMyInterface(name: String?) = Unit

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String?,
        sourcePort: Int,
        destinationAddress: String?,
        destinationPort: Int,
    ): ConnectionOwner {
        val owner = ConnectionOwner()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            !sourceAddress.isNullOrBlank() &&
            !destinationAddress.isNullOrBlank()
        ) {
            val cm = getSystemService(ConnectivityManager::class.java)
            val uid = runCatching {
                cm.getConnectionOwnerUid(
                    ipProtocol,
                    InetSocketAddress(sourceAddress, sourcePort),
                    InetSocketAddress(destinationAddress, destinationPort),
                )
            }.getOrDefault(-1)
            if (uid >= 0) {
                owner.userId = uid
                val pkgs = packageManager.getPackagesForUid(uid).orEmpty().toList()
                owner.setAndroidPackageNames(ListStringIterator(pkgs))
            }
        }
        return owner
    }

    override fun sendNotification(notification: LibboxNotification?) = Unit

    override fun cancelNotification(identifier: String?, id: Int) = Unit

    override fun startNeighborMonitor(listener: NeighborUpdateListener?) = Unit

    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) = Unit

    override fun usePlatformBridge(): Boolean = false

    override fun createBridge(options: BridgeOptions?): BridgeSession {
        throw UnsupportedOperationException("Platform bridge not enabled on Android")
    }

    override fun usePlatformShell(): Boolean = false

    override fun checkPlatformShell() {
        throw UnsupportedOperationException("Platform shell not enabled on Android")
    }

    override fun lookupUser(name: String?): PlatformUser {
        throw UnsupportedOperationException("Platform user lookup not enabled on Android")
    }

    override fun openShellSession(
        user: PlatformUser?,
        command: String?,
        args: StringIterator?,
        workDir: String?,
        rows: Int,
        cols: Int,
    ): ShellSession {
        throw UnsupportedOperationException("Platform shell not enabled on Android")
    }

    override fun lookupSFTPServer(): String = ""

    override fun readSystemSSHHostKey(): String = ""

    override fun tailscaleHostname(): String = "ofvpn-android"

    // endregion

    // region CommandServerHandler (sing-box 1.14.10)

    override fun serviceReload() {
        val cfg = lastConfigJson ?: return
        worker.execute { startLibboxLocked(cfg) }
    }

    override fun serviceStop() {
        worker.execute {
            stopTunnelLocked()
            stopSelf()
        }
    }

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
        available = false
        enabled = false
    }

    override fun setSystemProxyEnabled(enabled: Boolean) = Unit

    override fun writeDebugMessage(message: String?) {
        if (!message.isNullOrBlank()) {
            Log.d(TAG, message)
        }
    }

    override fun connectSSHAgent(): Int = -1

    override fun triggerNativeCrash() = Unit

    // endregion

    private fun buildNotification(text: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ofVPN",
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

    private object EmptyNetworkInterfaceIterator : NetworkInterfaceIterator {
        override fun hasNext(): Boolean = false
        override fun next(): NetworkInterface = throw NoSuchElementException()
    }

    private class ListStringIterator(private val items: List<String>) : StringIterator {
        private var index = 0
        override fun len(): Int = items.size
        override fun hasNext(): Boolean = index < items.size
        override fun next(): String = items[index++]
    }

    companion object {
        private const val TAG = "OfVpnService"
        private const val CHANNEL_ID = "ofvpn_tunnel"
        private const val NOTIFICATION_ID = 1001
        private const val ACTION_START = "io.ofvpn.android.START"
        private const val ACTION_STOP = "io.ofvpn.android.STOP"
        private const val EXTRA_EXCLUDE_PACKAGES = "exclude_packages"
        private const val EXTRA_MTU = "mtu"
        private const val EXTRA_IPV6 = "ipv6"
        private const val EXTRA_CONFIG_JSON = "config_json"
        private const val EXTRA_STATUS_TEXT = "status_text"

        private val libboxInitialized = AtomicBoolean(false)
        val isRunning = AtomicBoolean(false)

        private val _runningState = MutableStateFlow(false)
        val runningState: StateFlow<Boolean> = _runningState.asStateFlow()

        private val _logEvents = MutableSharedFlow<VpnLogEntry>(extraBufferCapacity = 64)
        val logEvents: SharedFlow<VpnLogEntry> = _logEvents.asSharedFlow()

        private fun emitLog(level: String, message: String) {
            if (message.isBlank()) return
            val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            _logEvents.tryEmit(VpnLogEntry(ts, level, message))
        }

        fun start(
            context: Context,
            excludePackages: List<String> = emptyList(),
            mtu: Int = 9000,
            ipv6: Boolean = false,
            configJson: String? = null,
            statusText: String? = null,
        ) {
            val intent = Intent(context, OfVpnService::class.java)
                .setAction(ACTION_START)
                .putStringArrayListExtra(EXTRA_EXCLUDE_PACKAGES, ArrayList(excludePackages))
                .putExtra(EXTRA_MTU, mtu)
                .putExtra(EXTRA_IPV6, ipv6)
                .apply {
                    if (!configJson.isNullOrBlank()) putExtra(EXTRA_CONFIG_JSON, configJson)
                    if (!statusText.isNullOrBlank()) putExtra(EXTRA_STATUS_TEXT, statusText)
                }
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
