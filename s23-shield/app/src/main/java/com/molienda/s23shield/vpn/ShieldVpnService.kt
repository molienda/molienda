package com.molienda.s23shield.vpn

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import androidx.core.content.ContextCompat
import com.molienda.s23shield.MainActivity
import com.molienda.s23shield.Notifier
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.audit.AppRiskScanner
import com.molienda.s23shield.audit.RiskLevel
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Inet4Address
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Local "VPN" that never leaves the phone. It captures only DNS lookups (every app has to
 * look up a server's name before connecting to it), checks each name against threat
 * lists and the per-app firewall, and answers "does not exist" for anything suspicious.
 * Everything else is forwarded to a security-filtering DNS resolver (Quad9).
 */
class ShieldVpnService : VpnService() {

    companion object {
        private const val TAG = "ShieldVpn"
        const val ACTION_START = "com.molienda.s23shield.START"
        const val ACTION_STOP = "com.molienda.s23shield.STOP"
        private const val VPN_ADDR = "10.111.222.1"
        private const val DNS_ADDR = "10.111.222.2"
        private const val MTU = 8192

        @Volatile var running = false
            private set

        private val stateListeners = mutableSetOf<(Boolean) -> Unit>()
        fun addStateListener(l: (Boolean) -> Unit) = synchronized(stateListeners) { stateListeners.add(l) }
        fun removeStateListener(l: (Boolean) -> Unit) = synchronized(stateListeners) { stateListeners.remove(l) }
        private fun notifyState(on: Boolean) {
            val ls = synchronized(stateListeners) { stateListeners.toList() }
            android.os.Handler(android.os.Looper.getMainLooper()).post { ls.forEach { it(on) } }
        }

        fun start(c: Context) {
            Prefs.setShieldWanted(c, true)
            ContextCompat.startForegroundService(c, Intent(c, ShieldVpnService::class.java).setAction(ACTION_START))
        }

        fun stop(c: Context) {
            Prefs.setShieldWanted(c, false)
            c.startService(Intent(c, ShieldVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var pool: ExecutorService? = null
    private var output: FileOutputStream? = null
    private val alertedDomains = ConcurrentHashMap<String, Long>()
    private var lastNotifUpdate = 0L
    private var packageReceiver: BroadcastReceiver? = null
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private val main = android.os.Handler(android.os.Looper.getMainLooper())

    /** Bumped on every start/stop so a finishing old worker can never stop a newer one. */
    @Volatile private var generation = 0
    private var lastStartId = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        if (intent?.action == ACTION_STOP) {
            shutdown()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        // Started by the user or by Android's Always-on VPN.
        Prefs.setShieldWanted(this, true)
        goForeground()
        if (worker == null) startShield()
        return START_STICKY
    }

    private fun goForeground() {
        val n = Notifier.shieldNotification(this, ConnectionLog.checked.get(), ConnectionLog.blocked.get())
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(Notifier.ID_SHIELD, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(Notifier.ID_SHIELD, n)
        }
    }

    private fun startShield() {
        pool = Executors.newFixedThreadPool(16)
        val gen = ++generation
        val t = Thread({ runLoop(gen) }, "shield-tun")
        worker = t
        running = true
        notifyState(true)
        registerMonitors()
        t.start()
    }

    private fun establish(): ParcelFileDescriptor? {
        val b = Builder()
            .setSession("S23 Shield")
            .addAddress(VPN_ADDR, 32)
            .addDnsServer(DNS_ADDR)
            .addRoute(DNS_ADDR, 32)
            .setMtu(MTU)
            .setBlocking(true)
            .setConfigureIntent(
                PendingIntent.getActivity(
                    this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
                )
            )
        // Our own traffic (threat-list downloads) bypasses the shield.
        try { b.addDisallowedApplication(packageName) } catch (_: PackageManager.NameNotFoundException) {}
        b.setMetered(false)
        return b.establish()
    }

    private fun runLoop(gen: Int) {
        try {
            BlocklistManager.ensureLoaded(this)
            val fd = establish()
            if (fd == null) {
                Log.w(TAG, "VPN permission not granted")
                return
            }
            if (gen != generation) { fd.close(); return }
            Prefs.setLockdownDetected(this, false)   // re-check (and re-warn) on every start
            checkLockdown()
            tun = fd
            val input = FileInputStream(fd.fileDescriptor)
            output = FileOutputStream(fd.fileDescriptor)
            val buf = ByteArray(32767)
            val pfd = StructPollfd().apply {
                this.fd = fd.fileDescriptor
                events = OsConstants.POLLIN.toShort()
            }
            while (running && gen == generation) {
                try {
                    if (Os.poll(arrayOf(pfd), 1000) == 0) {
                        val now = System.currentTimeMillis()
                        if (now - lastLockdownCheck > 10_000) checkLockdown()
                        continue
                    }
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) continue else throw e
                }
                val rev = pfd.revents.toInt()
                if (rev and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) break
                if (rev and OsConstants.POLLIN.toInt() == 0) continue
                val n = input.read(buf)
                if (n <= 0) continue
                val q = Packets.parse(buf, n) ?: continue
                handle(q)
            }
        } catch (e: Exception) {
            if (running && gen == generation) Log.e(TAG, "Shield loop stopped", e)
        } finally {
            if (running && gen == generation) {
                // This worker died unexpectedly: clean up so the user sees the real state.
                main.post {
                    if (gen == generation) {
                        shutdown()
                        stopSelfResult(lastStartId)
                    }
                }
            }
        }
    }

    private fun ownerUid(q: Packets.DnsQuery): Int = try {
        getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(
            OsConstants.IPPROTO_UDP,
            InetSocketAddress(InetAddress.getByAddress(q.srcIp), q.srcPort),
            InetSocketAddress(InetAddress.getByAddress(q.dstIp), q.dstPort)
        )
    } catch (_: Exception) { -1 }

    private fun handle(q: Packets.DnsQuery) {
        val uid = ownerUid(q)
        val (label, pkg) = AppResolver.resolve(this, uid)
        val blockedApps = Prefs.blockedApps(this)
        val appBlocked = blockedApps.isNotEmpty() && AppResolver.packagesFor(this, uid).any { it in blockedApps }
        val listId = if (appBlocked) null else BlocklistManager.match(q.name)
        val qt = Packets.qtypeName(q.qtype)

        if (appBlocked || listId != null) {
            write(Packets.udpReply(q, Packets.blockedAnswer(q)))
            val verdict = if (appBlocked) Verdict.BLOCKED_APP else Verdict.BLOCKED_THREAT
            val reason = if (appBlocked) "App blocked by your firewall" else "Listed in ${BlocklistManager.sourceName(listId)}"
            val now = System.currentTimeMillis()
            ConnectionLog.add(LogEntry(now, uid, label, pkg, q.name, qt, verdict, reason))
            BlockHistory.record(this, BlockedEvent(now, uid, label, pkg, q.name, qt, listId, appBlocked))
            Prefs.addBlocked(this, 1)
            if (listId != null && (BlocklistManager.isHighThreat(listId) || listId == BlocklistManager.CUSTOM)) {
                maybeAlert(q.name, label, listId)
            }
            refreshNotification()
            return
        }
        pool?.execute { forward(q, uid, label, pkg, qt) }
    }

    // ---------- Upstream DNS selection (never leave the phone without DNS) ----------

    @Volatile private var preferred: InetAddress? = null
    @Volatile private var preferredSince = 0L
    @Volatile private var sysDns: List<InetAddress> = emptyList()
    @Volatile private var sysDnsTime = 0L

    /** DNS servers of the real network (mobile operator / Wi-Fi router). */
    private fun systemDns(): List<InetAddress> {
        val now = System.currentTimeMillis()
        if (now - sysDnsTime < 10_000) return sysDns
        val list = try {
            val cm = getSystemService(ConnectivityManager::class.java)
            // This app is excluded from its own VPN, so its active network is the real one.
            val net = cm.activeNetwork
            cm.getLinkProperties(net)?.dnsServers.orEmpty()
                .filterNot { it.hostAddress == DNS_ADDR }
                .sortedBy { if (it is Inet4Address) 0 else 1 }
        } catch (_: Exception) { emptyList() }
        sysDns = list
        sysDnsTime = now
        return list
    }

    /** Order: last server that worked, Quad9, the network's own DNS, Quad9 backup. */
    private fun upstreams(): List<InetAddress> {
        val now = System.currentTimeMillis()
        if (now - preferredSince > 5 * 60_000L) preferred = null   // retry Quad9 every 5 min
        val configured = Prefs.upstreamDns(this).mapNotNull {
            try { InetAddress.getByName(it) } catch (_: Exception) { null }
        }
        val out = LinkedHashSet<InetAddress>()
        preferred?.let { out.add(it) }
        configured.firstOrNull()?.let { out.add(it) }
        out.addAll(systemDns())
        out.addAll(configured.drop(1))
        return out.toList()
    }

    private fun forward(q: Packets.DnsQuery, uid: Int, label: String, pkg: String?, qt: String) {
        for (server in upstreams()) {
            try {
                DatagramSocket().use { s ->
                    protect(s)
                    s.soTimeout = 2000
                    s.send(DatagramPacket(q.dns, q.dns.size, server, 53))
                    val rb = ByteArray(4096)
                    val rp = DatagramPacket(rb, rb.size)
                    s.receive(rp)
                    write(Packets.udpReply(q, rb.copyOf(rp.length)))
                }
                if (preferred != server) { preferred = server; preferredSince = System.currentTimeMillis() }
                // Quad9 answers NXDOMAIN for domains it knows are malicious.
                ConnectionLog.add(LogEntry(System.currentTimeMillis(), uid, label, pkg, q.name, qt, Verdict.ALLOWED, null))
                refreshNotification()
                return
            } catch (_: IOException) {
                if (preferred == server) preferred = null
                sysDnsTime = 0L   // network may have changed: refresh its DNS servers
            }
        }
        ConnectionLog.add(LogEntry(System.currentTimeMillis(), uid, label, pkg, q.name, qt, Verdict.FAILED, "DNS server unreachable"))
    }

    private fun write(packet: ByteArray) {
        val out = output ?: return
        try {
            synchronized(out) { out.write(packet) }
        } catch (_: IOException) {
        }
    }

    /**
     * "Block connections without VPN" makes Android drop all traffic that does not go through
     * the VPN. S23 Shield only routes DNS, so that setting would cut off the internet.
     */
    @Volatile private var lastLockdownCheck = 0L

    private fun checkLockdown() {
        lastLockdownCheck = System.currentTimeMillis()
        val lockdown = try { isLockdownEnabled } catch (_: Exception) { false }
        val was = Prefs.lockdownDetected(this)
        if (lockdown != was) {
            Prefs.setLockdownDetected(this, lockdown)
            notifyState(running)   // refresh the dashboard
        }
        if (lockdown && !was) {
            Notifier.alert(
                this, "lockdown",
                "Turn off \"Block connections without VPN\"",
                "That setting blocks your internet while S23 Shield is on. Tap here, then tap the gear next to S23 Shield and turn it OFF. Keep Always-on VPN ON.",
                action = Intent(Settings.ACTION_VPN_SETTINGS)
            )
        }
    }

    private fun maybeAlert(domain: String, app: String, listId: String) {
        val now = System.currentTimeMillis()
        val last = alertedDomains[domain] ?: 0L
        if (now - last < 60 * 60 * 1000L) return
        alertedDomains[domain] = now
        Notifier.alert(
            this, "threat:$domain",
            "Blocked suspicious connection",
            "$app tried to reach $domain (${BlocklistManager.sourceName(listId)}). The connection was stopped.",
            tab = 4
        )
    }

    private fun refreshNotification() {
        val now = System.currentTimeMillis()
        if (now - lastNotifUpdate < 5000) return
        lastNotifUpdate = now
        try {
            getSystemService(android.app.NotificationManager::class.java).notify(
                Notifier.ID_SHIELD,
                Notifier.shieldNotification(this, ConnectionLog.checked.get(), ConnectionLog.blocked.get())
            )
        } catch (_: SecurityException) {
        }
    }

    // ---------- Live monitors (while the shield is on) ----------

    private fun registerMonitors() {
        // New app installed -> scan it immediately.
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                if (i.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                val pkg = i.data?.schemeSpecificPart ?: return
                AppResolver.clear()
                Thread {
                    val known = Prefs.knownPackages(c)
                    if (known.isNotEmpty()) Prefs.setKnownPackages(c, known + pkg)
                    val risk = AppRiskScanner(c).assess(pkg) ?: return@Thread
                    if (risk.level >= RiskLevel.MEDIUM) {
                        Notifier.alert(
                            c, "newapp:$pkg",
                            if (risk.level == RiskLevel.HIGH) "Dangerous app installed" else "New app needs review",
                            "${risk.label}: ${risk.reasons.take(3).joinToString("; ")}",
                            action = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.parse("package:$pkg"))
                        )
                    }
                }.start()
            }
        }
        val f = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") }
        ContextCompat.registerReceiver(this, r, f, ContextCompat.RECEIVER_NOT_EXPORTED)
        packageReceiver = r

        // Unsafe Wi-Fi detection.
        val cm = getSystemService(ConnectivityManager::class.java)
        val alertedNets = HashSet<Network>()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (Build.VERSION.SDK_INT < 31) return
                val wi = caps.transportInfo as? WifiInfo ?: return
                val st = wi.currentSecurityType
                if ((st == WifiInfo.SECURITY_TYPE_OPEN || st == WifiInfo.SECURITY_TYPE_WEP) && alertedNets.add(network)) {
                    Notifier.alert(
                        this@ShieldVpnService, "wifi:$network",
                        "Unsecured Wi-Fi network",
                        "You're connected to an open/WEP Wi-Fi network. Others nearby can see or tamper with unencrypted traffic. Avoid logging in to accounts or use a trusted VPN.",
                        action = Intent(Settings.ACTION_WIFI_SETTINGS)
                    )
                }
            }
            override fun onLost(network: Network) { alertedNets.remove(network) }
        }
        try {
            cm.registerNetworkCallback(
                NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), cb
            )
            wifiCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterMonitors() {
        packageReceiver?.let { try { unregisterReceiver(it) } catch (_: Exception) {} }
        packageReceiver = null
        wifiCallback?.let {
            try { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } catch (_: Exception) {}
        }
        wifiCallback = null
    }

    private fun shutdown() {
        if (!running && worker == null) return
        generation++
        running = false
        unregisterMonitors()
        try { tun?.close() } catch (_: IOException) {}
        tun = null
        output = null
        worker?.interrupt()
        worker = null
        pool?.shutdownNow()
        pool = null
        notifyState(false)
    }

    override fun onRevoke() {
        // Android revoked the VPN: another VPN took over, the user disconnected it, or
        // Always-on settings changed (Android then restarts us within a moment).
        shutdown()
        val revokedStartId = lastStartId
        main.postDelayed({
            if (!running && lastStartId == revokedStartId) {
                Prefs.setShieldWanted(this, false)
                Notifier.alert(
                    this, "revoked", "Shield turned off",
                    "The connection shield was stopped (another VPN may have started). Open S23 Shield to turn it back on."
                )
                stopSelfResult(revokedStartId)
            }
        }, 4000)
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }
}
