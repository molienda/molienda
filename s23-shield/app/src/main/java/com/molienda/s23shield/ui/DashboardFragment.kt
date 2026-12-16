package com.molienda.s23shield.ui

import android.app.Activity
import android.content.Intent
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.text.format.DateUtils
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.checkbox.MaterialCheckBox
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.molienda.s23shield.MainActivity
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.R
import com.molienda.s23shield.vpn.BlocklistManager
import com.molienda.s23shield.vpn.ConnectionLog
import com.molienda.s23shield.vpn.ShieldVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class DashboardFragment : Fragment() {

    private lateinit var statusIcon: ImageView
    private lateinit var statusTitle: TextView
    private lateinit var statusText: TextView
    private lateinit var btnShield: MaterialButton
    private lateinit var stats: TextView
    private lateinit var score: TextView
    private lateinit var scoreDetail: TextView
    private lateinit var sources: LinearLayout
    private lateinit var updateStatus: TextView
    private lateinit var btnUpdate: MaterialButton
    private var updating = false

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) ShieldVpnService.start(requireContext())
    }
    private val stateListener: (Boolean) -> Unit = { if (isAdded) renderShield() }
    private val logListener: () -> Unit = { if (isAdded) renderStats() }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View =
        inflater.inflate(R.layout.fragment_dashboard, container, false)

    override fun onViewCreated(v: View, s: Bundle?) {
        statusIcon = v.findViewById(R.id.status_icon)
        statusTitle = v.findViewById(R.id.status_title)
        statusText = v.findViewById(R.id.status_text)
        btnShield = v.findViewById(R.id.btn_shield)
        stats = v.findViewById(R.id.stats)
        score = v.findViewById(R.id.score)
        scoreDetail = v.findViewById(R.id.score_detail)
        sources = v.findViewById(R.id.sources)
        updateStatus = v.findViewById(R.id.update_status)
        btnUpdate = v.findViewById(R.id.btn_update)

        btnShield.setOnClickListener { toggleShield() }
        stats.setOnClickListener { (activity as? MainActivity)?.selectTab(4) }
        v.findViewById<MaterialButton>(R.id.btn_scan).setOnClickListener { (activity as? MainActivity)?.selectTab(1) }
        btnUpdate.setOnClickListener { updateLists() }
        v.findViewById<MaterialButton>(R.id.btn_custom).setOnClickListener { editRules() }
        v.findViewById<MaterialButton>(R.id.btn_always_on).setOnClickListener {
            MaterialAlertDialogBuilder(requireContext())
                .setTitle("Keep the shield on all the time")
                .setMessage("In the next screen tap the ⚙ gear next to \"S23 Shield\", then:\n\n• Always-on VPN: turn ON (restarts the shield after reboots)\n• Block connections without VPN: leave OFF. With S23 Shield it would block all your internet.")
                .setPositiveButton("Open VPN settings") { _, _ -> requireContext().openSafely(Intent(Settings.ACTION_VPN_SETTINGS)) }
                .setNegativeButton("Cancel", null)
                .show()
        }
        v.findViewById<MaterialButton>(R.id.btn_security).setOnClickListener {
            requireContext().openSafely(Intent(Settings.ACTION_SECURITY_SETTINGS))
        }
        v.findViewById<TextView>(R.id.hardening).text = HARDENING

        buildSources()
        if (BlocklistManager.SOURCES.none { Prefs.sourceUpdated(requireContext(), it.id) > 0 }) updateLists()
    }

    override fun onStart() {
        super.onStart()
        ShieldVpnService.addStateListener(stateListener)
        ConnectionLog.addListener(logListener)
        renderShield()
        renderStats()
        renderScore()
    }

    override fun onStop() {
        ShieldVpnService.removeStateListener(stateListener)
        ConnectionLog.removeListener(logListener)
        super.onStop()
    }

    private fun toggleShield() {
        val ctx = requireContext()
        if (ShieldVpnService.running) {
            ShieldVpnService.stop(ctx)
        } else {
            val prep = VpnService.prepare(ctx)
            if (prep != null) vpnPermission.launch(prep) else ShieldVpnService.start(ctx)
        }
    }

    private fun renderShield() {
        val on = ShieldVpnService.running
        val ctx = requireContext()
        if (on && Prefs.lockdownDetected(ctx)) {
            statusIcon.imageTintList = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.sev_high))
            statusTitle.text = "Action needed"
            statusText.text = "\"Block connections without VPN\" is ON and blocks your internet. Tap \"Make shield always-on\" below, then turn that setting OFF (keep Always-on VPN ON)."
            btnShield.text = "Turn shield off"
            return
        }
        val color = ContextCompat.getColor(ctx, if (on) R.color.sev_ok else R.color.sev_critical)
        statusIcon.imageTintList = ColorStateList.valueOf(color)
        statusTitle.text = if (on) "You're protected" else "Shield is off"
        statusText.text = if (on)
            "Every connection is checked against spyware, malware and phishing lists."
        else
            "Turn on the shield to block suspicious connections from any app."
        btnShield.text = if (on) "Turn shield off" else "Turn shield on"
    }

    private fun renderStats() {
        stats.text = "This session: ${ConnectionLog.checked.get()} checked · ${ConnectionLog.blocked.get()} blocked\n" +
            "All time blocked: ${Prefs.totalBlocked(requireContext())} · tap to see details"
    }

    private fun renderScore() {
        val ctx = requireContext()
        val s = Prefs.lastScore(ctx)
        score.text = if (s < 0) "--" else s.toString()
        score.setTextColor(ctx.scoreColor(s))
        val t = Prefs.lastScanTime(ctx)
        scoreDetail.text = if (t == 0L) "Not scanned yet — tap Scan"
        else "Last scan " + DateUtils.getRelativeTimeSpanString(t)
    }

    private fun buildSources() {
        val ctx = requireContext()
        sources.removeAllViews()
        for (src in BlocklistManager.SOURCES) {
            val cb = MaterialCheckBox(ctx)
            val upd = Prefs.sourceUpdated(ctx, src.id)
            val info = if (upd == 0L) "not downloaded"
            else "${"%,d".format(Prefs.sourceCount(ctx, src.id))} domains · ${DateUtils.getRelativeTimeSpanString(upd)}"
            cb.text = "${src.name}\n${src.description} ($info)"
            cb.isChecked = Prefs.isSourceEnabled(ctx, src.id, src.defaultOn)
            cb.setOnCheckedChangeListener { _, on ->
                Prefs.setSourceEnabled(ctx, src.id, on)
                reloadLists()
            }
            sources.addView(cb)
        }
        updateStatus.text = if (BlocklistManager.loaded)
            "${"%,d".format(BlocklistManager.totalDomains())} dangerous domains loaded" else ""
    }

    private fun reloadLists() {
        val ctx = requireContext().applicationContext
        viewLifecycleOwner.lifecycleScope.launch {
            withContext(Dispatchers.IO) { BlocklistManager.load(ctx) }
            if (isAdded) buildSources()
        }
    }

    private fun updateLists() {
        if (updating) return
        updating = true
        btnUpdate.isEnabled = false
        updateStatus.text = "Downloading latest threat lists…"
        val ctx = requireContext().applicationContext
        viewLifecycleOwner.lifecycleScope.launch {
            val errors = withContext(Dispatchers.IO) {
                val errs = mutableListOf<String>()
                for (src in BlocklistManager.SOURCES) {
                    if (!Prefs.isSourceEnabled(ctx, src.id, src.defaultOn)) continue
                    try { BlocklistManager.download(ctx, src) } catch (e: Exception) { errs.add("${src.name}: ${e.message}") }
                }
                try { BlocklistManager.downloadStalkerwarePackages(ctx) } catch (e: Exception) { errs.add("Stalkerware app list: ${e.message}") }
                BlocklistManager.load(ctx)
                errs
            }
            updating = false
            if (!isAdded) return@launch
            btnUpdate.isEnabled = true
            buildSources()
            if (errors.isNotEmpty()) updateStatus.text = "Some lists failed (check internet):\n" + errors.joinToString("\n")
        }
    }

    private fun editRules() {
        val ctx = requireContext()
        val pad = (16 * resources.displayMetrics.density).toInt()
        val box = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad / 2, pad, 0) }
        fun label(t: String) = TextView(ctx).apply { text = t; setPadding(0, pad / 2, 0, 0) }
        val blocked = EditText(ctx).apply {
            setText(Prefs.customBlocked(ctx).sorted().joinToString("\n")); minLines = 3; hint = "evil-site.com"
        }
        val allowed = EditText(ctx).apply {
            setText(Prefs.customAllowed(ctx).sorted().joinToString("\n")); minLines = 2; hint = "my-bank.com"
        }
        box.addView(label("Always block (one domain per line, includes subdomains):"))
        box.addView(blocked)
        box.addView(label("Never block (fixes sites/apps that stop working):"))
        box.addView(allowed)
        MaterialAlertDialogBuilder(ctx)
            .setTitle("My rules")
            .setView(box)
            .setPositiveButton("Save") { _, _ ->
                fun parse(e: EditText) = e.text.toString().split('\n', ',', ' ')
                    .map { BlocklistManager.normalize(it) }.filter { it.contains('.') }.toSet()
                Prefs.setCustomBlocked(ctx, parse(blocked))
                Prefs.setCustomAllowed(ctx, parse(allowed))
                reloadLists()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    companion object {
        private val HARDENING = """
            1. Auto Blocker: Settings › Security and privacy › Auto Blocker › On, and turn on Maximum restrictions. Blocks sideloaded apps, malicious USB commands and zero-click image exploits in messages.
            2. Keep the shield always on (button below): Always-on VPN ON, but "Block connections without VPN" OFF.
            3. Updates: Settings › Software update — install every monthly security patch. Also update Google Play system updates.
            4. Google Play Protect: Play Store › profile › Play Protect › Scan.
            5. Lock: use a 6+ digit PIN, and turn on Theft protection / Identity check in Security and privacy.
            6. Find My Mobile: on, with Remote unlock off unless you need it.
            7. Connections: turn off Wi-Fi auto-connect to open networks, Nearby device scanning, and Bluetooth when not in use. Never accept Quick Share from "Everyone".
            8. Sensitive files & apps: use Secure Folder (Knox).
            9. Accounts: turn on 2-step verification for your Samsung and Google accounts.
            10. Never install apps from links in SMS/WhatsApp, and never give Accessibility access to apps you don't fully trust.
        """.trimIndent()
    }
}
