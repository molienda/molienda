package com.molienda.s23shield.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import android.text.format.DateFormat
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.R
import com.molienda.s23shield.vpn.BlocklistManager
import com.molienda.s23shield.vpn.ConnectionLog
import com.molienda.s23shield.vpn.LogEntry
import com.molienda.s23shield.vpn.ShieldVpnService
import com.molienda.s23shield.vpn.Verdict
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Date

class LogFragment : Fragment() {

    private val adapter = LogAdapter()
    private lateinit var blockedOnly: MaterialSwitch
    private lateinit var summary: TextView
    private val listener: () -> Unit = { if (isAdded) refresh() }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View =
        inflater.inflate(R.layout.fragment_log, container, false)

    override fun onViewCreated(v: View, s: Bundle?) {
        blockedOnly = v.findViewById(R.id.blocked_only)
        summary = v.findViewById(R.id.summary)
        v.findViewById<RecyclerView>(R.id.list).apply {
            layoutManager = LinearLayoutManager(context)
            adapter = this@LogFragment.adapter
        }
        blockedOnly.setOnCheckedChangeListener { _, _ -> refresh() }
        v.findViewById<MaterialButton>(R.id.btn_clear).setOnClickListener { ConnectionLog.clear() }
    }

    override fun onStart() {
        super.onStart()
        ConnectionLog.addListener(listener)
        refresh()
    }

    override fun onStop() {
        ConnectionLog.removeListener(listener)
        super.onStop()
    }

    private fun refresh() {
        val all = ConnectionLog.snapshot()
        val shown = if (blockedOnly.isChecked)
            all.filter { it.verdict == Verdict.BLOCKED_THREAT || it.verdict == Verdict.BLOCKED_APP } else all
        summary.text = if (!ShieldVpnService.running && all.isEmpty())
            "Turn on the shield to see which apps connect where."
        else "Showing ${shown.size} of ${all.size} recent connections. Tap one to block or allow it."
        adapter.submit(shown)
    }

    private fun showActions(e: LogEntry) {
        val ctx = requireContext()
        val options = arrayOf("Always block ${e.domain}", "Never block ${e.domain}", "Copy domain")
        MaterialAlertDialogBuilder(ctx)
            .setTitle(e.domain)
            .setItems(options) { _, which ->
                when (which) {
                    0 -> {
                        Prefs.setCustomBlocked(ctx, Prefs.customBlocked(ctx) + e.domain)
                        Prefs.setCustomAllowed(ctx, Prefs.customAllowed(ctx) - e.domain)
                    }
                    1 -> {
                        Prefs.setCustomAllowed(ctx, Prefs.customAllowed(ctx) + e.domain)
                        Prefs.setCustomBlocked(ctx, Prefs.customBlocked(ctx) - e.domain)
                    }
                    2 -> {
                        ctx.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText("domain", e.domain))
                        Toast.makeText(ctx, "Copied", Toast.LENGTH_SHORT).show()
                        return@setItems
                    }
                }
                val app = ctx.applicationContext
                lifecycleScope.launch {
                    withContext(Dispatchers.IO) { BlocklistManager.load(app) }
                    Toast.makeText(app, "Rule saved", Toast.LENGTH_SHORT).show()
                }
            }
            .show()
    }

    private inner class LogAdapter : RecyclerView.Adapter<LogAdapter.VH>() {
        private var items: List<LogEntry> = emptyList()

        fun submit(l: List<LogEntry>) {
            items = l
            @Suppress("NotifyDataSetChanged") notifyDataSetChanged()
        }

        inner class VH(v: View) : RecyclerView.ViewHolder(v) {
            val domain: TextView = v.findViewById(R.id.domain)
            val time: TextView = v.findViewById(R.id.time)
            val meta: TextView = v.findViewById(R.id.meta)
        }

        override fun onCreateViewHolder(p: ViewGroup, t: Int) =
            VH(LayoutInflater.from(p.context).inflate(R.layout.item_log, p, false))

        override fun getItemCount() = items.size

        override fun onBindViewHolder(h: VH, pos: Int) {
            val e = items[pos]
            val ctx = h.itemView.context
            h.domain.text = e.domain
            h.time.text = DateFormat.getTimeFormat(ctx).format(Date(e.time))
            val (verdict, color) = when (e.verdict) {
                Verdict.ALLOWED -> "Allowed" to R.color.sev_ok
                Verdict.BLOCKED_THREAT -> "BLOCKED — ${e.reason}" to R.color.sev_critical
                Verdict.BLOCKED_APP -> "BLOCKED — ${e.reason}" to R.color.sev_high
                Verdict.FAILED -> "Failed — ${e.reason}" to R.color.sev_info
            }
            h.meta.text = "${e.app} · ${e.qtype} · $verdict"
            h.meta.setTextColor(ContextCompat.getColor(ctx, color))
            h.itemView.setOnClickListener { showActions(e) }
        }
    }
}
