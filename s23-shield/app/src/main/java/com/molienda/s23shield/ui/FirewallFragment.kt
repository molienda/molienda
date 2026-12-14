package com.molienda.s23shield.ui

import android.content.Intent
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.checkbox.MaterialCheckBox
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.R
import com.molienda.s23shield.audit.AppRisk
import com.molienda.s23shield.audit.AppRiskScanner
import com.molienda.s23shield.audit.RiskLevel
import com.molienda.s23shield.vpn.BlocklistManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class FirewallFragment : Fragment() {

    private class Row(val risk: AppRisk, val icon: Drawable?)

    private var all: List<Row> = emptyList()
    private val adapter = AppAdapter()
    private lateinit var progress: LinearProgressIndicator
    private lateinit var search: EditText
    private lateinit var showSystem: MaterialCheckBox

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View =
        inflater.inflate(R.layout.fragment_firewall, container, false)

    override fun onViewCreated(v: View, s: Bundle?) {
        progress = v.findViewById(R.id.progress)
        search = v.findViewById(R.id.search)
        showSystem = v.findViewById(R.id.show_system)
        v.findViewById<RecyclerView>(R.id.list).apply {
            layoutManager = LinearLayoutManager(context)
            adapter = this@FirewallFragment.adapter
        }
        showSystem.setOnCheckedChangeListener { _, _ -> load() }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) = filter()
        })
        load()
    }

    private fun load() {
        progress.visibility = View.VISIBLE
        val ctx = requireContext().applicationContext
        val sys = showSystem.isChecked
        viewLifecycleOwner.lifecycleScope.launch {
            val rows = withContext(Dispatchers.IO) {
                BlocklistManager.ensureLoaded(ctx)
                val pm = ctx.packageManager
                AppRiskScanner(ctx).allApps(sys)
                    .filter { it.hasInternet }
                    .sortedWith(compareByDescending<AppRisk> { it.score }.thenBy { it.label.lowercase() })
                    .map { r -> Row(r, try { pm.getApplicationIcon(r.packageName) } catch (_: Exception) { null }) }
            }
            all = rows
            progress.visibility = View.GONE
            filter()
        }
    }

    private fun filter() {
        val q = search.text.toString().trim().lowercase()
        adapter.submit(if (q.isEmpty()) all else all.filter {
            it.risk.label.lowercase().contains(q) || it.risk.packageName.contains(q)
        })
    }

    private inner class AppAdapter : RecyclerView.Adapter<AppAdapter.VH>() {
        private var items: List<Row> = emptyList()

        fun submit(l: List<Row>) {
            items = l
            @Suppress("NotifyDataSetChanged") notifyDataSetChanged()
        }

        inner class VH(v: View) : RecyclerView.ViewHolder(v) {
            val icon: ImageView = v.findViewById(R.id.icon)
            val label: TextView = v.findViewById(R.id.label)
            val sub: TextView = v.findViewById(R.id.sub)
            val block: MaterialSwitch = v.findViewById(R.id.block)
        }

        override fun onCreateViewHolder(p: ViewGroup, t: Int) =
            VH(LayoutInflater.from(p.context).inflate(R.layout.item_app, p, false))

        override fun getItemCount() = items.size

        override fun onBindViewHolder(h: VH, pos: Int) {
            val row = items[pos]
            val r = row.risk
            val ctx = h.itemView.context
            h.icon.setImageDrawable(row.icon)
            h.label.text = r.label
            val riskText = when (r.level) {
                RiskLevel.HIGH -> "High risk"
                RiskLevel.MEDIUM -> "Medium risk"
                RiskLevel.LOW -> if (r.sideloaded) "Not from an app store" else "Low risk"
            }
            h.sub.text = "$riskText · ${r.packageName}"
            h.sub.setTextColor(
                ContextCompat.getColor(
                    ctx, when (r.level) {
                        RiskLevel.HIGH -> R.color.sev_critical
                        RiskLevel.MEDIUM -> R.color.sev_high
                        RiskLevel.LOW -> R.color.sev_info
                    }
                )
            )
            h.block.setOnCheckedChangeListener(null)
            h.block.isChecked = r.packageName in Prefs.blockedApps(ctx)
            h.block.setOnCheckedChangeListener { _, on -> Prefs.setAppBlocked(ctx, r.packageName, on) }
            h.itemView.setOnClickListener {
                MaterialAlertDialogBuilder(ctx)
                    .setTitle(r.label)
                    .setMessage(
                        (if (r.reasons.isEmpty()) "No risky behaviour detected." else r.reasons.joinToString("\n• ", prefix = "• ")) +
                            "\n\nInstalled by: ${r.installer ?: "unknown (sideloaded)"}\nRisk score: ${r.score}"
                    )
                    .setPositiveButton("App settings") { _, _ ->
                        ctx.openSafely(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${r.packageName}")))
                    }
                    .setNegativeButton("Close", null)
                    .show()
            }
        }
    }
}
