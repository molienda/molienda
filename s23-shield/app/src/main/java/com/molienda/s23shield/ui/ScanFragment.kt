package com.molienda.s23shield.ui

import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.R
import com.molienda.s23shield.audit.Finding
import com.molienda.s23shield.audit.SecurityAuditor
import com.molienda.s23shield.audit.Severity
import com.molienda.s23shield.vpn.BlocklistManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class ScanFragment : Fragment() {

    private val adapter = FindingAdapter()
    private lateinit var score: TextView
    private lateinit var summary: TextView
    private lateinit var progress: LinearProgressIndicator
    private lateinit var btn: MaterialButton

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View =
        inflater.inflate(R.layout.fragment_scan, container, false)

    override fun onViewCreated(v: View, s: Bundle?) {
        score = v.findViewById(R.id.score)
        summary = v.findViewById(R.id.summary)
        progress = v.findViewById(R.id.progress)
        btn = v.findViewById(R.id.btn_rescan)
        v.findViewById<RecyclerView>(R.id.list).apply {
            layoutManager = LinearLayoutManager(context)
            adapter = this@ScanFragment.adapter
        }
        btn.setOnClickListener { scan() }
        scan()
    }

    private fun scan() {
        progress.visibility = View.VISIBLE
        btn.isEnabled = false
        summary.text = "Checking settings, apps and certificates…"
        val ctx = requireContext().applicationContext
        viewLifecycleOwner.lifecycleScope.launch {
            val (findings, sc) = withContext(Dispatchers.IO) {
                BlocklistManager.ensureLoaded(ctx)
                val a = SecurityAuditor(ctx)
                val f = a.runAll()
                val s = a.score(f)
                Prefs.setLastScan(ctx, s)
                f to s
            }
            progress.visibility = View.GONE
            btn.isEnabled = true
            score.text = sc.toString()
            score.setTextColor(requireContext().scoreColor(sc))
            val problems = findings.count { it.severity.weight > 0 }
            val urgent = findings.count { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
            summary.text = when {
                problems == 0 -> "No problems found. Your phone is well protected."
                urgent > 0 -> "$problems issue(s) found, $urgent need attention now. Fix them from the top."
                else -> "$problems minor issue(s) found."
            }
            adapter.submit(findings)
        }
    }

    private class FindingAdapter : RecyclerView.Adapter<FindingAdapter.VH>() {
        private var items: List<Finding> = emptyList()

        fun submit(l: List<Finding>) {
            items = l
            @Suppress("NotifyDataSetChanged") notifyDataSetChanged()
        }

        class VH(v: View) : RecyclerView.ViewHolder(v) {
            val badge: TextView = v.findViewById(R.id.badge)
            val title: TextView = v.findViewById(R.id.title)
            val detail: TextView = v.findViewById(R.id.detail)
            val action: MaterialButton = v.findViewById(R.id.action)
        }

        override fun onCreateViewHolder(p: ViewGroup, t: Int) =
            VH(LayoutInflater.from(p.context).inflate(R.layout.item_finding, p, false))

        override fun getItemCount() = items.size

        override fun onBindViewHolder(h: VH, pos: Int) {
            val f = items[pos]
            val ctx = h.itemView.context
            h.badge.text = f.severity.label
            h.badge.backgroundTintList = ColorStateList.valueOf(ctx.severityColor(f.severity))
            h.title.text = f.title
            h.detail.text = f.detail
            h.detail.visibility = if (f.detail.isBlank()) View.GONE else View.VISIBLE
            if (f.action != null && f.severity != Severity.OK) {
                h.action.visibility = View.VISIBLE
                h.action.text = f.actionLabel ?: "Fix"
                h.action.setOnClickListener { ctx.openSafely(f.action) }
            } else {
                h.action.visibility = View.GONE
            }
        }
    }
}
