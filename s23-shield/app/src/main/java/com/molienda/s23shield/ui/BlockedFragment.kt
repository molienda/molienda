package com.molienda.s23shield.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.text.format.DateFormat
import android.text.format.DateUtils
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.R
import com.molienda.s23shield.vpn.BlockCategory
import com.molienda.s23shield.vpn.BlockHistory
import com.molienda.s23shield.vpn.BlockedEvent
import com.molienda.s23shield.vpn.BlocklistManager
import com.molienda.s23shield.vpn.ConnectionLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

/** Dashboard of every blocked connection: totals, trend, top apps/sites and full history. */
class BlockedFragment : Fragment() {

    private enum class Range(val label: String, val days: Int) {
        TODAY("Today", 1), WEEK("7 days", 7), MONTH("30 days", 30), ALL("All time", 0)
    }

    private class Bucket(val label: String, val start: Long, val end: Long, var count: Int = 0)

    private class Model(
        val all: List<BlockedEvent>,          // whole history (for per-domain/app totals)
        val inRange: List<BlockedEvent>,      // range only, unfiltered (tiles)
        val filtered: List<BlockedEvent>,     // range + filters, newest first
        val shown: List<BlockedEvent>,        // filtered + selected bar + search
        val buckets: List<Bucket>,
        val topApps: List<Triple<String, String, Int>>,   // key, label, count
        val topDomains: List<Pair<String, Int>>,
        val byCategory: Map<BlockCategory, Int>,
    )

    private var range = Range.WEEK
    private var category: BlockCategory? = null
    private var appFilter: Pair<String, String>? = null   // key, label
    private var domainFilter: String? = null
    private var bucketSel = -1
    private var query = ""
    private var model: Model? = null
    private var job: Job? = null
    private var shownVersion = -1L

    private lateinit var header: View
    private lateinit var filterChip: Chip
    private val adapter = EventAdapter()
    private val icons = HashMap<String, Drawable?>()
    private val logListener: () -> Unit = { if (isAdded && BlockHistory.version != shownVersion) reload() }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, s: Bundle?): View =
        inflater.inflate(R.layout.fragment_blocked, container, false)

    override fun onViewCreated(v: View, s: Bundle?) {
        header = layoutInflater.inflate(R.layout.header_blocked, v as ViewGroup, false)
        filterChip = v.findViewById(R.id.filter_chip)
        filterChip.setOnCloseIconClickListener { clearFilters() }
        filterChip.setOnClickListener { clearFilters() }

        val ranges = v.findViewById<ChipGroup>(R.id.ranges)
        for (r in Range.values()) {
            val chip = Chip(requireContext()).apply {
                text = r.label
                isCheckable = true
                isChecked = r == range
                id = View.generateViewId()
                setOnClickListener {
                    if (range != r) { range = r; bucketSel = -1; reload() }
                    isChecked = true
                }
            }
            ranges.addView(chip)
        }

        v.findViewById<EditText>(R.id.search).addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) {
                query = s?.toString()?.trim()?.lowercase() ?: ""
                reload()
            }
        })

        fun tile(id: Int, cat: BlockCategory) = header.findViewById<MaterialCardView>(id).setOnClickListener {
            category = if (category == cat) null else cat
            bucketSel = -1
            reload()
        }
        tile(R.id.tile_threat, BlockCategory.THREAT)
        tile(R.id.tile_tracker, BlockCategory.TRACKER)
        tile(R.id.tile_firewall, BlockCategory.FIREWALL)
        tile(R.id.tile_custom, BlockCategory.CUSTOM)

        header.findViewById<BarChartView>(R.id.chart).onSelect = { i -> bucketSel = i; reload() }
        header.findViewById<MaterialButton>(R.id.btn_export).setOnClickListener { export() }
        header.findViewById<MaterialButton>(R.id.btn_clear).setOnClickListener {
            MaterialAlertDialogBuilder(requireContext())
                .setTitle("Clear blocked history?")
                .setMessage("This deletes the saved list of blocked connections. Protection is not affected.")
                .setPositiveButton("Clear") { _, _ ->
                    BlockHistory.clear(requireContext())
                    view?.postDelayed({ if (isAdded) reload() }, 300)
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        v.findViewById<RecyclerView>(R.id.list).apply {
            layoutManager = LinearLayoutManager(context)
            adapter = this@BlockedFragment.adapter
        }
    }

    override fun onStart() {
        super.onStart()
        ConnectionLog.addListener(logListener)
        reload()
    }

    override fun onStop() {
        ConnectionLog.removeListener(logListener)
        super.onStop()
    }

    private fun clearFilters() {
        category = null; appFilter = null; domainFilter = null; bucketSel = -1
        header.findViewById<BarChartView>(R.id.chart).select(-1)
        reload()
    }

    // ------------------------------------------------------------------ data

    private fun startOfDay(t: Long): Long = Calendar.getInstance().apply {
        timeInMillis = t
        set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0); set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
    }.timeInMillis

    private fun addDays(t: Long, d: Int): Long = Calendar.getInstance().apply {
        timeInMillis = t; add(Calendar.DAY_OF_YEAR, d)
    }.timeInMillis

    private fun buildBuckets(r: Range, all: List<BlockedEvent>): List<Bucket> {
        val now = System.currentTimeMillis()
        val today = startOfDay(now)
        val dayFmt = SimpleDateFormat("d MMM", Locale.getDefault())
        return when (r) {
            Range.TODAY -> (0 until 24).map { h ->
                val s = today + h * 3_600_000L
                Bucket("%02d:00".format(h), s, s + 3_600_000L)
            }
            else -> {
                val days = if (r == Range.ALL) {
                    val first = all.firstOrNull()?.time ?: now
                    val span = ((today - startOfDay(first)) / 86_400_000L).toInt() + 1
                    span.coerceIn(7, 90)
                } else r.days
                (days - 1 downTo 0).map { back ->
                    val s = addDays(today, -back)
                    Bucket(dayFmt.format(Date(s)), s, addDays(s, 1))
                }
            }
        }
    }

    private fun compute(all: List<BlockedEvent>): Model {
        val now = System.currentTimeMillis()
        val start = when (range) {
            Range.TODAY -> startOfDay(now)
            Range.WEEK -> addDays(startOfDay(now), -6)
            Range.MONTH -> addDays(startOfDay(now), -29)
            Range.ALL -> 0L
        }
        val inRange = all.filter { it.time >= start }
        val filtered = inRange.asReversed().filter { e ->
            (category == null || e.category == category) &&
                (appFilter == null || e.appKey == appFilter!!.first) &&
                (domainFilter == null || e.domain == domainFilter)
        }
        val buckets = buildBuckets(range, all)
        if (buckets.isNotEmpty()) {
            val first = buckets.first().start
            for (e in filtered) {
                if (e.time < first) continue
                // buckets are contiguous: binary search by start time
                var lo = 0; var hi = buckets.size - 1
                while (lo < hi) {
                    val mid = (lo + hi + 1) / 2
                    if (buckets[mid].start <= e.time) lo = mid else hi = mid - 1
                }
                if (e.time < buckets[lo].end) buckets[lo].count++
            }
        }
        val sel = buckets.getOrNull(bucketSel)
        val shown = filtered.filter { e ->
            (sel == null || (e.time >= sel.start && e.time < sel.end)) &&
                (query.isEmpty() || e.domain.contains(query) || e.app.lowercase().contains(query) ||
                    (e.packageName?.contains(query) == true))
        }
        val topApps = filtered.groupBy { it.appKey }
            .map { (k, l) -> Triple(k, l.first().app, l.size) }
            .sortedByDescending { it.third }.take(6)
        val topDomains = filtered.groupingBy { it.domain }.eachCount()
            .entries.sortedByDescending { it.value }.take(8).map { it.key to it.value }
        val byCat = inRange.groupingBy { it.category }.eachCount()
        return Model(all, inRange, filtered, shown, buckets, topApps, topDomains, byCat)
    }

    private fun reload() {
        val ctx = context?.applicationContext ?: return
        job?.cancel()
        job = viewLifecycleOwner.lifecycleScope.launch {
            val version = BlockHistory.version
            val m = withContext(Dispatchers.Default) { compute(BlockHistory.snapshot(ctx)) }
            shownVersion = version
            model = m
            render(m)
        }
    }

    // ------------------------------------------------------------------ UI

    private fun render(m: Model) {
        val total = m.inRange.size
        header.findViewById<TextView>(R.id.hero).text = "%,d".format(total)
        header.findViewById<TextView>(R.id.hero_label).text = when (range) {
            Range.TODAY -> "connections blocked today"
            Range.ALL -> "connections blocked in total (all time blocked: ${"%,d".format(Prefs.totalBlocked(requireContext()))})"
            else -> "connections blocked in the last ${range.label}"
        }
        fun setTile(id: Int, valueId: Int, cat: BlockCategory) {
            header.findViewById<TextView>(valueId).text = "%,d".format(m.byCategory[cat] ?: 0)
            header.findViewById<MaterialCardView>(id).isChecked = false
            header.findViewById<MaterialCardView>(id).strokeWidth =
                ((if (category == cat) 3 else 1) * resources.displayMetrics.density).toInt()
        }
        setTile(R.id.tile_threat, R.id.tile_threat_value, BlockCategory.THREAT)
        setTile(R.id.tile_tracker, R.id.tile_tracker_value, BlockCategory.TRACKER)
        setTile(R.id.tile_firewall, R.id.tile_firewall_value, BlockCategory.FIREWALL)
        setTile(R.id.tile_custom, R.id.tile_custom_value, BlockCategory.CUSTOM)

        val chart = header.findViewById<BarChartView>(R.id.chart)
        chart.values = m.buckets.map { it.count }.toIntArray()
        chart.labels = m.buckets.map { it.label }
        chart.select(bucketSel)
        val sel = m.buckets.getOrNull(bucketSel)
        header.findViewById<TextView>(R.id.chart_title).text =
            if (range == Range.TODAY) "Blocked per hour" else "Blocked per day"
        header.findViewById<TextView>(R.id.chart_detail).text = if (sel != null)
            "${sel.label}: ${"%,d".format(sel.count)} blocked. Tap again to clear."
        else "Tap a bar to see that period"
        chart.contentDescription = "Blocked connections per period: " +
            m.buckets.joinToString { "${it.label} ${it.count}" }

        val apps = header.findViewById<LinearLayout>(R.id.top_apps)
        apps.removeAllViews()
        val maxApp = m.topApps.firstOrNull()?.third ?: 1
        if (m.topApps.isEmpty()) apps.addView(emptyRow())
        for ((key, label, count) in m.topApps) {
            barRow(apps, label, count, maxApp) {
                appFilter = if (appFilter?.first == key) null else key to label
                bucketSel = -1
                reload()
            }
        }
        val doms = header.findViewById<LinearLayout>(R.id.top_domains)
        doms.removeAllViews()
        val maxDom = m.topDomains.firstOrNull()?.second ?: 1
        if (m.topDomains.isEmpty()) doms.addView(emptyRow())
        for ((d, count) in m.topDomains) {
            barRow(doms, d, count, maxDom) {
                domainFilter = if (domainFilter == d) null else d
                bucketSel = -1
                reload()
            }
        }

        header.findViewById<TextView>(R.id.list_title).text =
            if (m.shown.size == m.inRange.size) "Every blocked connection (${"%,d".format(m.shown.size)})"
            else "Showing ${"%,d".format(m.shown.size)} of ${"%,d".format(m.inRange.size)}"
        header.findViewById<TextView>(R.id.empty).visibility = if (m.shown.isEmpty()) View.VISIBLE else View.GONE

        val parts = listOfNotNull(
            category?.label, appFilter?.second, domainFilter, sel?.label
        )
        filterChip.visibility = if (parts.isEmpty()) View.GONE else View.VISIBLE
        filterChip.text = parts.joinToString(" · ")

        adapter.submit(m.shown)
    }

    private fun emptyRow() = TextView(requireContext()).apply {
        text = "None yet"
        setPadding(0, 12, 0, 0)
    }

    private fun barRow(parent: LinearLayout, label: String, count: Int, max: Int, onClick: () -> Unit) {
        val row = layoutInflater.inflate(R.layout.item_hbar, parent, false)
        row.findViewById<TextView>(R.id.label).text = label
        row.findViewById<TextView>(R.id.count).text = "%,d".format(count)
        row.findViewById<HBarView>(R.id.bar).fraction = count.toFloat() / max.coerceAtLeast(1)
        row.contentDescription = "$label, $count blocked. Tap to filter."
        row.setOnClickListener { onClick() }
        parent.addView(row)
    }

    private fun iconFor(e: BlockedEvent): Drawable? {
        val pkg = e.packageName ?: return null
        return icons.getOrPut(pkg) {
            try { requireContext().packageManager.getApplicationIcon(pkg) } catch (_: Exception) { null }
        }
    }

    private fun formatTime(t: Long): String {
        val ctx = requireContext()
        return if (DateUtils.isToday(t)) DateFormat.getTimeFormat(ctx).format(Date(t))
        else DateFormat.getMediumDateFormat(ctx).format(Date(t)) + "\n" + DateFormat.getTimeFormat(ctx).format(Date(t))
    }

    // ------------------------------------------------------------------ details

    private fun showDetails(e: BlockedEvent) {
        val ctx = requireContext()
        val m = model ?: return
        val pad = (20 * resources.displayMetrics.density).toInt()
        val box = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad / 2, pad, 0) }

        val head = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, pad / 2)
        }
        head.addView(ImageView(ctx).apply {
            setImageDrawable(iconFor(e))
            val s = (40 * resources.displayMetrics.density).toInt()
            layoutParams = LinearLayout.LayoutParams(s, s).apply { marginEnd = pad / 2 }
        })
        head.addView(TextView(ctx).apply {
            text = e.app + (e.packageName?.let { "\n$it" } ?: "")
            setTextIsSelectable(false)
        })
        if (e.packageName != null) {
            head.setOnClickListener {
                ctx.openSafely(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${e.packageName}")))
            }
        }
        box.addView(head)

        fun field(name: String, value: String) {
            box.addView(TextView(ctx).apply {
                text = name
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelMedium)
                setPadding(0, pad / 2, 0, 0)
            })
            box.addView(TextView(ctx).apply {
                text = value
                setTextIsSelectable(true)
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
            })
        }
        val sameDomain = m.all.filter { it.domain == e.domain }
        val sameApp = m.all.count { it.appKey == e.appKey }
        val df = DateFormat.getMediumDateFormat(ctx)
        val tf = DateFormat.getTimeFormat(ctx)
        field("Site it tried to reach", e.domain)
        field("When", df.format(Date(e.time)) + " at " + tf.format(Date(e.time)))
        field("Category", e.category.label)
        field("Why it was blocked", e.reason)
        field("Lookup type", e.qtype + if (e.qtype == "A") " (IPv4 address)" else if (e.qtype == "AAAA") " (IPv6 address)" else "")
        field(
            "This site's history",
            "Blocked ${"%,d".format(sameDomain.size)} time(s), first on ${df.format(Date(sameDomain.first().time))}, " +
                "last on ${df.format(Date(sameDomain.last().time))}"
        )
        field("This app's history", "${e.app}: ${"%,d".format(sameApp)} blocked connection(s) in total")
        if (e.category == BlockCategory.THREAT) {
            field(
                "What this means",
                "This site is on a spyware or malware list. If the app above is unexpected, open it (tap the app at the top) and consider uninstalling it."
            )
        }

        MaterialAlertDialogBuilder(ctx)
            .setTitle("Blocked connection")
            .setView(android.widget.ScrollView(ctx).apply { addView(box) })
            .setPositiveButton("Look up site") { _, _ ->
                ctx.openSafely(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/domain/${e.domain}")))
            }
            .setNeutralButton("Never block") { _, _ ->
                MaterialAlertDialogBuilder(ctx)
                    .setTitle("Always allow ${e.domain}?")
                    .setMessage("Only do this if something you trust stopped working. Sites on spyware/malware lists should stay blocked.")
                    .setPositiveButton("Allow") { _, _ ->
                        Prefs.setCustomAllowed(ctx, Prefs.customAllowed(ctx) + e.domain)
                        Prefs.setCustomBlocked(ctx, Prefs.customBlocked(ctx) - e.domain)
                        val app = ctx.applicationContext
                        lifecycleScope.launch {
                            withContext(Dispatchers.IO) { BlocklistManager.load(app) }
                            Toast.makeText(app, "${e.domain} will no longer be blocked", Toast.LENGTH_SHORT).show()
                        }
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
            .setNegativeButton("Copy") { _, _ ->
                ctx.getSystemService(ClipboardManager::class.java)
                    .setPrimaryClip(ClipData.newPlainText("domain", e.domain))
                Toast.makeText(ctx, "Copied", Toast.LENGTH_SHORT).show()
            }
            .show()
    }

    private fun export() {
        val m = model ?: return
        val ctx = requireContext().applicationContext
        viewLifecycleOwner.lifecycleScope.launch {
            val f = withContext(Dispatchers.IO) { BlockHistory.exportCsv(ctx, m.shown) }
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f)
            val send = Intent(Intent.ACTION_SEND)
                .setType("text/csv")
                .putExtra(Intent.EXTRA_STREAM, uri)
                .putExtra(Intent.EXTRA_SUBJECT, "S23 Shield blocked connections")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            startActivity(Intent.createChooser(send, "Export ${m.shown.size} blocked connections"))
        }
    }

    // ------------------------------------------------------------------ list

    private inner class EventAdapter : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
        private var items: List<BlockedEvent> = emptyList()

        fun submit(l: List<BlockedEvent>) {
            items = l
            @Suppress("NotifyDataSetChanged") notifyDataSetChanged()
        }

        inner class HeaderVH(v: View) : RecyclerView.ViewHolder(v)
        inner class VH(v: View) : RecyclerView.ViewHolder(v) {
            val icon: ImageView = v.findViewById(R.id.icon)
            val domain: TextView = v.findViewById(R.id.domain)
            val meta: TextView = v.findViewById(R.id.meta)
            val time: TextView = v.findViewById(R.id.time)
        }

        override fun getItemViewType(position: Int) = if (position == 0) 0 else 1
        override fun getItemCount() = items.size + 1

        override fun onCreateViewHolder(p: ViewGroup, type: Int): RecyclerView.ViewHolder =
            if (type == 0) {
                (header.parent as? ViewGroup)?.removeView(header)
                header.layoutParams = RecyclerView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                )
                HeaderVH(header)
            } else VH(LayoutInflater.from(p.context).inflate(R.layout.item_blocked, p, false))

        override fun onBindViewHolder(h: RecyclerView.ViewHolder, pos: Int) {
            if (h !is VH) return
            val e = items[pos - 1]
            h.icon.setImageDrawable(iconFor(e))
            h.domain.text = e.domain
            h.meta.text = "${e.app} · ${e.category.label}"
            h.time.text = formatTime(e.time)
            h.itemView.contentDescription = "${e.domain}, blocked for ${e.app}, ${e.category.label}"
            h.itemView.setOnClickListener { showDetails(e) }
        }
    }
}
