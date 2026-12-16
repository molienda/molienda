package com.molienda.s23shield

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.Fragment
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.molienda.s23shield.ui.BlockedFragment
import com.molienda.s23shield.ui.DashboardFragment
import com.molienda.s23shield.ui.FirewallFragment
import com.molienda.s23shield.ui.LogFragment
import com.molienda.s23shield.ui.ScanFragment

class MainActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_TAB = "tab"
        private val TABS = intArrayOf(R.id.nav_home, R.id.nav_scan, R.id.nav_firewall, R.id.nav_log, R.id.nav_blocked)
    }

    private lateinit var nav: BottomNavigationView

    private val notifPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        setSupportActionBar(findViewById<MaterialToolbar>(R.id.toolbar))

        // Keep content clear of the status bar and gesture bar (edge-to-edge on Android 15+).
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.root)) { v, insets ->
            val sb = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            v.setPadding(sb.left, sb.top, sb.right, sb.bottom)
            WindowInsetsCompat.CONSUMED
        }

        nav = findViewById(R.id.bottom_nav)
        nav.setOnItemSelectedListener { item ->
            show(item.itemId)
            true
        }
        if (savedInstanceState == null) selectTab(intent.getIntExtra(EXTRA_TAB, 0))

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.hasExtra(EXTRA_TAB)) selectTab(intent.getIntExtra(EXTRA_TAB, 0))
    }

    fun selectTab(index: Int) {
        nav.selectedItemId = TABS[index.coerceIn(0, TABS.size - 1)]
    }

    private fun show(itemId: Int) {
        val f: Fragment = when (itemId) {
            R.id.nav_scan -> ScanFragment()
            R.id.nav_firewall -> FirewallFragment()
            R.id.nav_log -> LogFragment()
            R.id.nav_blocked -> BlockedFragment()
            else -> DashboardFragment()
        }
        supportFragmentManager.beginTransaction().replace(R.id.container, f).commit()
    }
}
