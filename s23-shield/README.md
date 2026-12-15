# S23 Shield 🛡️

An Android security app for the **Samsung Galaxy S23 Ultra** (works on any Android 10+ phone).
Everything runs **on the phone** — no account, no cloud, no data collection.

## What it does

### 1. Connection Shield (blocks suspicious connections)
A local, on-device VPN that intercepts every app's DNS lookups (the step every app takes before
connecting to a server) and blocks connections to:

| List | What it stops |
|---|---|
| Stalkerware & spyware ([Echap indicators](https://github.com/AssoEchap/stalkerware-indicators)) | Commercial phone-spying apps reporting home |
| Malware sites ([abuse.ch URLhaus](https://urlhaus.abuse.ch/)) | Servers currently distributing malware |
| Ads, trackers & malware ([StevenBlack hosts](https://github.com/StevenBlack/hosts)) | Adware, malvertising, tracking |
| **Quad9** security DNS (upstream) | Phishing / malware domains from 20+ threat-intel feeds |
| Your own rules | Any domain you choose to block or allow |

* A **high-priority alert** fires when an app tries to reach a spyware/malware server.
* **Per-app firewall**: cut any app off from the internet.
* **Activity log**: see which app connects where, in real time; tap to block/allow a domain.
* Supports Android **Always-on VPN** (restarts after reboot). Keep **Block connections without VPN**
  OFF: S23 Shield only routes DNS, so that setting would block all internet. The app warns you if it's on.

### 2. Security Scan (finds ways in)
Checks the phone for the weaknesses attackers actually use, gives a score out of 100 and a
one-tap button to fix each issue:

* Screen lock, storage encryption, security-patch age
* Root, Magisk, unlocked bootloader / failed verified boot
* USB debugging, **Wireless debugging**, Developer options
* **User-installed CA certificates** and **proxies** (man-in-the-middle interception)
* Apps with **Accessibility** access (banking trojans / stalkerware trick #1)
* **Device administrator** apps, **notification readers** (2FA code theft)
* Apps allowed to **install other apps**
* Every installed app scored for spyware patterns: sideloaded, SMS/mic/background-location,
  overlays, hidden icon, and matching against a database of **known stalkerware package names**
* Private DNS configuration

### 3. Background monitoring
* Every 6 hours (also after reboot), even with the app closed: re-scan and alert on **new** problems.
* Instantly scans **newly installed apps** (while the shield is on) and alerts if risky.
* Alerts when you join an **open / WEP Wi-Fi**.

### 4. Hardening guide
Step-by-step Galaxy-specific checklist: Auto Blocker (Maximum restrictions), Theft protection,
Secure Folder, Play Protect, Find My Mobile, etc.

## Install on your S23 Ultra

1. On GitHub open **Actions → Build S23 Shield APK →** the latest green run, and download the
   **S23Shield-apk** artifact (a zip containing `S23Shield.apk`).
2. Copy it to the phone and open it. Android will ask to allow installing from that app —
   allow it **just for this install**, then turn it off again.
   *If **Auto Blocker** is on, temporarily turn it off (Settings › Security and privacy ›
   Auto Blocker) to install, then turn it back on.*
3. Open S23 Shield → **Turn shield on** → accept the VPN request → allow notifications.
4. Tap **Make shield always-on** and enable *Always-on VPN*. Leave *Block connections without VPN* **OFF**.
5. Open the **Scan** tab and fix everything red/orange from the top.

## Build it yourself

```bash
cd s23-shield
./gradlew assembleDebug        # needs Android SDK (Android Studio) + JDK 17
# APK: app/build/outputs/apk/debug/app-debug.apk
```

## Honest limits

No app can block "all hacking possibilities" — anyone who promises that is lying. Without root,
Android doesn't let any app inspect other apps' memory or traffic contents. What S23 Shield does
is close the doors that real-world attacks use (spyware, malicious apps, MITM certificates,
debugging, risky permissions) and block connections to known bad servers. Specifically:

* Filtering works at the domain level. Malware that connects to a raw IP address, or apps that
  use their own encrypted DNS (e.g. Chrome "Secure DNS"), bypass the DNS filter. Per-app blocking
  is likewise DNS-based.
* If S23 Shield's DNS provider (Quad9) is unreachable on your network, lookups automatically
  fall back to your operator's / router's DNS so you stay online.
* Only one VPN can be active at a time; using another VPN turns the shield off.
* If Private DNS is set to a specific hostname, it bypasses the shield's filtering.
* It cannot remove malware by itself — it tells you exactly what to uninstall/revoke.
* For targeted threats (e.g. state-grade spyware), turn on Auto Blocker *Maximum restrictions*,
  keep the phone updated, reboot it regularly, and consider a professional forensic check
  (e.g. Amnesty's Mobile Verification Toolkit).
* Builds are signed with a permanent key stored in the repo's encrypted GitHub secrets
  (`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`). If those secrets are missing, CI falls back to a
  throwaway debug key, and each new build must then be installed by uninstalling the old one first.
