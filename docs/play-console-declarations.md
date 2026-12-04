# Google Play Console Declarations — Separ Banki (سپر بانکی)

This document contains draft declaration answers, Data Safety notes, and the required demo-video checklist for submitting `ir.separbanki.app` to Google Play Console.

**Privacy Policy URL:** `https://separbanki.ir/#privacy` (update `SEPAR_PRIVACY_POLICY_URL` in `gradle.properties` to match your deployed domain before release).

---

## 1. Permissions & Sensitive APIs — Summary

- **NO SMS / Call Log permissions:** Separ Banki deliberately does **not** request `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, or `READ_CALL_LOG`.
- **In-app Prominent Disclosures:** Before invoking Android system settings or `VpnService.prepare()`, the app displays an explicit Persian prominent disclosure dialog (`موافقم و ادامه` / `فعلاً نه`) explaining what is accessed, what stays on-device, and linking to the Privacy Policy.

---

## 2. VpnService Declaration

**Core functionality:** Local on-device anti-phishing DNS filter (`SeparLocalVpnService`).

**Draft Play Console answer:**
> Separ Banki is an anti-phishing security application for Persian-speaking users. It uses Android `VpnService` exclusively to create a local, device-only DNS filter (routing only the local TUN DNS addresses `10.215.173.2/32` and `fd00:53a7:b411::2/128`) without establishing any remote VPN tunnel or proxying regular browsing traffic. Before a phishing domain impersonating Iranian banks or payment gateways (`shaparak.ir`, `adliran.ir`, etc.) can load, the local rules engine returns `NXDOMAIN` on the device. Safe domain queries are forwarded directly to the user-selected upstream DNS resolver (System/ISP default, Cloudflare, Google, Quad9, or a user-specified IP). Separ Banki does not log, monetize, or redirect user browsing traffic.

**Compliance checklist:**
- Prominent disclosure shown before `VpnService.prepare()` with explicit accept/decline buttons.
- Persistent foreground notification shown whenever the local DNS filter is active.
- No remote server tunneling; no ad manipulation or traffic monetization.

---

## 3. AccessibilityService API Declaration (`IS_ACCESSIBILITY_TOOL = false`)

**Core functionality:** Pre-install warning guard for deceptive sideloaded APK files (`SeparApkGuardAccessibilityService`).

**Draft Play Console answer:**
> Separ Banki uses `AccessibilityService` strictly scoped via `accessibility_service_config.xml` to Android's package installer screens (`com.google.android.packageinstaller`, `com.android.packageinstaller`, `com.samsung.android.packageinstaller`, `com.miui.packageinstaller`). It inspects only the visible installer screen title for well-known Iranian banking-malware bait strings (e.g., fake Yaraneh, Sana judicial summons, or Saham Edalat APKs), steps back out of the installer via `GLOBAL_ACTION_BACK`, and displays a full-screen Persian warning explaining the risk. No content from any other application is read, stored remotely, or transmitted off-device. The user must explicitly opt in after reading a prominent disclosure screen.

**Note:** Because Google Play applies heightened scrutiny to non-accessibility-tool uses of `AccessibilityService`, review whether your target distribution channel (Play Store vs. Cafe Bazaar / Myket / direct APK) accepts this scope; the app remains functional even if the user declines Accessibility (Layer 3b `PackageInstallGuardReceiver` still performs post-install permission audits with one-tap uninstall prompts).

---

## 4. Foreground Service (`FOREGROUND_SERVICE_SPECIAL_USE`) Declaration

**Subtype:** `Local on-device DNS phishing filter (IPv4/IPv6) without remote VPN tunnel`

**Draft Play Console answer:**
> The foreground service keeps the user-initiated local DNS anti-phishing `VpnService` alive in the background so malicious banking-phishing domains are blocked continuously across browsers and apps. The user explicitly starts and stops it from the dashboard switch, and an ongoing notification displays the active state and blocked-domain count.

---

## 5. NotificationListenerService (`BIND_NOTIFICATION_LISTENER_SERVICE`)

**Purpose:**
- Inspects incoming notifications from SMS and popular Iranian messaging apps (Eitaa, Rubika, Bale, Telegram, WhatsApp) 100% locally on the device using the bundled threat rules engine (`shared/rules/rules.v1.json`) to warn users about phishing links and deceptive judicial/subsidy SMS scams.
- Displays an opt-in "Never share this OTP" heads-up reminder when a bank dynamic password notification arrives.
- Zero notification text is transmitted off-device automatically.

---

## 6. Data Safety Form Summary

| Category | Collected? | Shared? | Notes |
| --- | --- | --- | --- |
| Personal info / Messages / SMS | Optional, user-initiated only | Processed transiently by Google Gemini API only if user explicitly taps "Cloud Deep Analysis" and confirms redaction preview | Client-side PII redaction strips card numbers, IBANs, phone numbers, national IDs, OTPs, amounts, and names before upload. Not persisted on Separ Banki servers. |
| App activity / Browsing | No | No | DNS filtering runs locally; safe queries go to the user's chosen DNS resolver. |
| Local threat history | Stored on-device only (`SharedPreferences`) | No | Deletable anytime inside Settings. |

---

## 7. Required Reviewer Demo Video Checklist

Before submitting to Play Console, record a single continuous screen capture (under 2 minutes, no cuts) showing:
1. Opening Separ Banki and tapping the **Notification Listener** button -> prominent disclosure dialog appears with `موافقم و ادامه`, `فعلاً نه`, and Privacy Policy link -> tapping `موافقم و ادامه` opens Android Notification Listener Settings.
2. Toggling **Local DNS Filter** -> prominent disclosure dialog appears -> accepting triggers Android's system VPN consent prompt -> foreground notification appears -> navigating to a test fake domain (e.g. `shaparak-ir.xyz`) gets blocked locally.
3. Tapping **Accessibility APK Guard** -> prominent disclosure dialog appears -> enabling in Accessibility Settings -> opening a sample bait APK installer screen triggers the full-screen Persian warning and `GLOBAL_ACTION_BACK`.
4. Performing a local SMS/URL scan offline and showing the optional cloud-analysis redaction consent dialog.
