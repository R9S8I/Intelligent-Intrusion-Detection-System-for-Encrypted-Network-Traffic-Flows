"""
email_alerts.py — Automatic email alerts for CRITICAL/HIGH attacks.

SETUP (takes 2 minutes):
  Step 1: Enable 2-Step Verification on your Google account
          → https://myaccount.google.com/security

  Step 2: Create an App Password
          → https://myaccount.google.com/apppasswords
          → Click "Create" → name it "IDS Alert" → copy the 16-char code

  Step 3: Fill in the 3 values below and save this file.

  Step 4: Run  python test_email.py  to verify it works before using in Streamlit.
"""

import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from collections import Counter


# ══════════════════════════════════════════════════════════════════
#  ⚙️  FILL IN YOUR DETAILS HERE  — then save the file
# ══════════════════════════════════════════════════════════════════

SENDER_EMAIL    = "rishijami00@gmail.com"      # your Gmail address
APP_PASSWORD    = "hywb mxtv kbad tdsw"       # 16-char App Password from Google
RECIPIENT_EMAIL = "margadarishi08@gmail.com"      # where alerts go (can be same as above)

# ══════════════════════════════════════════════════════════════════

# Only send email if attacks exceed these counts (avoids spam)
MIN_CRITICAL_TO_ALERT = 1    # send if >= 1 CRITICAL attack found
MIN_HIGH_TO_ALERT     = 5    # send if >= 5 HIGH attacks found


SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "🟢",
}


def _is_configured():
    """Check if credentials have been filled in."""
    return (
        "your_gmail" not in SENDER_EMAIL
        and "xxxx" not in APP_PASSWORD
        and "@" in SENDER_EMAIL
        and len(APP_PASSWORD.replace(" ", "")) == 16
    )


def should_send_alert(results):
    """Return True if attack counts exceed the configured thresholds."""
    sev_counts = Counter(r["severity"] for r in results if r["is_attack"])
    critical   = sev_counts.get("CRITICAL", 0)
    high       = sev_counts.get("HIGH", 0)
    return critical >= MIN_CRITICAL_TO_ALERT or high >= MIN_HIGH_TO_ALERT


def _build_email(results, filename, elapsed):
    """Build the HTML email subject + body."""
    total   = len(results)
    attacks = [r for r in results if r["is_attack"]]
    n_atk   = len(attacks)
    n_ben   = total - n_atk
    atk_pct = n_atk / total * 100 if total else 0
    ts      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sev_counts  = Counter(r["severity"] for r in attacks)
    type_counts = Counter(r["label"] for r in attacks).most_common(10)

    critical_count = sev_counts.get("CRITICAL", 0)

    # Severity rows
    sev_rows = ""
    for sev, clr in [("CRITICAL","#c62828"),("HIGH","#e65100"),("MEDIUM","#f9a825"),("LOW","#1565c0")]:
        cnt = sev_counts.get(sev, 0)
        if cnt:
            sev_rows += (
                f"<tr>"
                f"<td style='padding:6px 14px;font-weight:bold;color:{clr}'>"
                f"{SEVERITY_EMOJI[sev]} {sev}</td>"
                f"<td style='padding:6px 14px;text-align:right;font-weight:bold;"
                f"color:{clr}'>{cnt:,}</td>"
                f"</tr>"
            )

    # Attack type rows
    type_rows = "".join(
        f"<tr><td style='padding:5px 14px;color:#333'>{t}</td>"
        f"<td style='padding:5px 14px;text-align:right;color:#555'>{c:,}</td></tr>"
        for t, c in type_counts
    )

    subject = (
        f"{'🔴 CRITICAL' if critical_count else '🟠 HIGH'} IDS ALERT -- "
        f"{n_atk:,} attacks in '{filename}' ({atk_pct:.1f}%)"
    )

    html = (
        "<!DOCTYPE html><html><head><meta charset='UTF-8'></head>"
        "<body style='font-family:Arial,sans-serif;background:#f0f2f5;margin:0;padding:20px'>"
        "<div style='max-width:620px;margin:auto;background:#fff;border-radius:12px;"
        "overflow:hidden;box-shadow:0 4px 20px rgba(0,0,0,0.15)'>"

        "<div style='background:linear-gradient(135deg,#1a1a2e 0%,#c62828 100%);"
        "padding:28px 32px;color:white'>"
        "<h1 style='margin:0;font-size:22px'>IDS Security Alert</h1>"
        "<p style='margin:6px 0 0;opacity:0.85;font-size:14px'>"
        "Intrusion Detection System - Automated Notification</p></div>"

        f"<div style='background:#fafafa;padding:12px 32px;border-bottom:1px solid #e0e0e0;"
        f"font-size:13px;color:#555'>"
        f"Time: <b>{ts}</b> | File: <b>{filename}</b> | Analysis: {elapsed:.2f}s</div>"

        "<div style='padding:24px 32px'>"
        "<h2 style='margin:0 0 16px;font-size:16px;color:#1a1a2e'>Analysis Summary</h2>"
        "<table width='100%' style='border-collapse:collapse'><tr>"
        f"<td style='text-align:center;padding:12px;background:#e8f5e9;border-radius:8px'>"
        f"<div style='font-size:24px;font-weight:bold;color:#2e7d32'>{total:,}</div>"
        f"<div style='font-size:11px;color:#555'>Total Flows</div></td><td width='10'></td>"
        f"<td style='text-align:center;padding:12px;background:#fce4ec;border-radius:8px'>"
        f"<div style='font-size:24px;font-weight:bold;color:#c62828'>{n_atk:,}</div>"
        f"<div style='font-size:11px;color:#555'>Attacks</div></td><td width='10'></td>"
        f"<td style='text-align:center;padding:12px;background:#e3f2fd;border-radius:8px'>"
        f"<div style='font-size:24px;font-weight:bold;color:#1565c0'>{n_ben:,}</div>"
        f"<div style='font-size:11px;color:#555'>Benign</div></td><td width='10'></td>"
        f"<td style='text-align:center;padding:12px;background:#fff3e0;border-radius:8px'>"
        f"<div style='font-size:24px;font-weight:bold;color:#e65100'>{atk_pct:.1f}%</div>"
        f"<div style='font-size:11px;color:#555'>Attack Rate</div></td>"
        "</tr></table></div>"

        "<div style='padding:0 32px 20px'>"
        "<h2 style='margin:0 0 12px;font-size:16px;color:#1a1a2e'>Severity Breakdown</h2>"
        "<table width='100%' style='border-collapse:collapse;background:#fafafa;border-radius:8px'>"
        "<tr style='background:#eee'>"
        "<th style='padding:8px 14px;text-align:left;font-size:13px'>Severity</th>"
        "<th style='padding:8px 14px;text-align:right;font-size:13px'>Count</th>"
        f"</tr>{sev_rows}</table></div>"

        "<div style='padding:0 32px 24px'>"
        "<h2 style='margin:0 0 12px;font-size:16px;color:#1a1a2e'>Top Attack Types</h2>"
        "<table width='100%' style='border-collapse:collapse;background:#fafafa;border-radius:8px'>"
        "<tr style='background:#eee'>"
        "<th style='padding:8px 14px;text-align:left;font-size:13px'>Attack Type</th>"
        "<th style='padding:8px 14px;text-align:right;font-size:13px'>Flows</th>"
        f"</tr>{type_rows}</table></div>"

        "<div style='padding:0 32px 24px'>"
        "<div style='background:#fff8e1;border-left:4px solid #f9a825;"
        "padding:14px 18px;border-radius:0 8px 8px 0'>"
        "<b style='color:#e65100'>Recommended Action:</b>"
        "<p style='margin:6px 0 0;font-size:13px;color:#555'>"
        "Investigate flagged flows immediately. Block source IPs for CRITICAL alerts. "
        "Review the full IDS report in the Streamlit dashboard.</p>"
        "</div></div>"

        "<div style='background:#1a1a2e;padding:14px 32px;text-align:center;"
        "font-size:12px;color:#888'>"
        "Robust IDS System - CIC-IDS2018 - Auto-generated alert</div>"
        "</div></body></html>"
    )

    return subject, html


def send_alert_email(results, csv_filename="unknown", elapsed=0.0):
    """
    Send an HTML alert email if thresholds are met.
    Returns (bool, str) — (success, status_message)
    Prints debug info to the PowerShell terminal.
    """
    print("\n[EMAIL ALERT] send_alert_email() called")
    print(f"[EMAIL ALERT] File: {csv_filename} | Rows: {len(results)}")
    n_atk = sum(1 for r in results if r["is_attack"])
    print(f"[EMAIL ALERT] Attacks found: {n_atk}")

    # Step 1: Check credentials
    if not _is_configured():
        msg = (
            "Email not configured — open email_alerts.py and replace "
            "SENDER_EMAIL / APP_PASSWORD / RECIPIENT_EMAIL with your real values"
        )
        print(f"[EMAIL ALERT] SKIPPED: credentials not configured")
        return False, f"⚠️ {msg}"

    print(f"[EMAIL ALERT] Credentials look configured")

    # Step 2: Check threshold
    sev_counts = Counter(r["severity"] for r in results if r["is_attack"])
    critical   = sev_counts.get("CRITICAL", 0)
    high       = sev_counts.get("HIGH", 0)
    print(f"[EMAIL ALERT] CRITICAL={critical} (need >={MIN_CRITICAL_TO_ALERT}), "
          f"HIGH={high} (need >={MIN_HIGH_TO_ALERT})")

    if not should_send_alert(results):
        msg = (
            f"No alert sent — thresholds not met "
            f"(CRITICAL={critical}, need>={MIN_CRITICAL_TO_ALERT} | "
            f"HIGH={high}, need>={MIN_HIGH_TO_ALERT})"
        )
        print(f"[EMAIL ALERT] SKIPPED: {msg}")
        return False, f"ℹ️ {msg}"

    print(f"[EMAIL ALERT] Threshold met — building and sending email...")
    subject, html_body = _build_email(results, csv_filename, elapsed)

    msg_obj = MIMEMultipart("alternative")
    msg_obj["Subject"] = subject
    msg_obj["From"]    = SENDER_EMAIL
    msg_obj["To"]      = RECIPIENT_EMAIL
    msg_obj.attach(MIMEText(html_body, "html"))

    print(f"[EMAIL ALERT] Connecting to smtp.gmail.com:465 ...")
    try:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=15) as server:
            print(f"[EMAIL ALERT] Connected OK")
            server.login(SENDER_EMAIL, APP_PASSWORD)
            print(f"[EMAIL ALERT] Login OK")
            server.sendmail(SENDER_EMAIL, RECIPIENT_EMAIL, msg_obj.as_string())
            print(f"[EMAIL ALERT] Email sent to {RECIPIENT_EMAIL} OK")
        return True, f"✅ Alert email sent to {RECIPIENT_EMAIL}"

    except smtplib.SMTPAuthenticationError as e:
        detail = (
            "Gmail authentication failed.\n"
            "FIX: Make sure you are using a Gmail APP PASSWORD (16 chars), "
            "NOT your regular Gmail password.\n"
            "Get one at: https://myaccount.google.com/apppasswords\n"
            "(2-Step Verification must be ON first)\n"
            f"Raw error: {e}"
        )
        print(f"[EMAIL ALERT] AUTH FAILED: {detail}")
        return False, "❌ Gmail login failed — see PowerShell terminal for fix steps"

    except ConnectionRefusedError:
        detail = "Port 465 blocked by firewall/network. Try a different network or disable VPN."
        print(f"[EMAIL ALERT] CONNECTION REFUSED: {detail}")
        return False, f"❌ {detail}"

    except TimeoutError:
        detail = "smtp.gmail.com timed out. Check your internet connection."
        print(f"[EMAIL ALERT] TIMEOUT: {detail}")
        return False, f"❌ {detail}"

    except Exception as e:
        detail = f"{type(e).__name__}: {e}"
        print(f"[EMAIL ALERT] ERROR: {detail}")
        return False, f"❌ Unexpected error: {detail}"
