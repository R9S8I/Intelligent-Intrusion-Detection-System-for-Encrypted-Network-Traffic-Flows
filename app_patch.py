"""
app_patch.py — Shows exactly what to add to app.py to enable
               Email Alerts and the Geolocation Map.

DO NOT run this file. Use it as a reference to edit app.py manually,
OR run:  python app_patch.py   to auto-apply the patches.
"""

# ═══════════════════════════════════════════════════════════════════
# CHANGE 1 — Add imports near the top of app.py (after existing imports)
# ═══════════════════════════════════════════════════════════════════
#
# Find this line in app.py:
#   from predictor import get_severity, SEVERITY_COLORS, SEVERITY_ORDER
#
# Add these TWO lines immediately after it:
#
#   from email_alerts import send_alert_email
#   from geo_map import render_geo_map
#
# ═══════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════
# CHANGE 2 — Add Email Alert Settings to the sidebar
# ═══════════════════════════════════════════════════════════════════
#
# In the sidebar section (look for  st.sidebar  blocks), add:
#
#   st.sidebar.markdown("---")
#   st.sidebar.markdown("### 📧 Email Alerts")
#   email_alerts_on = st.sidebar.toggle("Enable email alerts", value=False)
#
# ═══════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════
# CHANGE 3 — Add Geo Map tab in Bulk Analysis section
# ═══════════════════════════════════════════════════════════════════
#
# In the Bulk Analysis section, find the tabs definition, e.g.:
#   tab_overview, tab_results = st.tabs([...])
#
# If there are existing tabs like:
#   tab1, tab2, tab3 = st.tabs(["Overview", "Timeline", "Results"])
#
# Change to:
#   tab1, tab2, tab3, tab_map = st.tabs(["Overview", "Timeline", "Results", "🌍 Attack Map"])
#
# Then add this block inside the   with tab_map:   section:
#
#   with tab_map:
#       st.markdown("#### 🌍 Global Attack Origin Map")
#       map_mode = st.radio(
#           "Map mode",
#           ["Demo (presentation-ready)", "Live (real IPs only)"],
#           horizontal=True
#       )
#       use_demo = (map_mode == "Demo (presentation-ready)")
#       render_geo_map(df_raw, results, use_demo=use_demo)
#
# ═══════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════
# CHANGE 4 — Trigger email alert after bulk analysis completes
# ═══════════════════════════════════════════════════════════════════
#
# Find the line where results are fully assembled in bulk analysis,
# right AFTER the progress bar finishes. It will look like:
#
#   elapsed = time.time() - t_start   (or similar)
#
# After that line, add:
#
#   # ── Email alert ──────────────────────────────────────────────
#   if email_alerts_on:
#       with st.spinner("Sending alert email..."):
#           ok, msg = send_alert_email(
#               results,
#               csv_filename=uploaded_file.name,
#               elapsed=elapsed
#           )
#       if ok:
#           st.success(msg)
#       else:
#           st.info(msg)
#
# ═══════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════
# AUTO-PATCH — run this script to apply all 4 changes automatically
# ══════════════════════════════════════════════════════════════════

import re
import sys
import os

APP_FILE = "app.py"


def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def write(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

def patch_app():
    if not os.path.exists(APP_FILE):
        print(f"ERROR: {APP_FILE} not found in current directory.")
        sys.exit(1)

    content = read(APP_FILE)
    original = content
    changes = 0

    # ── CHANGE 1: imports ──────────────────────────────────────────
    old_import = "from predictor import get_severity, SEVERITY_COLORS, SEVERITY_ORDER"
    new_import = (
        "from predictor import get_severity, SEVERITY_COLORS, SEVERITY_ORDER\n"
        "from email_alerts import send_alert_email\n"
        "from geo_map import render_geo_map"
    )
    if old_import in content and "from email_alerts" not in content:
        content = content.replace(old_import, new_import)
        print("  ✅ Change 1: imports added")
        changes += 1
    else:
        print("  ℹ️  Change 1: imports already present or anchor not found — skipped")

    # ── CHANGE 2: sidebar toggle ───────────────────────────────────
    # Look for end of sidebar section (before mode selector)
    sidebar_anchor = 'mode = st.sidebar.radio'
    sidebar_insert = (
        'st.sidebar.markdown("---")\n'
        'st.sidebar.markdown("### 📧 Email Alerts")\n'
        'email_alerts_on = st.sidebar.toggle("Enable email alerts", value=False)\n\n'
    )
    if sidebar_anchor in content and "email_alerts_on" not in content:
        content = content.replace(sidebar_anchor, sidebar_insert + sidebar_anchor)
        print("  ✅ Change 2: sidebar email toggle added")
        changes += 1
    else:
        print("  ℹ️  Change 2: sidebar anchor not found or already patched — skipped")

    # ── CHANGE 3: geo map tab — inject after results table block ──
    # We look for the download CSV button and add the map section after the export block
    map_anchor = '# ─────────────────────────────────────────\n# MODE 2'
    map_insert = """
        # ── Geolocation Map ───────────────────────────────────────
        st.markdown("---")
        st.markdown("#### 🌍 Global Attack Origin Map")
        _map_col1, _map_col2 = st.columns([3, 1])
        with _map_col2:
            _map_mode = st.radio(
                "Map mode",
                ["🎭 Demo (presentation)", "🌐 Live (real IPs)"],
                horizontal=False, key="map_mode_radio"
            )
        _use_demo = "Demo" in _map_mode
        render_geo_map(df_raw, results, use_demo=_use_demo)

"""
    if map_anchor in content and "render_geo_map" not in content:
        content = content.replace(map_anchor, map_insert + map_anchor)
        print("  ✅ Change 3: geolocation map block added")
        changes += 1
    else:
        print("  ℹ️  Change 3: map already present or anchor not found — skipped")

    # ── CHANGE 4: email trigger after elapsed ─────────────────────
    # Find the elapsed= line in bulk analysis and add email trigger below it
    elapsed_patterns = [
        "elapsed = time.time() - t_start",
        "elapsed = time.time() - t0",
        "elapsed = time.time() - start",
    ]
    email_trigger = """
        # ── Email alert ─────────────────────────────────────
        if email_alerts_on:
            with st.spinner("Sending alert email..."):
                _ok, _msg = send_alert_email(
                    results,
                    csv_filename=uploaded_file.name,
                    elapsed=elapsed
                )
            if _ok:
                st.success(_msg)
            else:
                st.info(_msg)
"""
    patched_email = False
    for ep in elapsed_patterns:
        if ep in content and "send_alert_email" not in content:
            content = content.replace(ep, ep + email_trigger)
            print(f"  ✅ Change 4: email trigger added after '{ep}'")
            changes += 1
            patched_email = True
            break
    if not patched_email and "send_alert_email" not in content:
        print("  ⚠️  Change 4: Could not find elapsed= line — add email trigger manually (see CHANGE 4 comment above)")

    if content != original:
        # Backup original
        write(APP_FILE + ".bak", original)
        write(APP_FILE, content)
        print(f"\n✅ app.py patched ({changes} changes). Backup saved as app.py.bak")
        print("   Restart:  streamlit run app.py")
    else:
        print("\nℹ️  No changes written (already patched or anchors not found).")


if __name__ == "__main__":
    patch_app()
