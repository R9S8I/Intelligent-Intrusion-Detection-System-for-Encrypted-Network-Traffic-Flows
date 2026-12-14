"""
app_patch2.py — Corrected patch for YOUR actual app.py structure.
Run from your project folder:
    python app_patch2.py
"""
import os, sys

APP_FILE = "app.py"

def read(p):
    with open(p, "r", encoding="utf-8") as f:
        return f.read()

def write(p, c):
    with open(p, "w", encoding="utf-8") as f:
        f.write(c)

def patch():
    if not os.path.exists(APP_FILE):
        print(f"ERROR: {APP_FILE} not found. Run this script from your ids_project folder.")
        sys.exit(1)

    content = read(APP_FILE)
    changes = 0

    # ── CHANGE 1: Add imports ──────────────────────────────────────
    OLD1 = "from persistence import load_all_models, models_exist\nfrom predictor import get_severity, SEVERITY_COLORS, SEVERITY_ORDER"
    NEW1 = (
        "from persistence import load_all_models, models_exist\n"
        "from predictor import get_severity, SEVERITY_COLORS, SEVERITY_ORDER\n"
        "from email_alerts import send_alert_email\n"
        "from geo_map import render_geo_map"
    )
    if "from email_alerts" not in content:
        if OLD1 in content:
            content = content.replace(OLD1, NEW1)
            print("  ✅ Change 1: imports added")
            changes += 1
        else:
            print("  ⚠️  Change 1 MANUAL: add these two lines after the predictor import:")
            print('      from email_alerts import send_alert_email')
            print('      from geo_map import render_geo_map')
    else:
        print("  ✅ Change 1: already present")

    # ── CHANGE 2: Email toggle in sidebar ─────────────────────────
    OLD2 = '    st.caption("CIC-IDS 2018 | 3-Layer Stacked IDS")'
    NEW2 = (
        '    st.caption("CIC-IDS 2018 | 3-Layer Stacked IDS")\n'
        '    st.markdown("---")\n'
        '    st.markdown("### 📧 Email Alerts")\n'
        '    email_alerts_on = st.sidebar.toggle("Enable email alerts", value=False)\n'
    )
    if "email_alerts_on" not in content:
        if OLD2 in content:
            content = content.replace(OLD2, NEW2)
            print("  ✅ Change 2: email toggle added to sidebar")
            changes += 1
        else:
            print("  ⚠️  Change 2 MANUAL: add inside your 'with st.sidebar:' block:")
            print('      st.markdown("---")')
            print('      st.markdown("### 📧 Email Alerts")')
            print('      email_alerts_on = st.sidebar.toggle("Enable email alerts", value=False)')
    else:
        print("  ✅ Change 2: already present")

    # ── CHANGE 3: Email trigger after elapsed = time.time() - t0 ──
    OLD3 = "        elapsed = time.time() - t0\n\n        df_out = df_raw.copy()"
    NEW3 = (
        "        elapsed = time.time() - t0\n\n"
        "        # ── Email alert ───────────────────────────────────────\n"
        "        if 'email_alerts_on' in dir() and email_alerts_on:\n"
        "            with st.spinner('Sending alert email...'):\n"
        "                _ok, _msg = send_alert_email(\n"
        "                    results,\n"
        "                    csv_filename=uploaded.name,\n"
        "                    elapsed=elapsed\n"
        "                )\n"
        "            if _ok:\n"
        "                st.success(_msg)\n"
        "            else:\n"
        "                st.info(_msg)\n\n"
        "        df_out = df_raw.copy()"
    )
    if "send_alert_email" not in content:
        if OLD3 in content:
            content = content.replace(OLD3, NEW3)
            print("  ✅ Change 3: email trigger added after analysis")
            changes += 1
        else:
            print("  ⚠️  Change 3 MANUAL: after 'elapsed = time.time() - t0' add:")
            print('      if email_alerts_on:')
            print('          ok, msg = send_alert_email(results, csv_filename=uploaded.name, elapsed=elapsed)')
            print('          st.success(msg) if ok else st.info(msg)')
    else:
        print("  ✅ Change 3: already present")

    # ── CHANGE 4: Geo map — inject before the Results Table block ─
    OLD4 = "        # ── Results Table ─────────────────────────────────────────"
    NEW4 = (
        "        # ── Geolocation Map ──────────────────────────────────────────\n"
        "        st.markdown('---')\n"
        "        st.markdown('#### 🌍 Global Attack Origin Map')\n"
        "        _mc1, _mc2 = st.columns([4, 1])\n"
        "        with _mc2:\n"
        "            _map_mode = st.radio(\n"
        "                'Map mode',\n"
        "                ['🎭 Demo (presentation)', '🌐 Live (real IPs)'],\n"
        "                key='map_mode_radio'\n"
        "            )\n"
        "        render_geo_map(df_raw, results, use_demo=('Demo' in _map_mode))\n\n"
        "        # ── Results Table ─────────────────────────────────────────"
    )
    if "render_geo_map" not in content:
        if OLD4 in content:
            content = content.replace(OLD4, NEW4)
            print("  ✅ Change 4: geo map block added before results table")
            changes += 1
        else:
            print("  ⚠️  Change 4 MANUAL: before '# ── Results Table' add:")
            print('      st.markdown("---")')
            print('      st.markdown("#### 🌍 Global Attack Origin Map")')
            print('      render_geo_map(df_raw, results, use_demo=True)')
    else:
        print("  ✅ Change 4: already present")

    # ── Write ─────────────────────────────────────────────────────
    if changes > 0:
        write(APP_FILE + ".bak", read(APP_FILE))  # backup
        write(APP_FILE, content)
        print(f"\n✅ app.py patched ({changes} changes). Backup: app.py.bak")
        print("   Now run:  streamlit run app.py")
    else:
        print("\nℹ️  No changes needed — app.py already up to date.")

if __name__ == "__main__":
    patch()
