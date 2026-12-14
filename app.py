"""
app.py - Streamlit UI for the Robust IDS System
Features: Confidence slider, Timeline chart, PDF export,
          Email alerts on CRITICAL attacks, Geo map of attack origins.
Run with: streamlit run app.py
"""

import os
import io
import time
import numpy as np
import pandas as pd
import streamlit as st
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from datetime import datetime

from persistence import load_all_models, models_exist
from predictor import get_severity, SEVERITY_COLORS, SEVERITY_ORDER


# ─────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────

st.set_page_config(
    page_title="Robust IDS — CIC-IDS2018",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.severity-badge {
    display:inline-block;padding:4px 14px;border-radius:12px;
    font-weight:bold;font-size:0.85rem;color:#fff;margin:2px 4px;
}
.badge-CRITICAL{background:#c62828}.badge-HIGH{background:#e65100}
.badge-MEDIUM{background:#f9a825;color:#000}.badge-LOW{background:#1565c0}
.badge-INFO{background:#2e7d32}
.metric-card{background:#1e1e2e;border-radius:10px;
             padding:16px 20px;text-align:center;margin-bottom:10px}
.stDataFrame{font-size:0.85rem}
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────

@st.cache_resource(show_spinner="Loading IDS models…")
def load_models():
    if not models_exist():
        return None, None, None, None, None
    predictor, scaler, le, selector, feature_cols = load_all_models()
    return predictor, scaler, le, selector, feature_cols


def severity_badge(sev):
    return f'<span class="severity-badge badge-{sev}">{sev}</span>'


def preprocess_uploaded(df_raw, scaler, selector, feature_cols):
    df = df_raw.copy()
    df.columns = df.columns.str.strip()
    for col in ['Flow ID','Src IP','Dst IP','Timestamp','Label']:
        if col in df.columns:
            df.drop(col, axis=1, inplace=True)
    df.replace([np.inf,-np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)
    for col in feature_cols:
        if col not in df.columns:
            df[col] = 0.0
    df = df[feature_cols].select_dtypes(include=[np.number])
    X_scaled = scaler.transform(df)
    X_sel    = selector.transform(X_scaled)
    return X_sel, X_scaled


def confidence_bar(conf_pct, is_attack):
    color = "#ef5350" if is_attack else "#4CAF50"
    return (
        f'<div style="background:#333;border-radius:8px;height:26px;width:100%">'
        f'<div style="background:{color};width:{min(conf_pct,100):.1f}%;height:100%;'
        f'border-radius:8px;text-align:center;color:white;font-weight:bold;'
        f'line-height:26px;font-size:0.9rem">{conf_pct:.1f}%</div></div>'
    )


# ─────────────────────────────────────────
# PDF REPORT
# ─────────────────────────────────────────

def generate_pdf_report(df_out, results, elapsed, buf_attack, buf_sev, buf_timeline):
    from matplotlib.backends.backend_pdf import PdfPages
    total      = len(results)
    attacks    = sum(r['is_attack'] for r in results)
    benign     = total - attacks
    sev_counts = pd.Series([r['severity'] for r in results]).value_counts()
    buf = io.BytesIO()
    with PdfPages(buf) as pdf:
        fig, ax = plt.subplots(figsize=(11, 8.5))
        ax.axis('off')
        fig.patch.set_facecolor('#0e1117')
        ax.text(0.5, 0.97, '🛡️  IDS Analysis Report', ha='center', va='top',
                fontsize=22, fontweight='bold', color='white', transform=ax.transAxes)
        ax.text(0.5, 0.91, f'Generated: {datetime.now().strftime("%Y-%m-%d  %H:%M:%S")}   |   '
                            f'{total:,} flows   |   {elapsed:.2f}s',
                ha='center', va='top', fontsize=10, color='#aaa', transform=ax.transAxes)
        for i,(lbl,val,clr) in enumerate([
            ('Total Flows',f'{total:,}','#4CAF50'),
            ('Attacks',f'{attacks:,}','#FF6600'),
            ('Benign',f'{benign:,}','#2196F3'),
            ('Attack %',f'{attacks/total*100:.1f}%','#FF0000')
        ]):
            x = 0.04 + i*0.24
            ax.add_patch(plt.Rectangle((x,0.72),0.20,0.13,transform=ax.transAxes,
                                        facecolor='#1e1e2e',edgecolor=clr,linewidth=2))
            ax.text(x+0.10,0.81,val,ha='center',va='center',fontsize=17,
                    fontweight='bold',color=clr,transform=ax.transAxes)
            ax.text(x+0.10,0.74,lbl,ha='center',va='center',fontsize=9,
                    color='#aaa',transform=ax.transAxes)
        ax.text(0.04,0.69,'Alert Severity Breakdown',fontsize=12,
                fontweight='bold',color='white',transform=ax.transAxes)
        for i,sev in enumerate(SEVERITY_ORDER):
            clr   = SEVERITY_COLORS[sev]
            count = int(sev_counts.get(sev,0))
            x     = 0.04 + i*0.19
            ax.add_patch(plt.Rectangle((x,0.54),0.16,0.12,transform=ax.transAxes,
                                        facecolor='#1e1e2e',edgecolor=clr,linewidth=2))
            ax.text(x+0.08,0.62,str(count),ha='center',va='center',fontsize=15,
                    fontweight='bold',color=clr,transform=ax.transAxes)
            ax.text(x+0.08,0.56,sev,ha='center',va='center',fontsize=8,
                    color='#aaa',transform=ax.transAxes)
        ax.text(0.04,0.50,'Top Attack Types Detected',fontsize=12,
                fontweight='bold',color='white',transform=ax.transAxes)
        ty = 0.46
        for atk,cnt in df_out[df_out['Is_Attack']]['IDS_Label'].value_counts().head(10).items():
            clr = SEVERITY_COLORS.get(get_severity(atk),'#888')
            ax.text(0.06,ty,f'• {atk}',fontsize=9,color='white',transform=ax.transAxes)
            ax.text(0.55,ty,f'{cnt} flows',fontsize=9,color=clr,transform=ax.transAxes)
            ax.text(0.68,ty,f'[{get_severity(atk)}]',fontsize=9,color=clr,
                    fontweight='bold',transform=ax.transAxes)
            ty -= 0.037
        ax.text(0.04,0.03,
                'Architecture: RF+XGBoost+LightGBM+ExtraTrees → Meta-LR + Autoencoder + IsolationForest',
                fontsize=8,color='#555',transform=ax.transAxes)
        pdf.savefig(fig, facecolor='#0e1117')
        plt.close()

        fig2, axes = plt.subplots(1,3,figsize=(16,5.5))
        fig2.patch.set_facecolor('#0e1117')
        fig2.suptitle('Visual Analysis Charts',fontsize=15,fontweight='bold',color='white',y=1.01)
        for axi,(cbuf,title) in enumerate(zip(
            [buf_attack,buf_sev,buf_timeline],
            ['Attack Type Distribution','Severity Breakdown','Attack Timeline']
        )):
            axes[axi].axis('off')
            axes[axi].set_facecolor('#1e1e2e')
            axes[axi].set_title(title,color='white',fontsize=11,pad=6)
            if cbuf is not None:
                cbuf.seek(0)
                axes[axi].imshow(plt.imread(cbuf))
        plt.tight_layout()
        pdf.savefig(fig2, facecolor='#0e1117', bbox_inches='tight')
        plt.close()
    buf.seek(0)
    return buf.read()


# ─────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────

with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/security-shield-green.png", width=64)
    st.title("🛡️ IDS Control Panel")
    st.markdown("---")
    mode = st.radio("Analysis Mode",
                    ["📂 Bulk CSV Upload","🔬 Single Sample","📊 Model Reports"], index=0)
    st.markdown("---")
    st.markdown("**Severity Legend**")
    for sev in SEVERITY_ORDER:
        color = SEVERITY_COLORS[sev]
        st.markdown(
            f'<span style="background:{color};color:{"#000" if sev=="MEDIUM" else "#fff"};'
            f'padding:2px 10px;border-radius:8px;font-size:0.8rem">{sev}</span>',
            unsafe_allow_html=True
        )
    st.markdown("---")
    st.caption("CIC-IDS 2018 | 3-Layer Stacked IDS")


# ─────────────────────────────────────────
# LOAD MODELS
# ─────────────────────────────────────────

predictor, scaler, le, selector, feature_cols = load_models()
if predictor is None:
    st.error("⚠️ Models not found. Run: python train.py --synthetic-csv synthetic_training_data.csv")
    st.stop()


# ═══════════════════════════════════════════════════════════
# MODE 1 — BULK CSV UPLOAD
# ═══════════════════════════════════════════════════════════

if "📂" in mode:
    st.title("🛡️ IDS — Bulk Traffic Analysis")
    st.markdown("Upload a CSV file of network flows to classify and detect attacks.")

    uploaded = st.file_uploader("Upload CSV (CIC-IDS2018 format)", type=["csv"])

    if uploaded:
        with st.spinner("Reading file..."):
            df_raw = pd.read_csv(uploaded)
        st.success(f"Loaded **{len(df_raw):,}** rows × **{df_raw.shape[1]}** columns")

        with st.spinner("Running IDS pipeline..."):
            t0 = time.time()
            X_proc, X_scaled_full = preprocess_uploaded(df_raw, scaler, selector, feature_cols)
            results = predictor.predict_full(X_proc, X_scaled_full)
            elapsed = time.time() - t0

        df_out = df_raw.copy()
        df_out['IDS_Label']    = [r['label']    for r in results]
        df_out['IDS_Severity'] = [r['severity'] for r in results]
        df_out['Is_Attack']    = [r['is_attack'] for r in results]

        total      = len(results)
        attacks    = sum(r['is_attack'] for r in results)
        benign     = total - attacks
        sev_counts = pd.Series([r['severity'] for r in results]).value_counts()

        # ── Summary ──────────────────────────────────────────────
        st.markdown("---")
        st.subheader("📊 Analysis Summary")
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Total Flows",     f"{total:,}")
        c2.metric("🚨 Attacks",      f"{attacks:,}", delta=f"{attacks/total*100:.1f}%")
        c3.metric("✅ Benign",       f"{benign:,}")
        c4.metric("⏱ Analysis Time", f"{elapsed:.2f}s")

        st.markdown("#### Alert Severity Breakdown")
        cols = st.columns(5)
        for i,sev in enumerate(SEVERITY_ORDER):
            count = int(sev_counts.get(sev,0))
            with cols[i]:
                color = SEVERITY_COLORS[sev]
                st.markdown(
                    f'<div class="metric-card" style="border-left:4px solid {color}">'
                    f'<div style="font-size:1.6rem;font-weight:bold;color:{color}">{count}</div>'
                    f'<div style="font-size:0.8rem;color:#aaa">{sev}</div></div>',
                    unsafe_allow_html=True
                )

        # ── EMAIL ALERT ──────────────────────────────────────────
        n_critical = int(sev_counts.get('CRITICAL', 0))
        n_high     = int(sev_counts.get('HIGH', 0))
        if n_critical > 0 or n_high >= 5:
            st.markdown("---")
            st.markdown("#### 📧 Email Alert")
            alert_col1, alert_col2 = st.columns([3,1])
            with alert_col1:
                if n_critical > 0:
                    st.error(f"🔴 **{n_critical} CRITICAL** attacks detected! Send email alert?")
                else:
                    st.warning(f"🟠 **{n_high} HIGH** attacks detected. Send email alert?")
            with alert_col2:
                if st.button("📧 Send Alert Email", use_container_width=True):
                    try:
                        from email_alerts import send_alert_email
                        with st.spinner("Sending email..."):
                            ok, msg = send_alert_email(
                                results,
                                csv_filename=uploaded.name,
                                elapsed=elapsed
                            )
                        if ok:
                            st.success(msg)
                        else:
                            st.warning(msg)
                    except ImportError:
                        st.error("email_alerts.py not found in project folder.")
                    except Exception as e:
                        st.error(f"Email error: {e}")

        # ── CONFIDENCE FILTER ────────────────────────────────────
        st.markdown("---")
        st.markdown("#### 🎚️ Confidence Score Filter")
        st.caption("Drag to show only attacks the model is most confident about.")

        from models import get_binary_probs
        with st.spinner("Computing confidence..."):
            probs_stacked = get_binary_probs(predictor.rf, predictor.xgb,
                                              predictor.lgbm, predictor.et, X_proc)
            conf_arr = predictor.meta_model.predict_proba(
                np.hstack([X_proc, probs_stacked]))[:, 1]

        df_out['Confidence'] = np.round(conf_arr * 100, 1)
        min_conf = st.slider("Minimum Attack Confidence %",
                              min_value=0, max_value=100, value=50, step=5)

        df_out['IDS_Label_F']    = df_out.apply(
            lambda r: r['IDS_Label'] if (r['Is_Attack'] and r['Confidence']>=min_conf) else 'BENIGN', axis=1)
        df_out['IDS_Severity_F'] = df_out.apply(
            lambda r: r['IDS_Severity'] if (r['Is_Attack'] and r['Confidence']>=min_conf) else 'INFO', axis=1)
        df_out['Is_Attack_F']    = df_out.apply(
            lambda r: r['Is_Attack'] and r['Confidence']>=min_conf, axis=1)

        f_attacks = int(df_out['Is_Attack_F'].sum())
        fc1,fc2,fc3 = st.columns(3)
        fc1.metric("Attacks after filter", f"{f_attacks:,}")
        fc2.metric("Filtered out",         f"{attacks-f_attacks:,}")
        fc3.metric("Threshold",            f"{min_conf}%")

        # ── CHARTS ───────────────────────────────────────────────
        st.markdown("---")
        col_a, col_b = st.columns(2)
        buf_attack = buf_sev = buf_timeline = None

        with col_a:
            st.markdown("#### Attack Type Distribution")
            atk_df = df_out[df_out['Is_Attack_F']]
            if not atk_df.empty:
                lc = atk_df['IDS_Label_F'].value_counts().head(12)
                fig, ax = plt.subplots(figsize=(5,4))
                fig.patch.set_facecolor('white')
                lc.plot(kind='barh', ax=ax, color='#ef5350')
                ax.set_xlabel("Count"); ax.set_title("Top Attack Types"); ax.invert_yaxis()
                plt.tight_layout(); st.pyplot(fig)
                buf_attack = io.BytesIO()
                fig.savefig(buf_attack, format='png', dpi=100, bbox_inches='tight')
                plt.close()
            else:
                st.info("No attacks above threshold.")

        with col_b:
            st.markdown("#### Severity Distribution")
            sv = df_out['IDS_Severity_F'].value_counts().reindex(SEVERITY_ORDER).dropna()
            fig, ax = plt.subplots(figsize=(5,4))
            fig.patch.set_facecolor('white')
            sv.plot(kind='bar', ax=ax, color=[SEVERITY_COLORS[s] for s in sv.index])
            ax.set_xlabel("Severity"); ax.set_ylabel("Count")
            ax.set_title("Severity Breakdown"); ax.tick_params(axis='x', rotation=0)
            plt.tight_layout(); st.pyplot(fig)
            buf_sev = io.BytesIO()
            fig.savefig(buf_sev, format='png', dpi=100, bbox_inches='tight')
            plt.close()

        # ── TIMELINE ─────────────────────────────────────────────
        st.markdown("---")
        st.markdown("#### 📈 Attack Timeline")
        ts_col = next((c for c in ['Timestamp','timestamp','Time','time']
                       if c in df_raw.columns), None)
        fig, ax = plt.subplots(figsize=(12,3.5))
        fig.patch.set_facecolor('white')
        win = max(1, len(df_out)//60)
        roll_atk = pd.Series(df_out['Is_Attack_F'].astype(int)).rolling(win,min_periods=1).mean()*100
        roll_ben = 100 - roll_atk
        ax.fill_between(range(len(df_out)), roll_ben, alpha=0.4, color='#4CAF50', label='Benign %')
        ax.fill_between(range(len(df_out)), roll_atk, alpha=0.6, color='#ef5350', label='Attack %')
        ax.plot(roll_atk, color='#c62828', linewidth=1.5)
        ax.set_xlabel("Flow Index"); ax.set_ylabel("Percentage (%)")
        ax.set_title("Rolling Attack Ratio Across All Flows")
        ax.set_ylim(0,110); ax.legend(); ax.set_facecolor('#f8f8f8')
        plt.tight_layout(); st.pyplot(fig)
        buf_timeline = io.BytesIO()
        fig.savefig(buf_timeline, format='png', dpi=100, bbox_inches='tight')
        plt.close()

        # ── GEO MAP ──────────────────────────────────────────────
        st.markdown("---")
        st.markdown("#### 🌍 Global Attack Origin Map")
        try:
            from geo_map import build_attack_map
            import streamlit.components.v1 as components
            map_html = build_attack_map(df_out)
            components.html(map_html, height=530, scrolling=False)
        except ImportError:
            st.info("geo_map.py not found. Place it in your project folder.")
        except Exception as e:
            st.error(f"Map error: {e}")

        # ── RESULTS TABLE ─────────────────────────────────────────
        st.markdown("---")
        st.markdown("#### 📋 Detailed Results")
        extra = [c for c in ['Src IP','Dst IP','Timestamp','Protocol'] if c in df_out.columns]
        show_df = df_out[extra + ['IDS_Label_F','IDS_Severity_F','Is_Attack_F','Confidence']].copy()
        show_df.columns = [c.replace('_F','') for c in show_df.columns]

        def color_sev(val):
            color = SEVERITY_COLORS.get(val,"#888")
            return f'background-color:{color};color:{"#000" if val=="MEDIUM" else "#fff"};font-weight:bold'

        pd.set_option("styler.render.max_elements", show_df.shape[0]*show_df.shape[1])
        try:
            styled = show_df.style.map(color_sev, subset=['IDS_Severity'])
        except AttributeError:
            styled = show_df.style.applymap(color_sev, subset=['IDS_Severity'])
        st.dataframe(styled, use_container_width=True, height=400)

        # ── EXPORT ───────────────────────────────────────────────
        st.markdown("---")
        st.markdown("#### 📄 Export")
        ecol1, ecol2 = st.columns(2)
        with ecol1:
            with st.spinner("Building PDF..."):
                pdf_bytes = generate_pdf_report(
                    df_out, results, elapsed, buf_attack, buf_sev, buf_timeline)
            st.download_button(
                "📄 Download PDF Report", data=pdf_bytes,
                file_name=f"IDS_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                mime="application/pdf", use_container_width=True)
        with ecol2:
            st.download_button(
                "⬇️ Download Results CSV", data=df_out.to_csv(index=False).encode(),
                file_name=f"ids_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv", use_container_width=True)


# ═══════════════════════════════════════════════════════════
# MODE 2 — SINGLE SAMPLE
# ═══════════════════════════════════════════════════════════

elif "🔬" in mode:
    st.title("🔬 Single Sample Prediction")
    tab1, tab2 = st.tabs(["📁 Upload Single Row CSV","✏️ Paste Feature Values"])

    with tab1:
        single_file = st.file_uploader("Upload a single-row CSV", type=["csv"], key="single")
        if single_file:
            df_single = pd.read_csv(single_file)
            st.write("Preview:", df_single.head(1))
            if st.button("🔍 Analyse", key="btn_single"):
                with st.spinner("Analysing..."):
                    X_proc, X_scaled_s = preprocess_uploaded(
                        df_single.head(1), scaler, selector, feature_cols)
                    result = predictor.predict_single(X_proc[0], X_scaled_s[0])
                sev = result['severity']
                st.markdown("---")
                st.markdown(f"### Result: {severity_badge(sev)}", unsafe_allow_html=True)
                c1,c2,c3,c4 = st.columns(4)
                c1.metric("Label",      result['label'])
                c2.metric("Severity",   result['severity'])
                c3.metric("Confidence", f"{result['confidence']*100:.1f}%")
                c4.metric("Anomaly",    "⚠️ Yes" if result['anomaly_detected'] else "✅ No")
                st.markdown("**Confidence Score**")
                st.markdown(confidence_bar(result['confidence']*100, result['is_attack']),
                            unsafe_allow_html=True)
                st.markdown("")
                if result['is_attack']:
                    st.error(f"🚨 **ATTACK DETECTED**: {result['label']} | Severity: {sev}")
                else:
                    st.success("✅ Traffic classified as **BENIGN**")

    with tab2:
        st.info("Enter comma-separated feature values matching the training feature order.")
        raw_input = st.text_area("Feature values (comma-separated)",
                                  placeholder="0.0, 1.2, 0.5, 200, 3, ...")
        if st.button("🔍 Analyse", key="btn_paste"):
            try:
                vals  = [float(v.strip()) for v in raw_input.split(",")]
                x_arr = np.array(vals)
                if len(x_arr) != len(feature_cols):
                    st.warning(f"Expected {len(feature_cols)} features, got {len(x_arr)}. Adjusting.")
                    x_arr = np.pad(x_arr,(0,max(0,len(feature_cols)-len(x_arr))))[:len(feature_cols)]
                x_scaled  = scaler.transform(x_arr.reshape(1,-1))
                x_sel_arr = selector.transform(x_scaled)[0]
                result    = predictor.predict_single(x_sel_arr, x_scaled[0])
                sev = result['severity']
                st.markdown("---")
                st.markdown(f"### Result: {severity_badge(sev)}", unsafe_allow_html=True)
                c1,c2,c3,c4 = st.columns(4)
                c1.metric("Label",      result['label'])
                c2.metric("Severity",   result['severity'])
                c3.metric("Confidence", f"{result['confidence']*100:.1f}%")
                c4.metric("Anomaly",    "⚠️ Yes" if result['anomaly_detected'] else "✅ No")
                st.markdown("**Confidence Score**")
                st.markdown(confidence_bar(result['confidence']*100, result['is_attack']),
                            unsafe_allow_html=True)
            except Exception as e:
                st.error(f"Error: {e}")


# ═══════════════════════════════════════════════════════════
# MODE 3 — MODEL REPORTS
# ═══════════════════════════════════════════════════════════

elif "📊" in mode:
    st.title("📊 Model Evaluation Reports")

    report_dir = "reports"
    for title, fname in [
        ("ROC Curve (Binary)",        "roc_binary.png"),
        ("Confusion Matrix (Attack)", "confusion_attack.png"),
        ("SHAP Feature Importance",   "shap_summary.png"),
    ]:
        path = os.path.join(report_dir, fname)
        if os.path.exists(path):
            st.subheader(title)
            st.image(path, use_column_width=True)
        else:
            st.info(f"'{fname}' not found. Run training to generate.")

    st.markdown("---")
    st.markdown("### 🏗️ Model Architecture")
    st.dataframe(pd.DataFrame({
        "Layer":   ["Layer 1 — Base Ensemble","Layer 2 — Meta Classifier",
                    "Layer 3 — Anomaly Detection","Attack Classifier"],
        "Models":  ["RF + XGBoost + LightGBM + ExtraTrees",
                    "Logistic Regression (stacked probabilities)",
                    "Autoencoder + Isolation Forest",
                    "RF + XGB + LGBM + ET → Meta LR"],
        "Purpose": ["Binary attack detection (ensemble voting)",
                    "Final binary decision with optimal threshold",
                    "Zero-day / unknown attack detection",
                    "Multi-class attack type identification"]
    }), use_container_width=True)

    st.markdown("---")
    st.markdown("### Severity → Attack Type Mapping")
    from predictor import SEVERITY_MAP
    sev_table = pd.DataFrame([
        {"Attack Type":k,"Severity":v}
        for k,v in SEVERITY_MAP.items() if v != "INFO"
    ]).sort_values("Severity")
    st.dataframe(sev_table, use_container_width=True)
