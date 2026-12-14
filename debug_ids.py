"""
debug_ids.py — Run this FIRST to diagnose why everything shows BENIGN.

Usage:
    python debug_ids.py
    python debug_ids.py --csv "path/to/your_traffic.csv"

It checks:
  1. Saved threshold value
  2. Feature alignment (are feature values non-zero after preprocessing?)
  3. Raw meta-model probabilities on your data
  4. Whether your CSV has Label column with known attacks
"""

import argparse
import pickle
import numpy as np
import pandas as pd
import os
import sys

MODEL_DIR = "saved_models"


def load_meta():
    with open(os.path.join(MODEL_DIR, "meta.pkl"), "rb") as f:
        return pickle.load(f)

def load_pkl(fname):
    with open(os.path.join(MODEL_DIR, fname), "rb") as f:
        return pickle.load(f)


def check_threshold(meta):
    thresh = meta["final_threshold"]
    low    = thresh / 2
    print(f"\n{'='*60}")
    print(f"[CHECK 1] Threshold values")
    print(f"  final_threshold : {thresh:.6f}")
    print(f"  low_threshold   : {low:.6f}")

    if thresh > 0.90:
        print(f"  ⚠️  PROBLEM: threshold={thresh:.4f} is VERY HIGH.")
        print(f"     Almost nothing will exceed this → all predictions = BENIGN.")
        print(f"     FIX: Run  python patch_ids.py --threshold 0.5")
    elif thresh < 0.05:
        print(f"  ⚠️  PROBLEM: threshold={thresh:.4f} is VERY LOW.")
        print(f"     low_threshold={low:.4f} means borderline zone is tiny.")
        print(f"     Anomaly detectors decide everything → likely all BENIGN.")
        print(f"     FIX: Run  python patch_ids.py --threshold 0.3")
    else:
        print(f"  ✅ Threshold looks reasonable ({thresh:.4f}).")

    return thresh


def check_feature_alignment(meta, csv_path):
    scaler       = load_pkl("scaler.pkl")
    selector     = load_pkl("selector.pkl")
    feature_cols = meta["feature_cols"]

    print(f"\n{'='*60}")
    print(f"[CHECK 2] Feature alignment")
    print(f"  Training feature_cols count: {len(feature_cols)}")

    if csv_path is None:
        print("  (No CSV provided — skipping alignment check)")
        print("  Pass --csv path/to/your_traffic.csv to enable this check.")
        return None, None

    df = pd.read_csv(csv_path, nrows=50)
    df.columns = df.columns.str.strip()

    for col in ['Flow ID', 'Src IP', 'Dst IP', 'Timestamp', 'Label']:
        if col in df.columns:
            df.drop(col, axis=1, inplace=True)

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # Count how many training features are present in the CSV
    present = [c for c in feature_cols if c in df.columns]
    missing = [c for c in feature_cols if c not in df.columns]
    extra   = [c for c in df.columns if c not in feature_cols]

    print(f"  CSV columns           : {df.shape[1]}")
    print(f"  Matched to feature_cols: {len(present)} / {len(feature_cols)}")
    print(f"  Missing from CSV      : {len(missing)}")
    print(f"  Extra in CSV (ignored): {len(extra)}")

    if len(missing) > len(feature_cols) * 0.5:
        print(f"\n  ⚠️  MAJOR PROBLEM: over 50% of training features are MISSING from your CSV.")
        print(f"     Preprocessing fills these with 0 → scaled features ≈ 0 → all BENIGN.")
        print(f"     First 10 missing: {missing[:10]}")
        print(f"     Your CSV probably uses different column names than training data.")
        print(f"     Check column name formatting (spaces, capitalisation).")
    elif len(missing) > 0:
        print(f"\n  ⚠️  Minor: {len(missing)} features missing (filled with 0). Likely OK.")
        print(f"     Missing: {missing[:5]}")
    else:
        print(f"  ✅ All training features found in CSV.")

    # Add missing cols as 0, align order
    for col in feature_cols:
        if col not in df.columns:
            df[col] = 0.0
    df = df[feature_cols].select_dtypes(include=[np.number])

    X_scaled = scaler.transform(df)
    X_sel    = selector.transform(X_scaled)

    mean_val = np.abs(X_sel).mean()
    print(f"\n  Mean |value| after scaling+selection: {mean_val:.6f}")
    if mean_val < 0.01:
        print(f"  ⚠️  CRITICAL: mean ≈ 0 — all features are essentially zero.")
        print(f"     This explains 100% BENIGN predictions.")
        print(f"     Root cause: column name mismatch at preprocessing.")
    else:
        print(f"  ✅ Feature values are non-zero — alignment looks OK.")

    return X_sel, X_scaled


def check_model_probs(meta, X_sel, X_scaled):
    if X_sel is None:
        print(f"\n{'='*60}")
        print("[CHECK 3] Skipped (no CSV provided)")
        return

    import tensorflow as tf
    from models import get_binary_probs

    rf         = load_pkl("rf.pkl")
    xgb        = load_pkl("xgb.pkl")
    lgbm       = load_pkl("lgbm.pkl")
    et         = load_pkl("et.pkl")
    meta_model = load_pkl("meta_model.pkl")
    thresh     = meta["final_threshold"]

    print(f"\n{'='*60}")
    print("[CHECK 3] Raw meta-model attack probabilities")

    probs_stacked = get_binary_probs(rf, xgb, lgbm, et, X_sel)
    meta_X        = np.hstack([X_sel, probs_stacked])
    attack_probs  = meta_model.predict_proba(meta_X)[:, 1]

    print(f"  Samples analysed : {len(attack_probs)}")
    print(f"  Min  prob        : {attack_probs.min():.6f}")
    print(f"  Max  prob        : {attack_probs.max():.6f}")
    print(f"  Mean prob        : {attack_probs.mean():.6f}")
    print(f"  Threshold used   : {thresh:.6f}")
    predicted_attacks = (attack_probs > thresh).sum()
    print(f"  Rows above threshold (attacks): {predicted_attacks} / {len(attack_probs)}")

    if attack_probs.max() < 0.3:
        print(f"\n  ⚠️  PROBLEM: Max probability is only {attack_probs.max():.4f}.")
        print(f"     Model is not confident about any attack. Likely causes:")
        print(f"     a) 5% sample was too small/unrepresentative for training.")
        print(f"     b) Feature distribution in this CSV differs from training data.")
        print(f"     SOLUTION: Retrain with --sample-frac 0.2 or higher.")
    elif predicted_attacks == 0:
        print(f"\n  ⚠️  PROBLEM: Max prob={attack_probs.max():.4f} but none exceed threshold={thresh:.4f}.")
        print(f"     FIX: Lower threshold with  python patch_ids.py --threshold 0.35")
    else:
        print(f"  ✅ {predicted_attacks} rows classified as attacks at threshold={thresh:.4f}")


def check_csv_labels(csv_path):
    if csv_path is None:
        return
    print(f"\n{'='*60}")
    print("[CHECK 4] Label distribution in your CSV")

    df = pd.read_csv(csv_path, nrows=5000)
    df.columns = df.columns.str.strip()

    if 'Label' not in df.columns:
        print("  No 'Label' column found — cannot check ground truth.")
        return

    counts = df['Label'].value_counts()
    print(f"  Label distribution (up to 5000 rows):")
    for label, cnt in counts.items():
        pct = cnt / len(df) * 100
        print(f"    {label:<40} {cnt:>6}  ({pct:.1f}%)")

    benign_pct = counts.get('Benign', counts.get('BENIGN', counts.get('benign', 0))) / len(df) * 100
    if benign_pct > 95:
        print(f"\n  ⚠️  Your CSV is {benign_pct:.1f}% Benign — correct output IS mostly BENIGN.")
        print(f"     Try a CSV file that contains known attack rows.")
    else:
        print(f"\n  ✅ CSV contains non-benign labels. Model should detect attacks.")


def main():
    parser = argparse.ArgumentParser(description="Diagnose IDS BENIGN-only issue")
    parser.add_argument("--csv", default=None, help="Path to a CSV to test preprocessing on")
    args = parser.parse_args()

    print("\n🔍 IDS Diagnostic Tool")
    print("="*60)

    if not os.path.exists(os.path.join(MODEL_DIR, "meta.pkl")):
        print(f"ERROR: {MODEL_DIR}/meta.pkl not found. Run python train.py first.")
        sys.exit(1)

    meta   = load_meta()
    thresh = check_threshold(meta)

    X_sel, X_scaled = check_feature_alignment(meta, args.csv)
    check_model_probs(meta, X_sel, X_scaled)
    check_csv_labels(args.csv)

    print(f"\n{'='*60}")
    print("Diagnosis complete. Check warnings (⚠️) above for the fix to apply.")
    print("Run  python patch_ids.py --help  for available fixes.\n")


if __name__ == "__main__":
    main()
