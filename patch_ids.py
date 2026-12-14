"""
patch_ids.py — Apply fixes to saved models WITHOUT retraining.

Usage:
    python patch_ids.py --threshold 0.5          # Fix overly high/low threshold
    python patch_ids.py --fix-columns            # Fix column name mismatch
    python patch_ids.py --threshold 0.5 --fix-columns   # Both fixes at once

After patching, restart  streamlit run app.py
"""

import argparse
import pickle
import os
import sys

MODEL_DIR = "saved_models"


def load_pkl(fname):
    path = os.path.join(MODEL_DIR, fname)
    with open(path, "rb") as f:
        return pickle.load(f)

def save_pkl(fname, obj):
    path = os.path.join(MODEL_DIR, fname)
    with open(path, "wb") as f:
        pickle.dump(obj, f)
    print(f"  ✅ Saved {fname}")


# ── Fix A: override threshold ─────────────────────────────────────────────────

def patch_threshold(new_thresh):
    print(f"\n[Fix A] Patching threshold → {new_thresh}")
    meta = load_pkl("meta.pkl")
    old  = meta["final_threshold"]
    meta["final_threshold"] = float(new_thresh)
    save_pkl("meta.pkl", meta)
    print(f"  old threshold: {old:.6f}")
    print(f"  new threshold: {new_thresh:.6f}")
    print(f"  ℹ️  Restart  streamlit run app.py  to apply.")


# ── Fix B: strip column name spaces from feature_cols ────────────────────────

def patch_columns():
    """
    CIC-IDS2018 CSVs often have leading/trailing spaces in column names.
    The scaler was trained on stripped names; if the uploaded CSV also strips
    names, they should match. But if the saved feature_cols in meta.pkl
    somehow retained spaces, every column lookup fails → all zeros.
    This fix strips spaces from the saved feature_cols list.
    """
    print(f"\n[Fix B] Stripping whitespace from saved feature_cols")
    meta     = load_pkl("meta.pkl")
    old_cols = meta["feature_cols"]
    new_cols = [c.strip() for c in old_cols]

    changed = sum(1 for o, n in zip(old_cols, new_cols) if o != n)
    meta["feature_cols"] = new_cols
    save_pkl("meta.pkl", meta)
    print(f"  Fixed {changed} column names that had extra whitespace.")

    # Also patch the scaler feature names if present
    scaler = load_pkl("scaler.pkl")
    if hasattr(scaler, 'feature_names_in_'):
        import numpy as np
        scaler.feature_names_in_ = np.array([c.strip() for c in scaler.feature_names_in_])
        save_pkl("scaler.pkl", scaler)
        print(f"  Also stripped scaler.feature_names_in_")


# ── Fix C: lower threshold by inspecting probs on a sample CSV ───────────────

def auto_tune_threshold(csv_path):
    """
    Run the binary pipeline on the provided CSV and find a threshold
    that would flag at least some rows as attacks (if the data has attacks).
    """
    import numpy as np
    import pandas as pd
    from models import get_binary_probs

    print(f"\n[Fix C] Auto-tuning threshold using: {csv_path}")

    meta         = load_pkl("meta.pkl")
    scaler       = load_pkl("scaler.pkl")
    selector     = load_pkl("selector.pkl")
    feature_cols = meta["feature_cols"]
    rf           = load_pkl("rf.pkl")
    xgb          = load_pkl("xgb.pkl")
    lgbm         = load_pkl("lgbm.pkl")
    et           = load_pkl("et.pkl")
    meta_model   = load_pkl("meta_model.pkl")

    df = pd.read_csv(csv_path)
    df.columns = df.columns.str.strip()

    has_labels = 'Label' in df.columns
    if has_labels:
        true_labels = df['Label'].str.strip().str.lower()
        y_true = (true_labels != 'benign').astype(int)
        df.drop('Label', axis=1, inplace=True)

    for col in ['Flow ID', 'Src IP', 'Dst IP', 'Timestamp']:
        if col in df.columns:
            df.drop(col, axis=1, inplace=True)

    df.replace([float('inf'), float('-inf')], float('nan'), inplace=True)
    df.fillna(0, inplace=True)

    for col in feature_cols:
        if col not in df.columns:
            df[col] = 0.0
    df = df[feature_cols].select_dtypes(include=['number'])

    X_scaled = scaler.transform(df)
    X_sel    = selector.transform(X_scaled)

    probs_stacked = get_binary_probs(rf, xgb, lgbm, et, X_sel)
    meta_X        = np.hstack([X_sel, probs_stacked])
    attack_probs  = meta_model.predict_proba(meta_X)[:, 1]

    print(f"  Prob stats: min={attack_probs.min():.4f}  max={attack_probs.max():.4f}  mean={attack_probs.mean():.4f}")

    if has_labels and y_true.sum() > 0:
        # Find F1-optimal threshold
        from sklearn.metrics import f1_score
        best_t, best_f1 = 0.5, 0.0
        for t in np.linspace(0.01, 0.99, 200):
            preds = (attack_probs > t).astype(int)
            f1 = f1_score(y_true, preds, zero_division=0)
            if f1 > best_f1:
                best_f1 = f1
                best_t  = t
        print(f"  Optimal threshold (F1={best_f1:.4f}): {best_t:.4f}")
        patch_threshold(best_t)
    else:
        # No labels — use 95th percentile of probs as threshold
        # so top 5% of traffic gets flagged
        pct95 = float(np.percentile(attack_probs, 95))
        print(f"  No labels available — setting threshold = 95th percentile = {pct95:.4f}")
        print(f"  This flags the top 5% of suspicious traffic.")
        patch_threshold(pct95)


# ── Fix D: fix selector feature count mismatch ───────────────────────────────

def print_model_dimensions():
    import pickle
    print(f"\n[Info] Model feature dimensions")
    for fname, label in [
        ("rf.pkl",         "Binary RF"),
        ("rf_attack.pkl",  "Attack RF"),
        ("selector.pkl",   "Selector"),
        ("scaler.pkl",     "Scaler"),
    ]:
        obj = load_pkl(fname)
        if hasattr(obj, 'n_features_in_'):
            print(f"  {label:<18} n_features_in_ = {obj.n_features_in_}")
        elif hasattr(obj, 'n_features_'):
            print(f"  {label:<18} n_features_     = {obj.n_features_}")
        elif hasattr(obj, 'n_features_in'):
            print(f"  {label:<18} n_features_in   = {obj.n_features_in}")

    meta = load_pkl("meta.pkl")
    print(f"  {'feature_cols':<18} len            = {len(meta['feature_cols'])}")
    print(f"  {'final_threshold':<18}              = {meta['final_threshold']:.6f}")
    print(f"  {'ae_threshold':<18}                = {meta['ae_threshold']:.6f}")
    print(f"  {'attack_classes':<18} count         = {len(meta['attack_class_names'])}")
    print(f"  Attack classes: {meta['attack_class_names']}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Patch IDS models to fix BENIGN-only issue")
    parser.add_argument("--threshold",    type=float, default=None,
                        help="Override the final_threshold (e.g. 0.5)")
    parser.add_argument("--fix-columns",  action="store_true",
                        help="Strip whitespace from saved feature_cols")
    parser.add_argument("--auto-tune",    default=None, metavar="CSV_PATH",
                        help="Auto-find best threshold using a labeled CSV")
    parser.add_argument("--info",         action="store_true",
                        help="Print model dimensions and meta info")
    args = parser.parse_args()

    if not os.path.exists(os.path.join(MODEL_DIR, "meta.pkl")):
        print(f"ERROR: {MODEL_DIR}/meta.pkl not found.")
        sys.exit(1)

    if args.info:
        print_model_dimensions()

    if args.fix_columns:
        patch_columns()

    if args.threshold is not None:
        patch_threshold(args.threshold)

    if args.auto_tune:
        auto_tune_threshold(args.auto_tune)

    if not any([args.threshold, args.fix_columns, args.auto_tune, args.info]):
        print("No fix selected. Options:")
        print("  python patch_ids.py --info")
        print("  python patch_ids.py --threshold 0.5")
        print("  python patch_ids.py --fix-columns")
        print("  python patch_ids.py --auto-tune path/to/traffic.csv")
        print("  python debug_ids.py --csv path/to/traffic.csv    ← run this first")


if __name__ == "__main__":
    main()
