"""
evaluate.py - Model evaluation, metrics, and SHAP explainability
"""

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib
matplotlib.use('Agg')   # non-interactive backend — safe for server use

from sklearn.metrics import (
    classification_report, accuracy_score,
    confusion_matrix, ConfusionMatrixDisplay,
    roc_auc_score
)
from sklearn.preprocessing import label_binarize


# =========================================
# BINARY EVALUATION
# =========================================

def evaluate_binary(predictor, X_test, y_test, save_dir="reports"):
    """Run all binary classification evaluations and save plots."""
    import os
    os.makedirs(save_dir, exist_ok=True)

    print("\n========== BINARY IDS EVALUATION ==========\n")

    for name, preds in [
        ("Layer 1",                    predictor.predict_layer1(X_test)),
        ("Layer 2",                    predictor.predict_layer2(X_test)),
        ("Layer 3 (Anomaly)",          predictor.predict_layer3(X_test)),
        ("Full Pipeline (L1+L2+L3)",   predictor.predict_binary(X_test)),
    ]:
        print(f"\n=== {name} ===")
        print(classification_report(y_test, preds))
        print("Accuracy:", accuracy_score(y_test, preds))

    # ROC curve for full pipeline
    from models import get_binary_probs
    meta_X_test = np.hstack([X_test, get_binary_probs(
        predictor.rf, predictor.xgb, predictor.lgbm, predictor.et, X_test
    )])
    y_scores = predictor.meta_model.predict_proba(meta_X_test)[:, 1]

    from sklearn.metrics import roc_curve, auc
    fpr, tpr, _ = roc_curve(y_test, y_scores)
    roc_auc = auc(fpr, tpr)

    plt.figure(figsize=(7, 5))
    plt.plot(fpr, tpr, label=f"AUC = {roc_auc:.4f}", color='steelblue')
    plt.plot([0, 1], [0, 1], linestyle='--', color='gray')
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("ROC Curve — Binary IDS (Layer 2)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(save_dir, "roc_binary.png"), dpi=150)
    plt.close()
    print(f"\n✅ ROC curve saved → {save_dir}/roc_binary.png")


# =========================================
# ATTACK EVALUATION
# =========================================

def evaluate_attack(predictor, X_attack_test, y_attack_test, save_dir="reports"):
    """Run multi-class attack type evaluation and save plots."""
    import os
    os.makedirs(save_dir, exist_ok=True)

    from models import get_attack_probs

    attack_meta_X_test = np.hstack([
        X_attack_test,
        get_attack_probs(
            predictor.rf_attack, predictor.xgb_attack,
            predictor.lgbm_attack, predictor.et_attack,
            X_attack_test
        )
    ])

    attack_preds = predictor.attack_meta_model.predict(attack_meta_X_test)
    ATTACK_CLASS_NAMES = predictor.attack_class_names

    print("\n========== ATTACK CLASSIFICATION EVALUATION ==========\n")
    print("🎯 Accuracy:", accuracy_score(y_attack_test, attack_preds))
    print("\n📊 Classification Report:\n")
    print(classification_report(
        y_attack_test, attack_preds,
        target_names=ATTACK_CLASS_NAMES
    ))

    # Confusion matrix
    cm = confusion_matrix(y_attack_test, attack_preds)
    disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=ATTACK_CLASS_NAMES)
    fig, ax = plt.subplots(figsize=(12, 10))
    disp.plot(ax=ax, xticks_rotation=45, colorbar=False)
    plt.title("Confusion Matrix — Attack Type Classifier")
    plt.tight_layout()
    plt.savefig(os.path.join(save_dir, "confusion_attack.png"), dpi=150)
    plt.close()
    print(f"✅ Confusion matrix saved → {save_dir}/confusion_attack.png")

    # Multi-class AUC
    attack_probs_test = predictor.attack_meta_model.predict_proba(attack_meta_X_test)
    y_test_bin = label_binarize(y_attack_test, classes=np.arange(len(ATTACK_CLASS_NAMES)))
    try:
        auc_score = roc_auc_score(y_test_bin, attack_probs_test, average='macro', multi_class='ovr')
        print(f"\n📈 Macro AUC Score: {auc_score:.4f}")
    except Exception as e:
        print(f"  (AUC calculation skipped: {e})")


# =========================================
# SHAP EXPLAINABILITY
# =========================================

def explain_with_shap(predictor, X_attack_test, y_attack_test,
                      num_samples=10, save_dir="reports"):
    """
    Run SHAP explanations using the attack RF model.
    Prints top 5 contributing features per sample.
    """
    import os
    try:
        import shap
    except ImportError:
        print("SHAP not installed. Run: pip install shap")
        return

    os.makedirs(save_dir, exist_ok=True)

    ATTACK_CLASS_NAMES = predictor.attack_class_names

    explainer = shap.TreeExplainer(predictor.rf_attack)

    X_explain = X_attack_test.copy()
    if hasattr(X_attack_test, 'columns'):
        # Pick one sample per true class
        selected_indices = []
        seen = set()
        for i in range(len(y_attack_test)):
            cls = y_attack_test.iloc[i]
            if cls not in seen:
                selected_indices.append(i)
                seen.add(cls)
            if len(seen) == len(ATTACK_CLASS_NAMES):
                break

        selected_indices = selected_indices[:num_samples]
        X_small = X_explain.iloc[selected_indices].reset_index(drop=True)
        y_true_small = y_attack_test.iloc[selected_indices].reset_index(drop=True)
    else:
        X_small = X_explain[:num_samples]
        y_true_small = y_attack_test[:num_samples]

    y_pred_small = predictor.rf_attack.predict(X_small)
    shap_values = explainer.shap_values(X_small)

    print("\n🔍 SHAP — ONE SAMPLE PER CLASS:\n")

    for i in range(len(X_small)):
        class_id   = y_pred_small[i]
        class_name = ATTACK_CLASS_NAMES[class_id]
        actual     = ATTACK_CLASS_NAMES[y_true_small.iloc[i] if hasattr(y_true_small, 'iloc') else y_true_small[i]]

        print("=" * 70)
        print(f"🎯 Class: {class_name}")
        print(f"Actual   : {actual}")
        print(f"Predicted: {class_name}")

        sv = shap_values
        if isinstance(sv, list):
            shap_vals = sv[class_id][i]
        else:
            sv = np.array(sv)
            if sv.ndim == 3:
                if sv.shape[0] == len(X_small):
                    if sv.shape[2] == len(ATTACK_CLASS_NAMES):
                        shap_vals = sv[i, :, class_id]
                    else:
                        shap_vals = sv[i, class_id, :]
                else:
                    shap_vals = sv[class_id, i, :]
            else:
                shap_vals = sv[i]

        feature_vals = X_small.iloc[i] if hasattr(X_small, 'iloc') else X_small[i]
        feature_names = X_small.columns.tolist() if hasattr(X_small, 'columns') else [f"f{j}" for j in range(X_small.shape[1])]

        top_idx = np.argsort(np.abs(shap_vals))[-5:][::-1]

        print("\nTop 5 contributing features:")
        for f in top_idx:
            direction = "↑ increases attack likelihood" if shap_vals[f] > 0 else "↓ reduces attack likelihood"
            val = feature_vals.iloc[f] if hasattr(feature_vals, 'iloc') else feature_vals[f]
            print(f"  • {feature_names[f]} = {val:.2f}  →  {direction}  ({shap_vals[f]:.4f})")

        print("=" * 70)

    # SHAP summary plot
    try:
        if isinstance(shap_values, list):
            # Multi-class: plot class 1 (first attack class)
            sv_plot = shap_values[1] if len(shap_values) > 1 else shap_values[0]
        else:
            sv_arr = np.array(shap_values)
            sv_plot = sv_arr[:, :, 1] if sv_arr.ndim == 3 else sv_arr

        shap.summary_plot(sv_plot, X_small, show=False, max_display=15)
        plt.tight_layout()
        plt.savefig(os.path.join(save_dir, "shap_summary.png"), dpi=150, bbox_inches='tight')
        plt.close()
        print(f"\n✅ SHAP summary plot saved → {save_dir}/shap_summary.png")
    except Exception as e:
        print(f"  (SHAP plot skipped: {e})")
