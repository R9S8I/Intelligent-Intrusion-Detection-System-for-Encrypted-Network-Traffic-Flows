"""
models.py - Trains all IDS layers: ensemble base models, meta model, and anomaly detectors
Compatible with scikit-learn >= 1.2.0 (including 1.8.0)
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve, auc, f1_score
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
import tensorflow as tf
from tensorflow.keras.models import Model
from tensorflow.keras.layers import Input, Dense, BatchNormalization


# =========================================
# HELPERS
# =========================================

def _to_df(X):
    """Convert numpy array to DataFrame with consistent column names for LGBM."""
    cols = [f"f{i}" for i in range(X.shape[1])]
    return pd.DataFrame(X, columns=cols)


# =========================================
# LAYER 1 — BINARY BASE MODELS
# =========================================

def train_binary_base_models(X_train, y_train):
    """Train 4 base classifiers for binary IDS."""
    X_df = _to_df(X_train)

    print("  Training RF...")
    rf = RandomForestClassifier(n_estimators=150, n_jobs=-1, random_state=42)
    rf.fit(X_df, y_train)

    print("  Training XGB...")
    xgb = XGBClassifier(n_estimators=150, eval_metric='logloss', random_state=42)
    xgb.fit(X_df, y_train)

    print("  Training LGBM...")
    lgbm = LGBMClassifier(n_estimators=150, random_state=42, verbose=-1)
    lgbm.fit(X_df, y_train)

    print("  Training ExtraTrees...")
    et = ExtraTreesClassifier(n_estimators=150, n_jobs=-1, random_state=42)
    et.fit(X_df, y_train)

    return rf, xgb, lgbm, et


def get_binary_probs(rf, xgb, lgbm, et, X):
    """Stack probability outputs from all 4 binary base models."""
    X_df = _to_df(X)
    return np.hstack([
        rf.predict_proba(X_df),
        xgb.predict_proba(X_df),
        lgbm.predict_proba(X_df),
        et.predict_proba(X_df)
    ])


# =========================================
# LAYER 2 — BINARY META MODEL
# =========================================

def train_binary_meta_model(rf, xgb, lgbm, et, X_train, y_train):
    """Train logistic regression meta-model on stacked base model outputs."""
    print("  Building meta features...")
    meta_X = np.hstack([X_train, get_binary_probs(rf, xgb, lgbm, et, X_train)])

    print("  Training meta model...")
    # solver='saga' is fully compatible with sklearn 1.8.0, no deprecated params
    meta_model = LogisticRegression(
        max_iter=1000,
        solver='saga',
        n_jobs=-1,
        random_state=42
    )
    meta_model.fit(meta_X, y_train)
    return meta_model


def tune_threshold(rf, xgb, lgbm, et, meta_model, X_test, y_test):
    """Find optimal decision threshold by maximizing F1 score."""
    meta_X_test = np.hstack([X_test, get_binary_probs(rf, xgb, lgbm, et, X_test)])
    y_scores = meta_model.predict_proba(meta_X_test)[:, 1]

    fpr, tpr, thresholds = roc_curve(y_test, y_scores)
    roc_auc_score = auc(fpr, tpr)

    best_thresh = 0.5
    best_f1 = 0
    for t in thresholds:
        preds = (y_scores > t).astype(int)
        f1 = f1_score(y_test, preds, zero_division=0)
        if f1 > best_f1:
            best_f1 = f1
            best_thresh = t

    print(f"  Best threshold: {best_thresh:.4f} | Best F1: {best_f1:.4f}")
    print(f"  AUC Score: {roc_auc_score:.4f}")
    return best_thresh, roc_auc_score


# =========================================
# ATTACK BASE MODELS
# =========================================

def train_attack_base_models(X_attack_train, y_attack_train, num_classes):
    """Train 4 attack-type classifiers."""
    print("  Training RF (attack)...")
    rf_attack = RandomForestClassifier(
        n_estimators=150, n_jobs=-1, class_weight='balanced', random_state=42
    )
    rf_attack.fit(X_attack_train, y_attack_train)

    print("  Training XGB (attack)...")
    xgb_attack = XGBClassifier(
        n_estimators=150, eval_metric='mlogloss', random_state=42
    )
    xgb_attack.fit(X_attack_train, y_attack_train)

    print("  Training LGBM (attack)...")
    lgbm_attack = LGBMClassifier(
        n_estimators=150, class_weight='balanced', random_state=42, verbose=-1
    )
    lgbm_attack.fit(X_attack_train, y_attack_train)

    print("  Training ExtraTrees (attack)...")
    et_attack = ExtraTreesClassifier(n_estimators=150, n_jobs=-1, random_state=42)
    et_attack.fit(X_attack_train, y_attack_train)

    return rf_attack, xgb_attack, lgbm_attack, et_attack


def get_attack_probs(rf_attack, xgb_attack, lgbm_attack, et_attack, X):
    """Stack probability outputs from all 4 attack base models."""
    return np.hstack([
        rf_attack.predict_proba(X),
        xgb_attack.predict_proba(X),
        lgbm_attack.predict_proba(X),
        et_attack.predict_proba(X)
    ])


def train_attack_meta_model(rf_attack, xgb_attack, lgbm_attack, et_attack,
                             X_attack_train, y_attack_train):
    """Train logistic regression meta-model for attack type classification."""
    print("  Building attack meta features...")
    attack_meta_X = np.hstack([
        X_attack_train,
        get_attack_probs(rf_attack, xgb_attack, lgbm_attack, et_attack, X_attack_train)
    ])

    print("  Training attack meta model...")
    attack_meta_model = LogisticRegression(
        max_iter=1000,
        solver='saga',
        n_jobs=-1,
        random_state=42
    )
    attack_meta_model.fit(attack_meta_X, y_attack_train)
    return attack_meta_model


# =========================================
# LAYER 3 — AUTOENCODER
# =========================================

def train_autoencoder(X_train, y_train, epochs=15, batch_size=256):
    """Train a dense autoencoder on BENIGN traffic only."""
    X_benign = X_train[y_train == 0]
    input_dim = X_train.shape[1]

    input_layer = Input(shape=(input_dim,))
    x = Dense(128, activation='relu')(input_layer)
    x = BatchNormalization()(x)
    x = Dense(64, activation='relu')(x)
    x = Dense(32, activation='relu')(x)
    encoded = Dense(16, activation='relu')(x)
    x = Dense(32, activation='relu')(encoded)
    x = Dense(64, activation='relu')(x)
    x = Dense(128, activation='relu')(x)
    decoded = Dense(input_dim, activation='linear')(x)

    autoencoder = Model(input_layer, decoded)
    autoencoder.compile(optimizer='adam', loss='mse')

    print(f"  Training autoencoder on {X_benign.shape[0]} benign samples...")
    autoencoder.fit(
        X_benign, X_benign,
        epochs=epochs,
        batch_size=batch_size,
        validation_split=0.1,
        verbose=1
    )

    recon = autoencoder.predict(X_benign, verbose=0)
    errors = np.mean((X_benign - recon) ** 2, axis=1)
    ae_threshold = np.percentile(errors, 90)
    print(f"  Autoencoder threshold (90th pct): {ae_threshold:.6f}")

    return autoencoder, ae_threshold


# =========================================
# LAYER 3 — ISOLATION FOREST
# =========================================

def train_isolation_forest(X_train, y_train, contamination=0.005):
    """Train Isolation Forest on benign traffic only."""
    X_benign = X_train[y_train == 0]
    print(f"  Training Isolation Forest on {X_benign.shape[0]} benign samples...")
    iso = IsolationForest(contamination=contamination, random_state=42)
    iso.fit(X_benign)
    return iso
