"""
persistence.py - Save and load all trained models to disk
"""

import os
import pickle
import numpy as np


MODEL_DIR = "saved_models"


def save_all_models(
    rf, xgb, lgbm, et,
    meta_model, final_threshold,
    autoencoder, ae_threshold,
    iso_forest,
    rf_attack, xgb_attack, lgbm_attack, et_attack,
    attack_meta_model, attack_class_names,
    scaler, le, selector, feature_cols,
    save_dir=MODEL_DIR
):
    """Save all trained models and metadata to disk."""
    os.makedirs(save_dir, exist_ok=True)

    # Sklearn / XGB / LGBM models
    sklearn_objects = {
        "rf.pkl":                 rf,
        "xgb.pkl":                xgb,
        "lgbm.pkl":               lgbm,
        "et.pkl":                 et,
        "meta_model.pkl":         meta_model,
        "iso_forest.pkl":         iso_forest,
        "rf_attack.pkl":          rf_attack,
        "xgb_attack.pkl":         xgb_attack,
        "lgbm_attack.pkl":        lgbm_attack,
        "et_attack.pkl":          et_attack,
        "attack_meta_model.pkl":  attack_meta_model,
        "scaler.pkl":             scaler,
        "le.pkl":                 le,
        "selector.pkl":           selector,
    }

    for fname, obj in sklearn_objects.items():
        with open(os.path.join(save_dir, fname), "wb") as f:
            pickle.dump(obj, f)

    # Keras autoencoder
    autoencoder.save(os.path.join(save_dir, "autoencoder.keras"))

    # Metadata / arrays
    meta = {
        "final_threshold":      float(final_threshold),
        "ae_threshold":         float(ae_threshold),
        "attack_class_names":   list(attack_class_names),
        "feature_cols":         list(feature_cols),
    }
    with open(os.path.join(save_dir, "meta.pkl"), "wb") as f:
        pickle.dump(meta, f)

    print(f"\n✅ All models saved to: {save_dir}/")


def load_all_models(save_dir=MODEL_DIR):
    """
    Load all models from disk.
    Returns an IDSPredictor instance plus helper objects (scaler, le, selector, feature_cols).
    """
    import tensorflow as tf
    from predictor import IDSPredictor

    def _load(fname):
        with open(os.path.join(save_dir, fname), "rb") as f:
            return pickle.load(f)

    print("Loading models from disk...")

    rf                = _load("rf.pkl")
    xgb               = _load("xgb.pkl")
    lgbm              = _load("lgbm.pkl")
    et                = _load("et.pkl")
    meta_model        = _load("meta_model.pkl")
    iso_forest        = _load("iso_forest.pkl")
    rf_attack         = _load("rf_attack.pkl")
    xgb_attack        = _load("xgb_attack.pkl")
    lgbm_attack       = _load("lgbm_attack.pkl")
    et_attack         = _load("et_attack.pkl")
    attack_meta_model = _load("attack_meta_model.pkl")
    scaler            = _load("scaler.pkl")
    le                = _load("le.pkl")
    selector          = _load("selector.pkl")

    autoencoder = tf.keras.models.load_model(os.path.join(save_dir, "autoencoder.keras"))

    with open(os.path.join(save_dir, "meta.pkl"), "rb") as f:
        meta = pickle.load(f)

    final_threshold    = meta["final_threshold"]
    ae_threshold       = meta["ae_threshold"]
    attack_class_names = meta["attack_class_names"]
    feature_cols       = meta["feature_cols"]

    predictor = IDSPredictor(
        rf=rf, xgb=xgb, lgbm=lgbm, et=et,
        meta_model=meta_model, final_threshold=final_threshold,
        autoencoder=autoencoder, ae_threshold=ae_threshold,
        iso_forest=iso_forest,
        rf_attack=rf_attack, xgb_attack=xgb_attack,
        lgbm_attack=lgbm_attack, et_attack=et_attack,
        attack_meta_model=attack_meta_model,
        attack_class_names=attack_class_names
    )

    print("✅ All models loaded successfully!")
    return predictor, scaler, le, selector, feature_cols


def models_exist(save_dir=MODEL_DIR):
    """Check if all required model files exist."""
    required = [
        "rf.pkl", "xgb.pkl", "lgbm.pkl", "et.pkl",
        "meta_model.pkl", "iso_forest.pkl",
        "rf_attack.pkl", "xgb_attack.pkl", "lgbm_attack.pkl", "et_attack.pkl",
        "attack_meta_model.pkl", "autoencoder.keras",
        "scaler.pkl", "le.pkl", "selector.pkl", "meta.pkl"
    ]
    return all(os.path.exists(os.path.join(save_dir, f)) for f in required)
