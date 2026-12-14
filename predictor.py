"""
predictor.py - Full IDS prediction pipeline with alert severity classification
FIXED: Attack models use pre-selector scaled features (83),
       Binary models use selector-reduced features.
"""

import numpy as np
from models import get_binary_probs, get_attack_probs


# =========================================
# ALERT SEVERITY MAPPING
# =========================================

SEVERITY_MAP = {
    "Infiltration":             "CRITICAL",
    "Botnet":                   "CRITICAL",
    "Bot":                      "CRITICAL",
    "DDoS attacks-LOIC-HTTP":   "HIGH",
    "DDoS attacks-HOIC":        "HIGH",
    "DDOS attack-HOIC":         "HIGH",
    "DDOS attack-LOIC-UDP":     "HIGH",
    "DoS attacks-Hulk":         "HIGH",
    "DoS attacks-SlowHTTPTest": "HIGH",
    "DoS attacks-Slowloris":    "HIGH",
    "DoS attacks-GoldenEye":    "HIGH",
    "Brute Force -Web":         "HIGH",
    "Brute Force -XSS":         "HIGH",
    "SQL Injection":            "HIGH",
    "FTP-BruteForce":           "HIGH",
    "SSH-Bruteforce":           "HIGH",
    "Infilteration":            "CRITICAL",
    "Label":                    "LOW",
    "Benign":                   "INFO",
    "BENIGN":                   "INFO",
}

SEVERITY_COLORS = {
    "CRITICAL": "#FF0000",
    "HIGH":     "#FF6600",
    "MEDIUM":   "#FFB300",
    "LOW":      "#2196F3",
    "INFO":     "#4CAF50",
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def get_severity(attack_name: str) -> str:
    name = str(attack_name).strip()
    if name.lower() in ("benign", "info", "label"):
        return "INFO"
    if name in SEVERITY_MAP:
        return SEVERITY_MAP[name]
    name_lower = name.lower()
    if any(k in name_lower for k in ("ddos", "dos", "flood")):
        return "HIGH"
    if any(k in name_lower for k in ("brute", "bruteforce", "ssh", "ftp")):
        return "HIGH"
    if any(k in name_lower for k in ("sql", "xss", "injection")):
        return "HIGH"
    if any(k in name_lower for k in ("bot", "infiltr")):
        return "CRITICAL"
    if any(k in name_lower for k in ("scan", "recon", "probe")):
        return "MEDIUM"
    return "MEDIUM"


# =========================================
# PREDICTION FUNCTIONS
# =========================================

class IDSPredictor:
    """
    FIXED pipeline:
      - Binary models  → use X_sel  (selector-reduced, e.g. 1..N features)
      - Attack models  → use X_scaled (pre-selector scaled, e.g. 83 features)
      - Anomaly models → use X_sel  (same shape as binary)
    """

    def __init__(
        self,
        rf, xgb, lgbm, et,
        meta_model, final_threshold,
        autoencoder, ae_threshold,
        iso_forest,
        rf_attack, xgb_attack, lgbm_attack, et_attack,
        attack_meta_model, attack_class_names
    ):
        self.rf = rf
        self.xgb = xgb
        self.lgbm = lgbm
        self.et = et
        self.meta_model = meta_model
        self.final_threshold = final_threshold
        self.low_threshold = final_threshold / 2

        self.autoencoder = autoencoder
        self.ae_threshold = ae_threshold
        self.iso_forest = iso_forest

        self.rf_attack = rf_attack
        self.xgb_attack = xgb_attack
        self.lgbm_attack = lgbm_attack
        self.et_attack = et_attack
        self.attack_meta_model = attack_meta_model
        self.attack_class_names = attack_class_names

        # Detect expected feature counts from loaded models
        self._attack_n_features = rf_attack.n_features_in_
        self._binary_n_features = rf.n_features_in_

    # ── Helpers ──────────────────────────────────────────────────

    def _binary_probs(self, X_sel):
        return get_binary_probs(self.rf, self.xgb, self.lgbm, self.et, X_sel)

    def _attack_probs(self, X_attack):
        return get_attack_probs(
            self.rf_attack, self.xgb_attack,
            self.lgbm_attack, self.et_attack, X_attack
        )

    def _recon_error(self, X_sel):
        recon = self.autoencoder.predict(X_sel, verbose=0)
        return np.mean((X_sel - recon) ** 2, axis=1)

    def _anomaly_flag(self, X_sel):
        recon_error = self._recon_error(X_sel)
        iso_pred    = self.iso_forest.predict(X_sel)
        return (recon_error > self.ae_threshold) & (iso_pred == -1)

    def _pad_or_trim(self, X, target_n):
        """Pad with zeros or trim columns to reach target_n features."""
        n = X.shape[1]
        if n == target_n:
            return X
        elif n < target_n:
            pad = np.zeros((X.shape[0], target_n - n))
            return np.hstack([X, pad])
        else:
            return X[:, :target_n]

    def _prepare_attack_input(self, X_sel, X_scaled=None):
        """
        Return array shaped for attack models.
        If X_scaled (pre-selector) is available, use it.
        Otherwise pad/trim X_sel to match attack model input size.
        """
        if X_scaled is not None and X_scaled.shape[1] == self._attack_n_features:
            return X_scaled
        return self._pad_or_trim(X_sel, self._attack_n_features)

    # ── Layer predictions ────────────────────────────────────────

    def predict_layer1(self, X_sel):
        rf_p   = self.rf.predict_proba(X_sel)
        xgb_p  = self.xgb.predict_proba(X_sel)
        lgbm_p = self.lgbm.predict_proba(X_sel)
        et_p   = self.et.predict_proba(X_sel)
        probs  = 0.3*rf_p + 0.3*xgb_p + 0.3*lgbm_p + 0.1*et_p
        return np.argmax(probs, axis=1)

    def predict_layer2(self, X_sel):
        meta_X = np.hstack([X_sel, self._binary_probs(X_sel)])
        probs  = self.meta_model.predict_proba(meta_X)[:, 1]
        return (probs > self.final_threshold).astype(int)

    def predict_layer3(self, X_sel):
        return self._anomaly_flag(X_sel).astype(int)

    def predict_binary(self, X_sel):
        meta_X       = np.hstack([X_sel, self._binary_probs(X_sel)])
        probs        = self.meta_model.predict_proba(meta_X)[:, 1]
        anomaly_flag = self._anomaly_flag(X_sel)

        final = []
        for i in range(len(X_sel)):
            if probs[i] > self.final_threshold:
                final.append(1)
            elif probs[i] < self.low_threshold:
                final.append(0)
            else:
                final.append(1 if anomaly_flag[i] else 0)
        return np.array(final)

    def predict_attack_type(self, X_attack):
        """X_attack must have attack-model feature count."""
        X_attack = self._pad_or_trim(X_attack, self._attack_n_features)
        probs    = self._attack_probs(X_attack)
        meta_X   = np.hstack([X_attack, probs])
        preds    = self.attack_meta_model.predict(meta_X)
        return [self.attack_class_names[p] for p in preds]

    def predict_full(self, X_sel, X_scaled=None):
        """
        Complete IDS pipeline.
        X_sel    : selector-reduced features  → binary / anomaly models
        X_scaled : pre-selector scaled features → attack models (optional)
                   If None, X_sel is padded/trimmed to fit attack models.
        """
        binary_preds = self.predict_binary(X_sel)
        results = []

        for i in range(len(X_sel)):
            if binary_preds[i] == 0:
                label     = "BENIGN"
                severity  = "INFO"
                is_attack = False
            else:
                # Use X_scaled row if available, else pad X_sel row
                if X_scaled is not None:
                    x_atk = X_scaled[i:i+1]
                else:
                    x_atk = X_sel[i:i+1]
                attack_type = self.predict_attack_type(x_atk)[0]
                label       = attack_type
                severity    = get_severity(attack_type)
                is_attack   = True

            results.append({
                "label":     label,
                "severity":  severity,
                "is_attack": is_attack
            })

        return results

    def predict_single(self, x_sel_row, x_scaled_row=None):
        """
        x_sel_row    : 1D selector-reduced features
        x_scaled_row : 1D pre-selector scaled features (optional)
        """
        if hasattr(x_sel_row, 'values'):
            x_sel_row = x_sel_row.values
        X_sel = x_sel_row.reshape(1, -1)

        meta_X     = np.hstack([X_sel, self._binary_probs(X_sel)])
        confidence = float(self.meta_model.predict_proba(meta_X)[0, 1])
        anomaly    = bool(self._anomaly_flag(X_sel)[0])
        recon_err  = float(self._recon_error(X_sel)[0])
        binary     = self.predict_binary(X_sel)[0]

        if binary == 0:
            label     = "BENIGN"
            severity  = "INFO"
            is_attack = False
        else:
            if x_scaled_row is not None:
                x_atk = x_scaled_row.reshape(1, -1)
            else:
                x_atk = X_sel
            attack_type = self.predict_attack_type(x_atk)[0]
            label       = attack_type
            severity    = get_severity(attack_type)
            is_attack   = True

        return {
            "label":            label,
            "severity":         severity,
            "is_attack":        is_attack,
            "confidence":       round(confidence, 4),
            "anomaly_detected": anomaly,
            "recon_error":      round(recon_err, 6),
        }
