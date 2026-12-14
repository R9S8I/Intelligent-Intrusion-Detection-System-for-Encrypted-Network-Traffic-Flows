"""
data_loader.py - Loads and preprocesses the CIC-IDS2018 dataset
"""

import os
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.feature_selection import SelectFromModel
from sklearn.ensemble import RandomForestClassifier
from imblearn.combine import SMOTETomek


DATA_PATH = r"C:\Users\rishi\Downloads\CIC-IDS2018(dataset)"
SAMPLE_FRAC = 0.25   # 25% of each file — good balance of speed vs accuracy


def load_dataset(data_path=DATA_PATH, sample_frac=SAMPLE_FRAC):
    """
    Load and combine all CSV files from the dataset folder.
    Applies random sampling to keep memory manageable.
    """
    all_files = sorted([
        os.path.join(data_path, f)
        for f in os.listdir(data_path)
        if f.endswith(".csv")
    ])

    if not all_files:
        raise FileNotFoundError(f"No CSV files found in: {data_path}")

    df_list = []
    for file in all_files:
        print(f"  Sampling from: {os.path.basename(file)}")
        # Read full file first with low_memory=False to avoid DtypeWarning
        temp_df = pd.read_csv(file, low_memory=False)
        temp_df.columns = temp_df.columns.str.strip()

        # Sample AFTER loading so row indices are consistent
        temp_df = temp_df.sample(frac=sample_frac, random_state=42)

        temp_df.replace([np.inf, -np.inf], np.nan, inplace=True)
        temp_df.dropna(inplace=True)
        df_list.append(temp_df)

    df = pd.concat(df_list, ignore_index=True)
    print(f"\n✅ Final dataset shape: {df.shape}")
    return df


def preprocess_binary(df):
    """
    Preprocess data for binary classification (Benign vs Attack).
    Returns: X_scaled, y, scaler, le, selector, feature_cols
    """
    df = df.copy()
    df.columns = df.columns.str.strip()

    # Drop non-feature identifier columns
    drop_cols = ['Flow ID', 'Src IP', 'Dst IP', 'Timestamp']
    for col in drop_cols:
        if col in df.columns:
            df.drop(col, axis=1, inplace=True)

    # Save label before encoding
    label_col = df['Label'].astype(str).str.strip()

    # Build binary target: 0 = Benign, 1 = Attack
    y = (label_col.str.lower() != 'benign').astype(int)

    # Drop label from features
    df.drop('Label', axis=1, inplace=True)

    # Force all feature columns to numeric — coerce bad strings to NaN
    for col in df.columns:
        df[col] = pd.to_numeric(df[col], errors='coerce')

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # Select only numeric columns
    X = df.select_dtypes(include=[np.number])
    feature_cols = X.columns.tolist()
    print(f"  Total numeric features: {len(feature_cols)}")

    # Encode label (kept for compatibility with other functions)
    le = LabelEncoder()
    le.fit(['Benign', 'Attack'])

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Feature selection using RF importances
    print("  Running feature selection (this takes a few minutes)...")
    rf_fs = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42)
    rf_fs.fit(X_scaled, y)
    selector = SelectFromModel(rf_fs, threshold="median", prefit=True)
    X_selected = selector.transform(X_scaled)
    print(f"  ✅ Reduced features: {X.shape[1]} → {X_selected.shape[1]}")

    return X_selected, y, scaler, le, selector, feature_cols


def balance_and_split(X, y):
    """
    Apply SMOTETomek balancing then train/test split.
    """
    print("  Balancing classes with SMOTETomek...")
    smt = SMOTETomek()
    X_bal, y_bal = smt.fit_resample(X, y)

    X_train, X_test, y_train, y_test = train_test_split(
        X_bal, y_bal, test_size=0.2, random_state=42
    )
    print(f"  Train: {X_train.shape} | Test: {X_test.shape}")
    return X_train, X_test, y_train, y_test


def preprocess_attack(df, min_samples=50):
    """
    Preprocess data for multi-class attack type classification.
    Returns: X_attack_train, X_attack_test, y_attack_train, y_attack_test,
             attack_le, ATTACK_CLASS_NAMES, class_weights
    """
    df_attack = df.copy()
    df_attack.columns = df_attack.columns.str.strip()

    # Clean attack label
    df_attack['Attack_Label'] = df_attack['Label'].astype(str).str.strip()

    # Remove ultra-rare classes
    counts = df_attack['Attack_Label'].value_counts()
    valid_classes = counts[counts >= min_samples].index
    df_attack = df_attack[df_attack['Attack_Label'].isin(valid_classes)].copy()

    print(f"  Attack classes after filtering: {df_attack['Attack_Label'].nunique()}")
    print(df_attack['Attack_Label'].value_counts())

    attack_le = LabelEncoder()
    df_attack['Attack_Target'] = attack_le.fit_transform(df_attack['Attack_Label'])
    ATTACK_CLASS_NAMES = attack_le.classes_

    # Drop ALL non-feature columns
    drop_cols = ['Label', 'Attack_Label', 'Attack_Target',
                 'Flow ID', 'Src IP', 'Dst IP', 'Timestamp']
    X_attack = df_attack.drop(
        [c for c in drop_cols if c in df_attack.columns], axis=1
    ).copy()

    # Force all to numeric
    for col in X_attack.columns:
        X_attack[col] = pd.to_numeric(X_attack[col], errors='coerce')

    X_attack.replace([np.inf, -np.inf], np.nan, inplace=True)
    X_attack.fillna(0, inplace=True)

    # Keep only numeric columns
    X_attack = X_attack.select_dtypes(include=[np.number])

    y_attack = df_attack['Attack_Target'].values

    from sklearn.utils.class_weight import compute_class_weight
    classes = np.unique(y_attack)
    weights = compute_class_weight('balanced', classes=classes, y=y_attack)
    class_weights = dict(zip(classes, weights))

    X_attack_train, X_attack_test, y_attack_train, y_attack_test = train_test_split(
        X_attack, y_attack, test_size=0.2, random_state=42, stratify=y_attack
    )

    return (
        X_attack_train, X_attack_test,
        y_attack_train, y_attack_test,
        attack_le, ATTACK_CLASS_NAMES, class_weights
    )


def preprocess_attack_with_scaler(df, scaler, feature_cols, min_samples=50):
    """
    Preprocess attack data using the SAME scaler and feature_cols as binary pipeline.
    This ensures attack models see the same 83 features as binary models.
    """
    df_attack = df.copy()
    df_attack.columns = df_attack.columns.str.strip()

    df_attack['Attack_Label'] = df_attack['Label'].astype(str).str.strip()

    counts = df_attack['Attack_Label'].value_counts()
    valid_classes = counts[counts >= min_samples].index
    df_attack = df_attack[df_attack['Attack_Label'].isin(valid_classes)].copy()

    print(f"  Attack classes after filtering: {df_attack['Attack_Label'].nunique()}")
    print(df_attack['Attack_Label'].value_counts())

    from sklearn.preprocessing import LabelEncoder
    attack_le = LabelEncoder()
    df_attack['Attack_Target'] = attack_le.fit_transform(df_attack['Attack_Label'])
    ATTACK_CLASS_NAMES = attack_le.classes_

    # Drop non-feature columns
    drop_cols = ['Label', 'Attack_Label', 'Attack_Target',
                 'Flow ID', 'Src IP', 'Dst IP', 'Timestamp']
    X_attack = df_attack.drop(
        [c for c in drop_cols if c in df_attack.columns], axis=1
    ).copy()

    for col in X_attack.columns:
        X_attack[col] = pd.to_numeric(X_attack[col], errors='coerce')

    X_attack.replace([np.inf, -np.inf], np.nan, inplace=True)
    X_attack.fillna(0, inplace=True)
    X_attack = X_attack.select_dtypes(include=[np.number])

    # Align to binary feature_cols — same columns, same order
    for col in feature_cols:
        if col not in X_attack.columns:
            X_attack[col] = 0.0
    X_attack = X_attack[feature_cols]

    # Apply SAME scaler as binary pipeline
    X_attack_scaled = scaler.transform(X_attack)

    y_attack = df_attack['Attack_Target'].values

    from sklearn.utils.class_weight import compute_class_weight
    classes = np.unique(y_attack)
    weights = compute_class_weight('balanced', classes=classes, y=y_attack)
    class_weights = dict(zip(classes, weights))

    X_attack_train, X_attack_test, y_attack_train, y_attack_test = train_test_split(
        X_attack_scaled, y_attack, test_size=0.2, random_state=42, stratify=y_attack
    )

    return (
        X_attack_train, X_attack_test,
        y_attack_train, y_attack_test,
        attack_le, ATTACK_CLASS_NAMES, class_weights
    )


def load_single_csv(csv_path, sample_frac=1.0):
    """
    Load a single CSV file (e.g. synthetic data).
    Use this instead of load_dataset when training on one file.
    """
    print(f"  Loading: {csv_path}")
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()

    if sample_frac < 1.0:
        df = df.sample(frac=sample_frac, random_state=42)

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)

    print(f"  ✅ Loaded shape: {df.shape}")
    print(f"  Label counts:\n{df['Label'].value_counts().to_string()}")
    return df
