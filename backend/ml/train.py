"""Train HeartGuard's 6-model pure-NumPy ensemble with honest CV metrics & HMAC signing.

Why pure NumPy + signed JSON instead of pickle/joblib?
- Eliminates unsafe pickle deserialization (CWE-502 / RCE risk).
- Avoids scikit-learn/NumPy binary ABI mismatches across deployments.
- Every artifact is canonical JSON protected by SHA-256 + HMAC-SHA256.

Usage:
    python -m backend.ml.train
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from backend.config import get_settings
from backend.security import compute_hmac_sha256

FEATURE_COLUMNS = [
    "age",
    "sex",
    "cp",
    "trestbps",
    "chol",
    "fbs",
    "restecg",
    "thalach",
    "exang",
    "oldpeak",
    "slope",
    "ca",
    "thal",
]

FRIENDLY_NAMES = [
    "age",
    "sex",
    "chest_pain_type",
    "resting_blood_pressure",
    "cholesterol",
    "fasting_blood_sugar",
    "resting_ecg",
    "max_heart_rate",
    "exercise_induced_angina",
    "st_depression",
    "st_slope",
    "major_vessels",
    "thalassemia",
]


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z_clipped = np.clip(z, -35.0, 35.0)
    return 1.0 / (1.0 + np.exp(-z_clipped))


# ==================== TRAINERS (PURE NUMPY) ====================

def fit_scaler(X: np.ndarray) -> dict[str, list[float]]:
    mean = X.mean(axis=0)
    std = X.std(axis=0)
    std = np.where(std < 1e-8, 1.0, std)
    return {"mean": mean.tolist(), "std": std.tolist()}


def apply_scaler(X: np.ndarray, scaler: dict[str, list[float]]) -> np.ndarray:
    mean = np.asarray(scaler["mean"], dtype=np.float64)
    std = np.asarray(scaler["std"], dtype=np.float64)
    return (X - mean) / std


def train_logistic_regression(X: np.ndarray, y: np.ndarray, reg: float = 0.5) -> dict[str, Any]:
    n, d = X.shape
    w = np.zeros(d, dtype=np.float64)
    b = 0.0
    lr = 0.2
    for _ in range(1200):
        p = _sigmoid(X @ w + b)
        err = p - y
        grad_w = (X.T @ err) / n + (reg / n) * w
        grad_b = float(err.mean())
        w -= lr * grad_w
        b -= lr * grad_b
    return {"weights": w.tolist(), "bias": float(b)}


def train_gaussian_nb(X: np.ndarray, y: np.ndarray, var_smoothing: float = 1e-2) -> dict[str, Any]:
    classes = [0, 1]
    global_var = X.var(axis=0).max()
    eps = var_smoothing * (global_var if global_var > 0 else 1.0)
    params: dict[str, Any] = {}
    for c in classes:
        Xc = X[y == c]
        prior = (len(Xc) + 1.0) / (len(X) + 2.0)
        mean = Xc.mean(axis=0)
        var = Xc.var(axis=0) + eps
        params[str(c)] = {
            "prior": float(prior),
            "mean": mean.tolist(),
            "var": var.tolist(),
        }
    return params


def train_knn(X: np.ndarray, y: np.ndarray, k: int = 5) -> dict[str, Any]:
    effective_k = max(1, min(k, len(X)))
    return {
        "k": int(effective_k),
        "X_train": X.tolist(),
        "y_train": [int(v) for v in y.tolist()],
    }


def _gini(y: np.ndarray) -> float:
    if len(y) == 0:
        return 0.0
    p = y.mean()
    return float(2.0 * p * (1.0 - p))


def _build_tree(
    X: np.ndarray, y: np.ndarray, depth: int, max_depth: int, min_samples_split: int
) -> dict[str, Any]:
    # Laplace-smoothed positive probability for well-behaved leaf estimates
    prob = float((y.sum() + 0.5) / (len(y) + 1.0))
    if depth >= max_depth or len(y) < min_samples_split or y.min() == y.max():
        return {"leaf": True, "prob": prob}

    best_gain = 1e-6
    best_feat = -1
    best_thresh = 0.0
    base_gini = _gini(y)
    n, d = X.shape

    for feat in range(d):
        vals = np.unique(X[:, feat])
        if len(vals) < 2:
            continue
        thresholds = (vals[:-1] + vals[1:]) * 0.5
        for thr in thresholds:
            left_mask = X[:, feat] <= thr
            n_left = int(left_mask.sum())
            n_right = n - n_left
            if n_left == 0 or n_right == 0:
                continue
            g_left = _gini(y[left_mask])
            g_right = _gini(y[~left_mask])
            gain = base_gini - (n_left / n) * g_left - (n_right / n) * g_right
            if gain > best_gain:
                best_gain = gain
                best_feat = feat
                best_thresh = float(thr)

    if best_feat == -1:
        return {"leaf": True, "prob": prob}

    left_mask = X[:, best_feat] <= best_thresh
    return {
        "leaf": False,
        "feature": best_feat,
        "threshold": best_thresh,
        "left": _build_tree(X[left_mask], y[left_mask], depth + 1, max_depth, min_samples_split),
        "right": _build_tree(X[~left_mask], y[~left_mask], depth + 1, max_depth, min_samples_split),
    }


def train_decision_tree(
    X: np.ndarray, y: np.ndarray, max_depth: int = 4, min_samples_split: int = 4
) -> dict[str, Any]:
    return _build_tree(X, y, depth=0, max_depth=max_depth, min_samples_split=min_samples_split)


def _rbf_kernel(A: np.ndarray, B: np.ndarray, gamma: float) -> np.ndarray:
    a_sq = np.sum(A * A, axis=1, keepdims=True)
    b_sq = np.sum(B * B, axis=1, keepdims=True).T
    dist_sq = np.maximum(0.0, a_sq + b_sq - 2.0 * (A @ B.T))
    return np.exp(-gamma * dist_sq)


def train_rbf_kernel_classifier(
    X: np.ndarray, y: np.ndarray, gamma: float | None = None, reg: float = 0.25
) -> dict[str, Any]:
    n, d = X.shape
    g = float(gamma if gamma is not None else 1.0 / max(1, d))
    # Limit support basis to at most 150 evenly spaced points for large datasets
    if n > 150:
        idx = np.linspace(0, n - 1, 150, dtype=int)
        centers = X[idx]
    else:
        centers = X
    K = _rbf_kernel(X, centers, g)
    m = K.shape[1]
    alpha = np.zeros(m, dtype=np.float64)
    b = 0.0
    lr = 0.25
    for _ in range(900):
        p = _sigmoid(K @ alpha + b)
        err = p - y
        grad_a = (K.T @ err) / n + (reg / n) * alpha
        grad_b = float(err.mean())
        alpha -= lr * grad_a
        b -= lr * grad_b
    return {
        "gamma": g,
        "centers": centers.tolist(),
        "alpha": alpha.tolist(),
        "bias": float(b),
    }


def train_mlp(
    X: np.ndarray,
    y: np.ndarray,
    hidden_dim: int = 16,
    reg: float = 0.05,
    seed: int = 42,
) -> dict[str, Any]:
    rng = np.random.default_rng(seed)
    n, d = X.shape
    W1 = rng.normal(0.0, np.sqrt(1.0 / d), size=(d, hidden_dim))
    b1 = np.zeros(hidden_dim, dtype=np.float64)
    W2 = rng.normal(0.0, np.sqrt(1.0 / hidden_dim), size=(hidden_dim, 1))
    b2 = np.zeros(1, dtype=np.float64)
    yt = y.reshape(-1, 1)

    # Adam moments
    params = [W1, b1, W2, b2]
    m_state = [np.zeros_like(p) for p in params]
    v_state = [np.zeros_like(p) for p in params]
    lr, beta1, beta2, eps = 0.03, 0.9, 0.999, 1e-8

    for t in range(1, 601):
        H = np.tanh(X @ W1 + b1)
        P = _sigmoid(H @ W2 + b2)
        dZ2 = (P - yt) / n
        dW2 = H.T @ dZ2 + (reg / n) * W2
        db2 = dZ2.sum(axis=0)
        dH = dZ2 @ W2.T
        dZ1 = dH * (1.0 - H * H)
        dW1 = X.T @ dZ1 + (reg / n) * W1
        db1 = dZ1.sum(axis=0)

        grads = [dW1, db1, dW2, db2]
        for i, (p, g) in enumerate(zip(params, grads)):
            m_state[i] = beta1 * m_state[i] + (1.0 - beta1) * g
            v_state[i] = beta2 * v_state[i] + (1.0 - beta2) * (g * g)
            m_hat = m_state[i] / (1.0 - beta1**t)
            v_hat = v_state[i] / (1.0 - beta2**t)
            p -= lr * m_hat / (np.sqrt(v_hat) + eps)

    return {
        "W1": W1.tolist(),
        "b1": b1.tolist(),
        "W2": W2.tolist(),
        "b2": b2.tolist(),
    }


# ==================== INFERENCE HELPERS ====================

def predict_prob_model(name: str, model: dict[str, Any], x_scaled: np.ndarray) -> float:
    """Predict positive-class probability for a single scaled row (shape: [1, d])."""
    if name == "logistic_regression":
        w = np.asarray(model["weights"], dtype=np.float64)
        b = float(model["bias"])
        return float(_sigmoid(x_scaled @ w + b)[0])

    if name == "gaussian_nb":
        row = x_scaled[0]
        log_probs = []
        for c in ("0", "1"):
            cp = model[c]
            prior = max(float(cp["prior"]), 1e-12)
            mean = np.asarray(cp["mean"], dtype=np.float64)
            var = np.maximum(np.asarray(cp["var"], dtype=np.float64), 1e-9)
            lp = np.log(prior) - 0.5 * np.sum(np.log(2.0 * np.pi * var) + ((row - mean) ** 2) / var)
            log_probs.append(float(lp))
        max_lp = max(log_probs)
        exp0 = np.exp(log_probs[0] - max_lp)
        exp1 = np.exp(log_probs[1] - max_lp)
        return float(exp1 / (exp0 + exp1))

    if name == "knn":
        X_tr = np.asarray(model["X_train"], dtype=np.float64)
        y_tr = np.asarray(model["y_train"], dtype=np.float64)
        k = max(1, min(int(model["k"]), len(X_tr)))
        dists = np.sqrt(np.sum((X_tr - x_scaled[0]) ** 2, axis=1))
        idx = np.argsort(dists)[:k]
        weights = 1.0 / (dists[idx] + 1e-6)
        return float(np.sum(weights * y_tr[idx]) / np.sum(weights))

    if name == "decision_tree":
        node = model
        row = x_scaled[0]
        while not node.get("leaf", False):
            feat = int(node["feature"])
            thr = float(node["threshold"])
            node = node["left"] if row[feat] <= thr else node["right"]
        return float(node["prob"])

    if name == "rbf_svm":
        centers = np.asarray(model["centers"], dtype=np.float64)
        alpha = np.asarray(model["alpha"], dtype=np.float64)
        gamma = float(model["gamma"])
        b = float(model["bias"])
        K = _rbf_kernel(x_scaled, centers, gamma)
        return float(_sigmoid(K @ alpha + b)[0])

    if name == "mlp":
        W1 = np.asarray(model["W1"], dtype=np.float64)
        b1 = np.asarray(model["b1"], dtype=np.float64)
        W2 = np.asarray(model["W2"], dtype=np.float64)
        b2 = np.asarray(model["b2"], dtype=np.float64)
        H = np.tanh(x_scaled @ W1 + b1)
        P = _sigmoid(H @ W2 + b2)
        return float(P[0, 0])

    raise ValueError(f"Unknown model name: {name}")


# ==================== METRICS & STRATIFIED K-FOLD ====================

def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray) -> dict[str, float]:
    y_pred = (y_prob >= 0.5).astype(int)
    acc = float((y_pred == y_true).mean())
    tp = float(((y_pred == 1) & (y_true == 1)).sum())
    fp = float(((y_pred == 1) & (y_true == 0)).sum())
    fn = float(((y_pred == 0) & (y_true == 1)).sum())
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

    # Exact ROC-AUC via rank statistic (Mann-Whitney U)
    pos = y_true == 1
    neg = y_true == 0
    n_pos = int(pos.sum())
    n_neg = int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        auc = 0.5
    else:
        order = np.argsort(y_prob)
        ranks = np.empty_like(order, dtype=np.float64)
        sorted_probs = y_prob[order]
        i = 0
        while i < len(sorted_probs):
            j = i
            while j + 1 < len(sorted_probs) and sorted_probs[j + 1] == sorted_probs[i]:
                j += 1
            avg_rank = 0.5 * (i + j) + 1.0
            ranks[order[i : j + 1]] = avg_rank
            i = j + 1
        sum_pos_ranks = ranks[pos].sum()
        auc = float((sum_pos_ranks - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "roc_auc": round(auc, 4),
    }


def _stratified_kfold_indices(y: np.ndarray, n_splits: int = 5, seed: int = 42) -> list[tuple[np.ndarray, np.ndarray]]:
    rng = np.random.default_rng(seed)
    pos_idx = np.where(y == 1)[0]
    neg_idx = np.where(y == 0)[0]
    rng.shuffle(pos_idx)
    rng.shuffle(neg_idx)
    max_splits = max(2, min(n_splits, len(pos_idx), len(neg_idx)))

    folds: list[list[int]] = [[] for _ in range(max_splits)]
    for i, idx in enumerate(pos_idx):
        folds[i % max_splits].append(int(idx))
    for i, idx in enumerate(neg_idx):
        folds[i % max_splits].append(int(idx))

    all_idx = np.arange(len(y))
    splits = []
    for f in folds:
        val_idx = np.array(sorted(f), dtype=int)
        mask = np.ones(len(y), dtype=bool)
        mask[val_idx] = False
        splits.append((all_idx[mask], val_idx))
    return splits


def _fit_all_models(X_scaled: np.ndarray, y: np.ndarray) -> dict[str, dict[str, Any]]:
    return {
        "logistic_regression": train_logistic_regression(X_scaled, y),
        "gaussian_nb": train_gaussian_nb(X_scaled, y),
        "knn": train_knn(X_scaled, y, k=5),
        "decision_tree": train_decision_tree(X_scaled, y, max_depth=4, min_samples_split=4),
        "rbf_svm": train_rbf_kernel_classifier(X_scaled, y),
        "mlp": train_mlp(X_scaled, y),
    }


def train_and_save_ensemble(
    data_path: Path | None = None,
    models_dir: Path | None = None,
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Train ensemble, compute honest stratified CV metrics, and save HMAC-signed JSON artifact."""
    settings = get_settings()
    csv_path = data_path or settings.data_file
    out_dir = models_dir or settings.models_dir
    key = signing_key or settings.model_signing_key
    out_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(csv_path)
    missing_cols = [c for c in FEATURE_COLUMNS + ["target"] if c not in df.columns]
    if missing_cols:
        raise ValueError(f"Dataset missing required columns: {missing_cols}")

    df = df[FEATURE_COLUMNS + ["target"]].dropna()
    X = df[FEATURE_COLUMNS].to_numpy(dtype=np.float64)
    y = df["target"].to_numpy(dtype=np.int64)
    y = (y > 0).astype(np.int64)

    n_samples = len(X)
    n_pos = int(y.sum())
    n_neg = int(n_samples - n_pos)
    if n_samples < 10 or n_pos < 2 or n_neg < 2:
        raise ValueError("Dataset must contain at least 10 rows and 2 examples per class.")

    # Honest Stratified K-Fold CV
    model_names = ["logistic_regression", "gaussian_nb", "knn", "decision_tree", "rbf_svm", "mlp"]
    oof_probs: dict[str, np.ndarray] = {m: np.zeros(n_samples, dtype=np.float64) for m in model_names}
    splits = _stratified_kfold_indices(y, n_splits=5, seed=42)

    for train_idx, val_idx in splits:
        fold_scaler = fit_scaler(X[train_idx])
        X_tr = apply_scaler(X[train_idx], fold_scaler)
        X_va = apply_scaler(X[val_idx], fold_scaler)
        fold_models = _fit_all_models(X_tr, y[train_idx])
        for m in model_names:
            for j, row_i in enumerate(val_idx):
                oof_probs[m][row_i] = predict_prob_model(m, fold_models[m], X_va[j : j + 1])

    ensemble_oof = np.mean([oof_probs[m] for m in model_names], axis=0)
    per_model_metrics = {m: _compute_metrics(y, oof_probs[m]) for m in model_names}
    ensemble_metrics = _compute_metrics(y, ensemble_oof)

    # Fit final ensemble on full dataset
    scaler = fit_scaler(X)
    X_scaled = apply_scaler(X, scaler)
    final_models = _fit_all_models(X_scaled, y)

    dataset_sha256 = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()
    version = f"hg-np-v2-{dataset_sha256[:8]}"

    warning_note = ""
    if n_samples < 100:
        warning_note = (
            f"Prototype dataset warning: trained on only {n_samples} samples. "
            "Replace data/heart.csv with a validated clinical dataset (e.g. UCI Cleveland, 303+ rows) "
            "and re-run `python -m backend.ml.train` before clinical evaluation."
        )

    artifact: dict[str, Any] = {
        "schema_version": "2.0",
        "model_version": version,
        "trained_at": now_iso,
        "algorithm": "6-model pure-NumPy soft-voting ensemble (pickle-free)",
        "features": FRIENDLY_NAMES,
        "dataset": {
            "source_file": csv_path.name,
            "sha256": dataset_sha256,
            "rows": n_samples,
            "positive_class": n_pos,
            "negative_class": n_neg,
            "cv_folds": len(splits),
            "warning": warning_note,
        },
        "metrics": {
            "ensemble": ensemble_metrics,
            "models": per_model_metrics,
        },
        "scaler": scaler,
        "models": final_models,
    }

    artifact_bytes = json.dumps(artifact, sort_keys=True, separators=(",", ":")).encode("utf-8")
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    signature = compute_hmac_sha256(artifact_bytes, key)

    model_path = out_dir / "heartguard_ensemble.json"
    sig_path = out_dir / "heartguard_ensemble.sig"
    model_path.write_bytes(artifact_bytes)

    sig_manifest = {
        "algorithm": "HMAC-SHA256",
        "model_version": version,
        "sha256": artifact_sha256,
        "signature": signature,
        "signed_at": now_iso,
    }
    sig_path.write_text(json.dumps(sig_manifest, indent=2), encoding="utf-8")

    return {
        "model_path": str(model_path),
        "sig_path": str(sig_path),
        "model_version": version,
        "dataset_rows": n_samples,
        "cv_folds": len(splits),
        "ensemble_metrics": ensemble_metrics,
        "model_metrics": per_model_metrics,
        "warning": warning_note,
    }


if __name__ == "__main__":
    summary = train_and_save_ensemble()
    print("=" * 64)
    print("HeartGuard v2 — Pure-NumPy Signed Ensemble Training Complete")
    print("=" * 64)
    print(f"Model version : {summary['model_version']}")
    print(f"Dataset rows  : {summary['dataset_rows']} ({summary['cv_folds']}-fold stratified CV)")
    print(f"Ensemble CV   : {summary['ensemble_metrics']}")
    for m_name, metrics in summary["model_metrics"].items():
        print(f"  - {m_name:20s}: acc={metrics['accuracy']:.3f} f1={metrics['f1']:.3f} auc={metrics['roc_auc']:.3f}")
    if summary["warning"]:
        print(f"\n[NOTE] {summary['warning']}")
    print(f"\nSaved signed artifact to {summary['model_path']}")
