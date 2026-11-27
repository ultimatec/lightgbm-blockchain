"""
intrusion_ml_baselines.py

XGBoost, Random Forest, and SVM intrusion detection
using the same pipeline and data partition.

For each model, the script reports and saves:
- Classification report
- Training time
- Inference time (total and per sample)
- Model size
- Approximate inference FLOPs
- Confusion matrix

Results are saved automatically in the results/ folder.
"""

import time
import pickle
import os

import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)

from xgboost import XGBClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC

import matplotlib.pyplot as plt
import seaborn as sns


# =========================
# Results folder
# =========================

RESULTS_DIR = "results"
os.makedirs(RESULTS_DIR, exist_ok=True)


# =========================
# Data loading / preprocessing
# =========================

def load_and_preprocess(data_path):
    full_df = pd.read_csv(data_path)
    print(f"Loaded dataset shape: {full_df.shape}")

    X = full_df.drop(columns=["label"])
    y = full_df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.3,
        stratify=y,
        random_state=42,
    )

    print(f"Train shape: {X_train.shape}, Test shape: {X_test.shape}")

    label_enc = LabelEncoder()

    y_train_enc = label_enc.fit_transform(y_train)
    y_test_enc = label_enc.transform(y_test)

    print(f"Classes: {label_enc.classes_}")

    scaler = StandardScaler()

    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    return (
        X_train_scaled,
        X_test_scaled,
        y_train_enc,
        y_test_enc,
        label_enc,
    )


# =========================
# Utility functions
# =========================

def plot_confusion_matrix(
    y_true,
    y_pred,
    class_names,
    title,
    save_path=None
):
    cm = confusion_matrix(y_true, y_pred)

    fig, ax = plt.subplots(figsize=(16, 13))

    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        annot_kws={"size": 6},
        cmap="Blues",
        xticklabels=class_names,
        yticklabels=class_names,
        linewidths=0.3,
        linecolor="lightgrey",
        ax=ax,
        cbar=True,
    )

    max_val = cm.max()

    for text_obj, val in zip(ax.texts, cm.flatten()):
        if val > max_val * 0.5:
            text_obj.set_color("white")
        else:
            text_obj.set_color("black")

    ax.set_xlabel("Predicted Class", fontsize=12, labelpad=10)
    ax.set_ylabel("True Class", fontsize=12, labelpad=10)
    ax.set_title(title, fontsize=13, pad=15)

    ax.set_xticklabels(
        ax.get_xticklabels(),
        rotation=45,
        ha="right",
        fontsize=8,
    )

    ax.set_yticklabels(
        ax.get_yticklabels(),
        rotation=0,
        fontsize=8,
    )

    plt.tight_layout()

    if save_path:
        plt.savefig(
            save_path,
            dpi=300,
            bbox_inches="tight",
        )

        print(f"Saved confusion matrix -> {save_path}")

    # IMPORTANT:
    # Do NOT display the plot.
    # Save it and immediately continue to the next model.
    plt.close(fig)


def compute_model_size_bytes(model):
    return len(pickle.dumps(model))


def save_results(
    model_name,
    y_true,
    y_pred,
    class_names,
    train_time,
    infer_time,
    infer_time_per_sample_ms,
    model_size_bytes,
    flops_per_sample,
    total_flops,
    extra_metrics=None,
):
    """
    Save:
      1. Per-class classification report
      2. Summary metrics for this model

    Existing files are overwritten on every new run.
    """

    # -------------------------
    # Classification report
    # -------------------------

    report = classification_report(
        y_true,
        y_pred,
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )

    report_df = pd.DataFrame(report).transpose()

    report_path = os.path.join(
        RESULTS_DIR,
        f"{model_name}_classification_report.csv",
    )

    report_df.to_csv(report_path)

    # -------------------------
    # Overall metrics
    # -------------------------

    accuracy = accuracy_score(y_true, y_pred)

    precision = precision_score(
        y_true,
        y_pred,
        average="weighted",
        zero_division=0,
    )

    recall = recall_score(
        y_true,
        y_pred,
        average="weighted",
        zero_division=0,
    )

    f1 = f1_score(
        y_true,
        y_pred,
        average="weighted",
        zero_division=0,
    )

    metrics = {
        "Model": model_name,
        "Accuracy": accuracy,
        "Precision_weighted": precision,
        "Recall_weighted": recall,
        "F1_weighted": f1,
        "Training_time_seconds": train_time,
        "Inference_time_total_seconds": infer_time,
        "Inference_time_per_sample_ms": infer_time_per_sample_ms,
        "Model_size_bytes": model_size_bytes,
        "Model_size_MB": model_size_bytes / (1024 ** 2),
        "FLOPs_per_sample_approx": flops_per_sample,
        "Total_FLOPs_test_approx": total_flops,
        "Number_test_samples": len(y_true),
    }

    if extra_metrics:
        metrics.update(extra_metrics)

    metrics_df = pd.DataFrame([metrics])

    metrics_path = os.path.join(
        RESULTS_DIR,
        f"{model_name}_metrics.csv",
    )

    metrics_df.to_csv(
        metrics_path,
        index=False,
    )

    print(f"Saved classification report -> {report_path}")
    print(f"Saved model metrics         -> {metrics_path}")

    return metrics


# =========================
# FLOPs calculations
# =========================

def compute_rf_flops(model, n_samples):
    from collections import deque

    depths = []

    for est in model.estimators_:
        tree = est.tree_

        children_left = tree.children_left
        children_right = tree.children_right

        max_depth = 0

        queue = deque([(0, 1)])

        while queue:
            node_id, depth = queue.popleft()

            max_depth = max(max_depth, depth)

            left = children_left[node_id]
            right = children_right[node_id]

            if left != right:
                queue.append((left, depth + 1))
                queue.append((right, depth + 1))

        depths.append(max_depth)

    avg_depth = float(np.mean(depths)) if depths else 0.0

    flops_per_sample = len(model.estimators_) * avg_depth
    total_flops = flops_per_sample * n_samples

    return flops_per_sample, total_flops


def compute_xgb_flops(model, n_samples):

    params = model.get_params()

    n_estimators = params.get("n_estimators", 0)
    max_depth = params.get("max_depth", 0)

    flops_per_sample = n_estimators * max_depth
    total_flops = flops_per_sample * n_samples

    return flops_per_sample, total_flops


def compute_svm_flops(model, n_features, n_samples):
    """
    Approximate inference FLOPs for a kernel SVM (RBF by default):

    Per support vector:
        2*n_features multiplications
        + approximately 1 kernel operation

    Total number of support vectors is used as
    a conservative estimate.
    """

    n_sv = model.support_vectors_.shape[0]

    flops_per_sample = n_sv * (2 * n_features + 1)

    total_flops = flops_per_sample * n_samples

    return flops_per_sample, total_flops


# =========================
# XGBoost
# =========================

def train_xgboost(
    X_train,
    y_train,
    X_test,
    y_test,
    class_names,
):

    num_classes = len(class_names)

    xgb_clf = XGBClassifier(
        n_estimators=200,
        learning_rate=0.05,
        max_depth=8,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        num_class=num_classes,
        eval_metric="mlogloss",
        tree_method="hist",
        random_state=42,
        n_jobs=-1,
    )

    # -------------------------
    # Training
    # -------------------------

    t0 = time.perf_counter()

    xgb_clf.fit(
        X_train,
        y_train,
    )

    train_time = time.perf_counter() - t0

    # -------------------------
    # Inference
    # -------------------------

    t0 = time.perf_counter()

    y_pred = xgb_clf.predict(X_test)

    infer_time = time.perf_counter() - t0

    n_test_samples = X_test.shape[0]

    infer_time_per_sample_ms = (
        infer_time / n_test_samples
    ) * 1000

    # -------------------------
    # Classification report
    # -------------------------

    print("\n=== XGBoost Classification Report ===")

    print(
        classification_report(
            y_test,
            y_pred,
            target_names=class_names,
            zero_division=0,
        )
    )

    # -------------------------
    # Confusion matrix
    # -------------------------

    plot_confusion_matrix(
        y_test,
        y_pred,
        class_names,
        title="Confusion Matrix of XGBoost Intrusion Detection",
        save_path=os.path.join(
            RESULTS_DIR,
            "confusion_matrix_xgboost.png",
        ),
    )

    # -------------------------
    # Computational metrics
    # -------------------------

    model_size_bytes = compute_model_size_bytes(xgb_clf)

    flops_per_sample, total_flops = compute_xgb_flops(
        xgb_clf,
        n_samples=n_test_samples,
    )

    print("\n=== XGBoost Metrics ===")

    print(
        f"Training time              : "
        f"{train_time:.3f} s"
    )

    print(
        f"Inference time (total)     : "
        f"{infer_time:.3f} s "
        f"(on {n_test_samples} samples)"
    )

    print(
        f"Inference time (per sample): "
        f"{infer_time_per_sample_ms:.4f} ms"
    )

    print(
        f"Model size                 : "
        f"{model_size_bytes / (1024 ** 2):.3f} MB"
    )

    print(
        f"FLOPs per sample           : "
        f"{flops_per_sample:.1f} (approx.)"
    )

    print(
        f"Total FLOPs (test)         : "
        f"{total_flops:.1f} (approx.)"
    )

    metrics = save_results(
        model_name="xgboost",
        y_true=y_test,
        y_pred=y_pred,
        class_names=class_names,
        train_time=train_time,
        infer_time=infer_time,
        infer_time_per_sample_ms=infer_time_per_sample_ms,
        model_size_bytes=model_size_bytes,
        flops_per_sample=flops_per_sample,
        total_flops=total_flops,
    )

    return xgb_clf, metrics


# =========================
# Random Forest
# =========================

def train_random_forest(
    X_train,
    y_train,
    X_test,
    y_test,
    class_names,
):

    rf_clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=2,
        min_samples_leaf=1,
        max_features="sqrt",
        n_jobs=-1,
        random_state=42,
    )

    # -------------------------
    # Training
    # -------------------------

    t0 = time.perf_counter()

    rf_clf.fit(
        X_train,
        y_train,
    )

    train_time = time.perf_counter() - t0

    # -------------------------
    # Inference
    # -------------------------

    t0 = time.perf_counter()

    y_pred = rf_clf.predict(X_test)

    infer_time = time.perf_counter() - t0

    n_test_samples = X_test.shape[0]

    infer_time_per_sample_ms = (
        infer_time / n_test_samples
    ) * 1000

    # -------------------------
    # Classification report
    # -------------------------

    print("\n=== Random Forest Classification Report ===")

    print(
        classification_report(
            y_test,
            y_pred,
            target_names=class_names,
            zero_division=0,
        )
    )

    # -------------------------
    # Confusion matrix
    # -------------------------

    plot_confusion_matrix(
        y_test,
        y_pred,
        class_names,
        title="Confusion Matrix of Random Forest Intrusion Detection",
        save_path=os.path.join(
            RESULTS_DIR,
            "confusion_matrix_rf.png",
        ),
    )

    # -------------------------
    # Computational metrics
    # -------------------------

    model_size_bytes = compute_model_size_bytes(rf_clf)

    flops_per_sample, total_flops = compute_rf_flops(
        rf_clf,
        n_samples=n_test_samples,
    )

    print("\n=== Random Forest Metrics ===")

    print(
        f"Training time              : "
        f"{train_time:.3f} s"
    )

    print(
        f"Inference time (total)     : "
        f"{infer_time:.3f} s "
        f"(on {n_test_samples} samples)"
    )

    print(
        f"Inference time (per sample): "
        f"{infer_time_per_sample_ms:.4f} ms"
    )

    print(
        f"Model size                 : "
        f"{model_size_bytes / (1024 ** 2):.3f} MB"
    )

    print(
        f"FLOPs per sample           : "
        f"{flops_per_sample:.1f} (approx.)"
    )

    print(
        f"Total FLOPs (test)         : "
        f"{total_flops:.1f} (approx.)"
    )

    metrics = save_results(
        model_name="random_forest",
        y_true=y_test,
        y_pred=y_pred,
        class_names=class_names,
        train_time=train_time,
        infer_time=infer_time,
        infer_time_per_sample_ms=infer_time_per_sample_ms,
        model_size_bytes=model_size_bytes,
        flops_per_sample=flops_per_sample,
        total_flops=total_flops,
    )

    return rf_clf, metrics


# =========================
# SVM
# =========================

def train_svm(
    X_train,
    y_train,
    X_test,
    y_test,
    class_names,
):

    """
    SVM with RBF kernel.

    Same settings as the reproduction:
    C=10.0
    gamma="scale"
    decision_function_shape="ovr"
    probability=False
    cache_size=2000
    random_state=42
    """

    svm_clf = SVC(
        kernel="rbf",
        C=10.0,
        gamma="scale",
        decision_function_shape="ovr",
        probability=False,
        cache_size=2000,
        random_state=42,
    )

    # -------------------------
    # Training
    # -------------------------

    t0 = time.perf_counter()

    svm_clf.fit(
        X_train,
        y_train,
    )

    train_time = time.perf_counter() - t0

    # -------------------------
    # Inference
    # -------------------------

    t0 = time.perf_counter()

    y_pred = svm_clf.predict(X_test)

    infer_time = time.perf_counter() - t0

    n_test_samples = X_test.shape[0]
    n_features = X_test.shape[1]

    infer_time_per_sample_ms = (
        infer_time / n_test_samples
    ) * 1000

    # -------------------------
    # Classification report
    # -------------------------

    print("\n=== SVM Classification Report ===")

    print(
        classification_report(
            y_test,
            y_pred,
            target_names=class_names,
            zero_division=0,
        )
    )

    # -------------------------
    # Confusion matrix
    # -------------------------

    plot_confusion_matrix(
        y_test,
        y_pred,
        class_names,
        title="Confusion Matrix of SVM Intrusion Detection",
        save_path=os.path.join(
            RESULTS_DIR,
            "confusion_matrix_svm.png",
        ),
    )

    # -------------------------
    # Computational metrics
    # -------------------------

    model_size_bytes = compute_model_size_bytes(svm_clf)

    flops_per_sample, total_flops = compute_svm_flops(
        svm_clf,
        n_features=n_features,
        n_samples=n_test_samples,
    )

    print("\n=== SVM Metrics ===")

    print(
        f"Training time              : "
        f"{train_time:.3f} s"
    )

    print(
        f"Inference time (total)     : "
        f"{infer_time:.3f} s "
        f"(on {n_test_samples} samples)"
    )

    print(
        f"Inference time (per sample): "
        f"{infer_time_per_sample_ms:.4f} ms"
    )

    print(
        f"Model size                 : "
        f"{model_size_bytes / (1024 ** 2):.3f} MB"
    )

    print(
        f"FLOPs per sample           : "
        f"{flops_per_sample:.1f} (approx.)"
    )

    print(
        f"Total FLOPs (test)         : "
        f"{total_flops:.1f} (approx.)"
    )

    print(
        f"Support vectors (total)    : "
        f"{svm_clf.support_vectors_.shape[0]}"
    )

    print(
        f"Support vectors per class  : "
        f"{svm_clf.n_support_}"
    )

    # Convert support vectors per class into a
    # string so it saves cleanly into the CSV.
    support_vectors_per_class = ",".join(
        map(str, svm_clf.n_support_.tolist())
    )

    metrics = save_results(
        model_name="svm",
        y_true=y_test,
        y_pred=y_pred,
        class_names=class_names,
        train_time=train_time,
        infer_time=infer_time,
        infer_time_per_sample_ms=infer_time_per_sample_ms,
        model_size_bytes=model_size_bytes,
        flops_per_sample=flops_per_sample,
        total_flops=total_flops,
        extra_metrics={
            "Support_vectors_total":
                svm_clf.support_vectors_.shape[0],

            "Support_vectors_per_class":
                support_vectors_per_class,
        },
    )

    return svm_clf, metrics


# =========================
# Main
# =========================

if __name__ == "__main__":

    data_path = r"data/CIC_IoMT_2024_WiFi_MQTT_test.csv"

    (
        X_train_scaled,
        X_test_scaled,
        y_train_enc,
        y_test_enc,
        label_enc,
    ) = load_and_preprocess(data_path)

    class_names = list(label_enc.classes_)

    all_results = []

    # =====================
    # XGBoost
    # =====================

    print("\n")
    print("=" * 70)
    print("STARTING XGBOOST")
    print("=" * 70)

    xgb_model, xgb_metrics = train_xgboost(
        X_train_scaled,
        y_train_enc,
        X_test_scaled,
        y_test_enc,
        class_names,
    )

    all_results.append(xgb_metrics)

    print("\nXGBoost completed and results saved.")


    # =====================
    # Random Forest
    # =====================

    print("\n")
    print("=" * 70)
    print("STARTING RANDOM FOREST")
    print("=" * 70)

    rf_model, rf_metrics = train_random_forest(
        X_train_scaled,
        y_train_enc,
        X_test_scaled,
        y_test_enc,
        class_names,
    )

    all_results.append(rf_metrics)

    print("\nRandom Forest completed and results saved.")


    # =====================
    # SVM
    # =====================

    print("\n")
    print("=" * 70)
    print("STARTING SVM")
    print("=" * 70)

    svm_model, svm_metrics = train_svm(
        X_train_scaled,
        y_train_enc,
        X_test_scaled,
        y_test_enc,
        class_names,
    )

    all_results.append(svm_metrics)

    print("\nSVM completed and results saved.")


    # =====================
    # Combined results
    # =====================

    all_results_df = pd.DataFrame(all_results)

    combined_results_path = os.path.join(
        RESULTS_DIR,
        "all_model_results.csv",
    )

    all_results_df.to_csv(
        combined_results_path,
        index=False,
    )

    print("\n")
    print("=" * 70)
    print("ALL EXPERIMENTS COMPLETED")
    print("=" * 70)

    print(
        f"\nCombined results saved -> "
        f"{combined_results_path}"
    )

    print(
        f"All confusion matrices and classification "
        f"reports are in -> {RESULTS_DIR}/"
    )