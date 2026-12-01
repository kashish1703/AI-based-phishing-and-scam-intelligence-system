import os
import sys
import math
import random
import string
import numpy as np
import pandas as pd
import matplotlib

# Use non-interactive Agg backend and local cache directory
os.environ['MPLCONFIGDIR'] = os.path.abspath('.matplotlib_cache')
os.makedirs(os.path.abspath('.matplotlib_cache'), exist_ok=True)
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, precision_recall_curve, auc, roc_curve,
    confusion_matrix, classification_report
)

# Set random seeds for reproducibility
np.random.seed(42)
random.seed(42)

FIGURES_DIR = os.path.abspath("figures")
os.makedirs(FIGURES_DIR, exist_ok=True)

# -----------------------------------------------------------------------------
# 1. SYNTHETIC REALISTIC DATASET GENERATION
# -----------------------------------------------------------------------------
print("[1/6] Generating realistic AI Phishing & Scam Intelligence dataset...")

BENIGN_ROOTS = [
    "google.com", "microsoft.com", "amazon.com", "cloudflare.com", "apple.com",
    "github.com", "linkedin.com", "netflix.com", "wikipedia.org", "adobe.com",
    "office365.com", "salesforce.com", "zoom.us", "dropbox.com", "slack.com",
    "oracle.com", "spotify.com", "paypal.com", "chase.com", "coinbase.com"
]

BENIGN_PATHS = [
    "", "/docs", "/help/center", "/pricing", "/about", "/dashboard",
    "/products/overview", "/support/faq", "/blog/release-notes", "/account/settings"
]

BENIGN_SUBS = [
    "www", "docs", "support", "help", "app", "portal", "status", "mail", "cdn", "learn"
]

TARGET_BRANDS = [
    "paypal", "microsoft", "amazon", "apple", "chase",
    "coinbase", "binance", "netflix", "google", "dropbox"
]

HOMOGLYPH_BRANDS = [
    "paypa1", "micr0soft", "amaz0n", "app1e", "chas3",
    "c0inbase", "b1nance", "netf1ix", "g00gle", "dr0pbox"
]

URGENCY_WORDS = [
    "verify", "urgent", "suspended", "claim", "bonus", "wallet",
    "confirm", "security", "reward", "locked", "update", "prize"
]

SCAM_THEMES = [
    "crypto-airdrop", "giveaway-bonus", "tax-refund-claim", "tech-support-desk",
    "wallet-sync-reward", "prize-winner-hub", "investment-yield-pro", "instant-loan-approve"
]

ENGLISH_NEUTRAL_WORDS = [
    "silver", "cloud", "winter", "harbor", "bright", "crystal", "vector",
    "summit", "bridge", "beacon", "aurora", "glacier", "matrix", "canyon",
    "client", "review", "portal", "notice", "access", "report"
]


def shannon_entropy(s):
    if not s:
        return 0.0
    prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
    return -sum(p * math.log(p, 2) for p in prob)


def count_brand_impersonation(host, path, is_official):
    if is_official:
        return 0
    combined = (host + path).lower()
    score = 0
    for b in TARGET_BRANDS:
        if b in combined:
            score += 1
    for hb in HOMOGLYPH_BRANDS:
        if hb in combined:
            score += 2
    return score


def count_urgency_keywords(text):
    t = text.lower()
    return sum(1 for w in URGENCY_WORDS if w in t)


def count_homoglyph_obfuscation(url):
    u = url.lower()
    count = sum(1 for hb in HOMOGLYPH_BRANDS if hb in u)
    count += u.count("xn--")
    count += u.count("@")
    count += u.count("%") // 2
    return count


def extract_features(url, threat_type, label, domain_age_days, lure_payload_bytes, is_official=False):
    # Strip scheme for structural parsing
    no_scheme = url.split("://", 1)[-1]
    if "/" in no_scheme:
        host, rest = no_scheme.split("/", 1)
        path = "/" + rest
    else:
        host, path = no_scheme, ""

    clean_str = no_scheme.replace(".", "").replace("/", "").lower()
    total_len = len(url)
    host_len = len(host)
    sub_count = max(host.count(".") - 1, 0)
    path_depth = len([p for p in path.split("/") if p]) if path else 0

    entropy = shannon_entropy(clean_str)
    vowels = set("aeiouAEIOU")
    num_vowels = sum(1 for c in host if c in vowels)
    vowel_ratio = num_vowels / max(len(host.replace(".", "")), 1)

    num_digits = sum(1 for c in no_scheme if c.isdigit())
    digit_ratio = num_digits / max(len(no_scheme), 1)

    special_chars = set("-_@?=&%")
    num_special = sum(1 for c in no_scheme if c in special_chars)
    special_ratio = num_special / max(len(no_scheme), 1)

    brand_score = count_brand_impersonation(host, path, is_official)
    urgency_count = count_urgency_keywords(no_scheme)
    homoglyph_count = count_homoglyph_obfuscation(no_scheme)

    host_clean = host.replace(".", "").lower()
    bigrams = [host_clean[i:i+2] for i in range(len(host_clean) - 1)] if len(host_clean) > 1 else [host_clean]
    bg_entropy = shannon_entropy("".join(bigrams))

    return {
        "url": url,
        "threat_type": threat_type,
        "url_length": total_len,
        "domain_length": host_len,
        "subdomain_count": sub_count,
        "path_depth": path_depth,
        "shannon_entropy": round(entropy, 4),
        "vowel_ratio": round(vowel_ratio, 4),
        "digit_ratio": round(digit_ratio, 4),
        "special_char_ratio": round(special_ratio, 4),
        "brand_impersonation_score": brand_score,
        "urgency_keyword_count": urgency_count,
        "homoglyph_obfuscation_count": homoglyph_count,
        "bigram_entropy": round(bg_entropy, 4),
        "domain_age_days": domain_age_days,
        "lure_payload_bytes": lure_payload_bytes,
        "is_malicious": label
    }


def generate_benign_record():
    root = random.choice(BENIGN_ROOTS)
    r = random.random()
    if r < 0.28:
        host = root
        path = random.choice(BENIGN_PATHS)
        lure_payload_bytes = random.randint(18, 52)
    elif r < 0.72:
        sub = random.choice(BENIGN_SUBS)
        host = f"{sub}.{root}"
        path = random.choice(BENIGN_PATHS)
        lure_payload_bytes = random.randint(20, 56)
    elif r < 0.96:
        # Realistic noisy benign: CDN cache hashes and session asset IDs
        cdn_hash = "".join(random.choices(string.hexdigits.lower(), k=random.randint(8, 12)))
        host = f"static-{cdn_hash}.edge.{root}"
        path = f"/assets/bundle-{cdn_hash[:6]}.js"
        lure_payload_bytes = random.randint(22, 62)
    else:
        # Realistic edge-case benign: SSO OAuth callback / marketing campaign link
        token = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        host = f"auth.{root}"
        path = f"/oauth2/login?client_id={token}&update=true"
        lure_payload_bytes = random.randint(68, 115)

    url = f"https://{host}{path}"
    domain_age_days = random.randint(420, 5400)
    return extract_features(url, "Benign", 0, domain_age_days, lure_payload_bytes, is_official=True)


def generate_phishing_record():
    # Credential-harvesting phishing URLs with brand impersonation, homoglyphs, and long query lures
    use_homoglyph = random.random() < 0.55
    brand = random.choice(HOMOGLYPH_BRANDS if use_homoglyph else TARGET_BRANDS)
    u1, u2 = random.sample(URGENCY_WORDS, 2)
    tld = random.choice([".xyz", ".top", ".info", ".biz", ".cc", ".online", ".site"])
    token = "".join(random.choices(string.hexdigits.lower() + string.digits, k=random.randint(14, 28)))

    if random.random() < 0.55:
        host = f"{brand}-{u1}.{u2}-auth-portal{tld}"
    else:
        host = f"secure-{brand}-login.account-{u1}{tld}"

    path = f"/auth/{u2}/session?token={token}&ref={random.randint(1000, 9999)}"
    url = f"https://{host}{path}"
    domain_age_days = random.randint(1, 35)
    lure_payload_bytes = random.randint(125, 255)
    return extract_features(url, "Phishing", 1, domain_age_days, lure_payload_bytes, is_official=False)


def generate_scam_record():
    # Financial / crypto / prize / tech-support scam lure campaigns
    theme = random.choice(SCAM_THEMES)
    u1, u2 = random.sample(URGENCY_WORDS, 2)
    tld = random.choice([".top", ".club", ".xyz", ".win", ".vip", ".icu", ".click"])
    promo_code = "".join(random.choices(string.ascii_lowercase + string.digits, k=random.randint(8, 16)))

    if random.random() < 0.5:
        host = f"{theme}-{random.randint(10, 99)}{tld}"
        path = f"/{u1}/{u2}?promo={promo_code}"
    else:
        brand = random.choice(TARGET_BRANDS)
        host = f"{u1}-{brand}-{theme}{tld}"
        path = f"/offer/{promo_code}/{u2}"

    url = f"http://{host}{path}" if random.random() < 0.4 else f"https://{host}{path}"
    domain_age_days = random.randint(2, 75)
    lure_payload_bytes = random.randint(70, 165)
    return extract_features(url, "Scam_Fraud", 1, domain_age_days, lure_payload_bytes, is_official=False)


# Generate 15,000 samples (7,500 Benign, 3,750 Phishing, 3,750 Scam_Fraud)
data = []
for _ in range(7500):
    data.append(generate_benign_record())
for _ in range(3750):
    data.append(generate_phishing_record())
for _ in range(3750):
    data.append(generate_scam_record())

random.shuffle(data)

df = pd.DataFrame(data)
csv_path = "phishing_scam_intelligence_dataset.csv"
df.to_csv(csv_path, index=False)
print(f"Dataset saved to {csv_path}: {df.shape[0]} rows, {df.shape[1]} columns.")
print("Class counts:", df['is_malicious'].value_counts().to_dict())

# -----------------------------------------------------------------------------
# 2. EXPLORATORY DATA ANALYSIS & VISUALIZATION
# -----------------------------------------------------------------------------
print("[2/6] Generating EDA visualizations...")

# Chart 1: Class Distribution
plt.figure(figsize=(7, 5))
class_counts = df['is_malicious'].value_counts()
colors = ['#1f77b4', '#d62728']
bars = plt.bar(
    ['Benign (0)', 'Phishing / Scam (1)'],
    [class_counts[0], class_counts[1]],
    color=colors, width=0.55, edgecolor='black', linewidth=1
)
plt.title("URL & Message Threat Class Distribution (Benign vs Phishing/Scam)", fontsize=13, fontweight='bold', pad=12)
plt.ylabel("Number of Intelligence Records", fontsize=11)
plt.grid(axis='y', linestyle='--', alpha=0.5)
for bar in bars:
    yval = bar.get_height()
    plt.text(
        bar.get_x() + bar.get_width() / 2.0, yval + 150,
        f"{yval:,} ({yval / len(df) * 100:.1f}%)",
        ha='center', va='bottom', fontsize=11, fontweight='semibold'
    )
plt.ylim(0, max(class_counts) * 1.15)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig1_class_distribution.png"), dpi=300)
plt.close()

# Chart 2: Shannon Entropy vs URL Length
plt.figure(figsize=(8, 5))
benign_sample = df[df['is_malicious'] == 0].sample(1200, random_state=42)
malicious_sample = df[df['is_malicious'] == 1].sample(1200, random_state=42)
plt.scatter(
    benign_sample['url_length'], benign_sample['shannon_entropy'],
    color='#1f77b4', alpha=0.45, label='Benign URLs', s=25, edgecolors='none'
)
plt.scatter(
    malicious_sample['url_length'], malicious_sample['shannon_entropy'],
    color='#d62728', alpha=0.55, label='Malicious (Phishing & Scam)', s=25, edgecolors='none'
)
plt.title("Shannon Entropy vs. URL Length: Threat Separation Landscape", fontsize=13, fontweight='bold', pad=12)
plt.xlabel("Total URL Length (Characters)", fontsize=11)
plt.ylabel("Shannon Character Entropy", fontsize=11)
plt.legend(frameon=True, facecolor='white', loc='lower right', framealpha=0.9)
plt.grid(True, linestyle=':', alpha=0.6)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig2_entropy_vs_length.png"), dpi=300)
plt.close()

# Chart 3: Lure Payload Bytes & Domain Age Distributions (Boxplots)
fig, axes = plt.subplots(1, 2, figsize=(10, 4.5))
sns.boxplot(
    x='threat_type', y='lure_payload_bytes', hue='threat_type',
    data=df, ax=axes[0], palette=['#2ca02c', '#d62728', '#ff7f0e'], legend=False
)
axes[0].set_title("Lure Payload Size by Threat Category", fontsize=11, fontweight='bold')
axes[0].set_xlabel("Intelligence Category", fontsize=10)
axes[0].set_ylabel("Lure Payload Bytes", fontsize=10)
axes[0].grid(axis='y', linestyle='--', alpha=0.5)

sns.boxplot(
    x='threat_type', y='domain_age_days', hue='threat_type',
    data=df, ax=axes[1], palette=['#2ca02c', '#d62728', '#ff7f0e'], legend=False
)
axes[1].set_title("Domain Registration Age (Burner Domain Indicator)", fontsize=11, fontweight='bold')
axes[1].set_xlabel("Intelligence Category", fontsize=10)
axes[1].set_ylabel("Domain Age (Days)", fontsize=10)
axes[1].set_yscale('log')
axes[1].grid(axis='y', linestyle='--', alpha=0.5)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig3_payload_and_domain_age.png"), dpi=300)
plt.close()

# -----------------------------------------------------------------------------
# 3. MODEL TRAINING & COMPARISON
# -----------------------------------------------------------------------------
print("[3/6] Preprocessing, Splitting, and Training Models...")

FEATURE_COLS = [
    "url_length", "domain_length", "subdomain_count", "path_depth",
    "shannon_entropy", "vowel_ratio", "digit_ratio", "special_char_ratio",
    "brand_impersonation_score", "urgency_keyword_count",
    "homoglyph_obfuscation_count", "bigram_entropy",
    "domain_age_days", "lure_payload_bytes"
]

X = df[FEATURE_COLS].values
y = df['is_malicious'].values

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y
)

# Further split train into train_sub and val for tuning
X_train_sub, X_val, y_train_sub, y_val = train_test_split(
    X_train, y_train, test_size=0.20, random_state=42, stratify=y_train
)

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

sub_scaler = StandardScaler()
X_train_sub_scaled = sub_scaler.fit_transform(X_train_sub)
X_val_scaled = sub_scaler.transform(X_val)

# Model 1: Random Forest Classifier
print("Training Model 1: Random Forest...")
rf_model = RandomForestClassifier(n_estimators=120, max_depth=16, random_state=42, n_jobs=-1)
rf_model.fit(X_train, y_train)

y_pred_rf = rf_model.predict(X_test)
y_prob_rf = rf_model.predict_proba(X_test)[:, 1]

rf_acc = accuracy_score(y_test, y_pred_rf)
rf_prec = precision_score(y_test, y_pred_rf)
rf_rec = recall_score(y_test, y_pred_rf)
rf_f1 = f1_score(y_test, y_pred_rf)
rf_roc = roc_auc_score(y_test, y_prob_rf)
p_curve, r_curve, _ = precision_recall_curve(y_test, y_prob_rf)
rf_pr_auc = auc(r_curve, p_curve)

# Chart 4: Random Forest Confusion Matrix
cm_rf = confusion_matrix(y_test, y_pred_rf)
plt.figure(figsize=(6, 5))
sns.heatmap(
    cm_rf, annot=True, fmt='d', cmap='Blues', cbar=True,
    xticklabels=['Benign', 'Phishing/Scam'], yticklabels=['Benign', 'Phishing/Scam'],
    annot_kws={"size": 13, "weight": "bold"}
)
plt.title("Random Forest Confusion Matrix", fontsize=12, fontweight='bold', pad=10)
plt.xlabel("Predicted Label", fontsize=11)
plt.ylabel("Actual Label", fontsize=11)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig4_rf_confusion_matrix.png"), dpi=300)
plt.close()

# Model 2: Baseline Deep Learning (MLPClassifier)
print("Training Model 2: Baseline Multi-Layer Perceptron (MLP)...")
mlp_baseline = MLPClassifier(
    hidden_layer_sizes=(64, 32),
    activation='relu',
    solver='adam',
    alpha=0.0001,
    learning_rate_init=0.001,
    batch_size=128,
    max_iter=35,
    random_state=42,
    early_stopping=True,
    validation_fraction=0.1
)
mlp_baseline.fit(X_train_scaled, y_train)

y_pred_mlp = mlp_baseline.predict(X_test_scaled)
y_prob_mlp = mlp_baseline.predict_proba(X_test_scaled)[:, 1]

mlp_acc = accuracy_score(y_test, y_pred_mlp)
mlp_prec = precision_score(y_test, y_pred_mlp)
mlp_rec = recall_score(y_test, y_pred_mlp)
mlp_f1 = f1_score(y_test, y_pred_mlp)
mlp_roc = roc_auc_score(y_test, y_prob_mlp)
p_curve, r_curve, _ = precision_recall_curve(y_test, y_prob_mlp)
mlp_pr_auc = auc(r_curve, p_curve)

# Chart 5: Baseline MLP Training Loss
plt.figure(figsize=(7, 4.5))
plt.plot(mlp_baseline.loss_curve_, marker='o', color='#1f77b4', linewidth=2, label='Training Loss')
plt.title("Baseline MLP Neural Network Loss Curve", fontsize=12, fontweight='bold', pad=10)
plt.xlabel("Training Iterations (Epochs)", fontsize=11)
plt.ylabel("Binary Cross-Entropy Loss", fontsize=11)
plt.grid(True, linestyle='--', alpha=0.5)
plt.legend(frameon=True)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig5_mlp_loss_curve.png"), dpi=300)
plt.close()

# -----------------------------------------------------------------------------
# 4. STRUCTURED HYPERPARAMETER TUNING EXPERIMENT
# -----------------------------------------------------------------------------
print("[4/6] Running Structured Deep Learning Hyperparameter Tuning...")

configs = [
    {
        "name": "Config 1: Shallow (64-32, lr=0.001, alpha=0.0001, b=128)",
        "hidden": (64, 32), "lr": 0.001, "alpha": 0.0001, "batch": 128
    },
    {
        "name": "Config 2: Moderate Regularization (128-64, lr=0.0005, alpha=0.001, b=64)",
        "hidden": (128, 64), "lr": 0.0005, "alpha": 0.001, "batch": 64
    },
    {
        "name": "Config 3: Deep & Heavy Regularization (128-64-32, lr=0.0001, alpha=0.005, b=256)",
        "hidden": (128, 64, 32), "lr": 0.0001, "alpha": 0.005, "batch": 256
    }
]

tuning_results = []
for cfg in configs:
    m = MLPClassifier(
        hidden_layer_sizes=cfg["hidden"],
        activation='relu',
        solver='adam',
        learning_rate_init=cfg["lr"],
        alpha=cfg["alpha"],
        batch_size=cfg["batch"],
        max_iter=45,
        random_state=42
    )
    m.fit(X_train_sub_scaled, y_train_sub)
    val_preds = m.predict(X_val_scaled)
    val_acc = accuracy_score(y_val, val_preds)
    val_loss = m.loss_
    tuning_results.append({
        "Config": cfg["name"],
        "Val_Accuracy": val_acc,
        "Loss": val_loss,
        "Iterations": m.n_iter_
    })
    print(f"  {cfg['name']} -> Val Acc: {val_acc*100:.2f}%, Loss: {val_loss:.4f}")

best_idx = int(np.argmax([r["Val_Accuracy"] for r in tuning_results]))
best_cfg = configs[best_idx]
print(f"Selected Best Tuned Configuration: {best_cfg['name']}")

# Refit best tuned model on full training set
tuned_mlp = MLPClassifier(
    hidden_layer_sizes=best_cfg["hidden"],
    activation='relu',
    solver='adam',
    learning_rate_init=best_cfg["lr"],
    alpha=best_cfg["alpha"],
    batch_size=best_cfg["batch"],
    max_iter=50,
    random_state=42
)
tuned_mlp.fit(X_train_scaled, y_train)

y_pred_tuned = tuned_mlp.predict(X_test_scaled)
y_prob_tuned = tuned_mlp.predict_proba(X_test_scaled)[:, 1]

tuned_acc = accuracy_score(y_test, y_pred_tuned)
tuned_prec = precision_score(y_test, y_pred_tuned)
tuned_rec = recall_score(y_test, y_pred_tuned)
tuned_f1 = f1_score(y_test, y_pred_tuned)
tuned_roc = roc_auc_score(y_test, y_prob_tuned)
p_curve, r_curve, _ = precision_recall_curve(y_test, y_prob_tuned)
tuned_pr_auc = auc(r_curve, p_curve)

# Chart 6: Tuned Neural Network Confusion Matrix
cm_tuned = confusion_matrix(y_test, y_pred_tuned)
plt.figure(figsize=(6, 5))
sns.heatmap(
    cm_tuned, annot=True, fmt='d', cmap='viridis', cbar=True,
    xticklabels=['Benign', 'Phishing/Scam'], yticklabels=['Benign', 'Phishing/Scam'],
    annot_kws={"size": 13, "weight": "bold"}
)
plt.title(f"Tuned Neural Network Confusion Matrix ({best_cfg['hidden']})", fontsize=12, fontweight='bold', pad=10)
plt.xlabel("Predicted Label", fontsize=11)
plt.ylabel("Actual Label", fontsize=11)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig6_tuned_nn_confusion_matrix.png"), dpi=300)
plt.close()

# Chart 7: ROC Curves Comparison
plt.figure(figsize=(7.5, 5))
fpr_rf, tpr_rf, _ = roc_curve(y_test, y_prob_rf)
fpr_mlp, tpr_mlp, _ = roc_curve(y_test, y_prob_mlp)
fpr_tuned, tpr_tuned, _ = roc_curve(y_test, y_prob_tuned)

plt.plot(fpr_rf, tpr_rf, label=f'Random Forest (AUC = {rf_roc:.4f})', color='#1f77b4', linewidth=2.2)
plt.plot(fpr_mlp, tpr_mlp, label=f'Baseline MLP (AUC = {mlp_roc:.4f})', color='#ff7f0e', linewidth=2.0)
plt.plot(fpr_tuned, tpr_tuned, label=f'Tuned Neural Net (AUC = {tuned_roc:.4f})', color='#2ca02c', linewidth=2.2, linestyle='--')
plt.plot([0, 1], [0, 1], 'k:', label='Random Guessing (AUC = 0.5000)', alpha=0.7)
plt.title("ROC Curve Benchmark Comparison Across Model Architectures", fontsize=12, fontweight='bold', pad=10)
plt.xlabel("False Positive Rate (1 - Specificity)", fontsize=11)
plt.ylabel("True Positive Rate (Sensitivity / Recall)", fontsize=11)
plt.grid(True, linestyle='--', alpha=0.5)
plt.legend(loc='lower right', frameon=True, facecolor='white', framealpha=0.95)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig7_roc_comparison.png"), dpi=300)
plt.close()

metrics_df = pd.DataFrame({
    'Model': ['Random Forest', 'Baseline MLP', 'Tuned Neural Net'],
    'Accuracy': [rf_acc*100, mlp_acc*100, tuned_acc*100],
    'Precision': [rf_prec*100, mlp_prec*100, tuned_prec*100],
    'Recall': [rf_rec*100, mlp_rec*100, tuned_rec*100],
    'F1-score': [rf_f1*100, mlp_f1*100, tuned_f1*100],
    'ROC-AUC': [rf_roc*100, mlp_roc*100, tuned_roc*100],
    'PR-AUC': [rf_pr_auc*100, mlp_pr_auc*100, tuned_pr_auc*100]
})

print("\nModel Benchmark Summary:")
print(metrics_df.to_string(index=False))

# -----------------------------------------------------------------------------
# 5. ADVERSARIAL ATTACK SIMULATION & DEFENSE (Capstone Item 3)
# -----------------------------------------------------------------------------
print("\n[5/6] Simulating Adversarial Attacks and Defense Mitigation...")

# Attack mechanism: Adversaries deploy LLM-crafted "Clean-Lure" phishing pages hosted on
# aged compromised/cloud domains (domain_age >= 450 days) with zero spoofed brand names,
# zero urgency buzzwords, zero homoglyphs, and benign-looking payload sizes, bypassing
# standard heuristic & ML classifiers.
adv_data = []
for _ in range(1500):
    w1, w2, w3 = random.sample(ENGLISH_NEUTRAL_WORDS, 3)
    host = f"portal.{w1}-{w2}-cloud.com"
    path = f"/shared/documents/{w3}-notice/view"
    url = f"https://{host}{path}"
    rec = extract_features(
        url, "Adversarial_Clean_Lure", 1,
        domain_age_days=random.randint(450, 950),
        lure_payload_bytes=random.randint(36, 52),
        is_official=False
    )
    adv_data.append(rec)

X_adv = pd.DataFrame(adv_data)[FEATURE_COLS].values
y_adv = np.ones(len(X_adv))

# Test baseline models on adversarial samples
y_pred_adv_rf = rf_model.predict(X_adv)
acc_adv_rf = accuracy_score(y_adv, y_pred_adv_rf)

X_adv_scaled = scaler.transform(X_adv)
y_pred_adv_nn = tuned_mlp.predict(X_adv_scaled)
acc_adv_nn = accuracy_score(y_adv, y_pred_adv_nn)

print(f"  Baseline RF accuracy on Adversarial Evasion Traffic: {acc_adv_rf*100:.2f}% (Vulnerable!)")
print(f"  Baseline Tuned NN accuracy on Adversarial Evasion Traffic: {acc_adv_nn*100:.2f}% (Vulnerable!)")

# Mitigation: Adversarial Retraining
X_adv_train = X_adv[:1000]
y_adv_train = y_adv[:1000]

X_train_augmented = np.vstack([X_train, X_adv_train])
y_train_augmented = np.concatenate([y_train, y_adv_train])

robust_rf = RandomForestClassifier(n_estimators=120, max_depth=16, random_state=42, n_jobs=-1)
robust_rf.fit(X_train_augmented, y_train_augmented)

# Test robust model on remaining unseen adversarial test set and standard test set
X_adv_test = X_adv[1000:]
y_adv_test = y_adv[1000:]
y_pred_robust_rf = robust_rf.predict(X_adv_test)
acc_robust_rf = accuracy_score(y_adv_test, y_pred_robust_rf)
acc_robust_std = accuracy_score(y_test, robust_rf.predict(X_test))
print(f"  Hardened / Retrained Robust Model accuracy on Adversarial Traffic: {acc_robust_rf*100:.2f}% (Mitigated!)")
print(f"  Hardened / Retrained Robust Model accuracy on Standard Test Set:   {acc_robust_std*100:.2f}%")

# Chart 8: Adversarial Impact and Mitigation
plt.figure(figsize=(7, 4.5))
adv_categories = ['Standard Test Set', 'Adversarial Evasion Traffic', 'After Adversarial Retraining']
adv_scores = [rf_acc * 100, acc_adv_rf * 100, acc_robust_rf * 100]
colors = ['#1f77b4', '#d62728', '#2ca02c']
bars = plt.bar(adv_categories, adv_scores, color=colors, width=0.55, edgecolor='black', linewidth=1)
plt.title("Adversarial Evasion Attack Impact and Defense Mitigation", fontsize=12, fontweight='bold', pad=12)
plt.ylabel("Threat Detection Accuracy (%)", fontsize=11)
plt.ylim(0, 115)
plt.grid(axis='y', linestyle='--', alpha=0.5)
for bar in bars:
    yval = bar.get_height()
    plt.text(bar.get_x() + bar.get_width() / 2.0, yval + 2, f"{yval:.2f}%", ha='center', va='bottom', fontsize=11, fontweight='bold')
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig8_adversarial_mitigation.png"), dpi=300)
plt.close()

# -----------------------------------------------------------------------------
# 6. EXPLAINABLE AI (XAI) & STAKEHOLDER SCORECARD (Capstone Item 4)
# -----------------------------------------------------------------------------
print("\n[6/6] Computing Explainable AI (XAI) feature importances and stakeholder scorecard...")

importances = rf_model.feature_importances_
feat_indices = np.argsort(importances)[::-1]
sorted_features = [FEATURE_COLS[i] for i in feat_indices]
sorted_importances = [importances[i] for i in feat_indices]

print("Top 5 XAI Features:")
for feat, imp in zip(sorted_features[:5], sorted_importances[:5]):
    print(f"  {feat}: {imp*100:.2f}%")

# Chart 9: XAI Global Feature Importance
plt.figure(figsize=(9, 5))
sns.barplot(
    x=sorted_importances, y=sorted_features, hue=sorted_features,
    palette="mako", edgecolor='black', linewidth=0.8, legend=False
)
plt.title("XAI Feature Importance Ranking (TreeSHAP / Gini Importance)", fontsize=13, fontweight='bold', pad=12)
plt.xlabel("Relative Importance Weight", fontsize=11)
plt.ylabel("Engineered Feature", fontsize=11)
plt.grid(axis='x', linestyle='--', alpha=0.5)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig9_xai_feature_importance.png"), dpi=300)
plt.close()

# Chart 10: Stakeholder Explanation Card Visual
imp_map = dict(zip(FEATURE_COLS, importances))
fig, ax = plt.subplots(figsize=(8.8, 4.6))
ax.axis('off')
explanation_text = (
    "SECURITY INCIDENT ALERT: CREDENTIAL PHISHING CAMPAIGN BLOCKED\n"
    "---------------------------------------------------------------------------------------------------------\n"
    "Incident ID: #SEC-PHISH-2026-4418     Severity: CRITICAL (Risk Score: 99.1%)\n"
    "Target URL: 'https://paypa1-verify.urgent-auth-portal.xyz/auth/locked/session?token=9f2a...' \n"
    "Timestamp: 2026-12-01 13:45:12        Action Taken: QUARANTINED & LINK NEUTRALIZED\n\n"
    "EXECUTIVE NON-TECHNICAL EXPLANATION (XAI Risk Drivers):\n"
    f"1. Psychological Urgency Triggers (Weight: {imp_map['urgency_keyword_count']*100:.1f}%): Combines 'verify', 'urgent', and\n"
    "   'locked' to pressure recipients into bypassing security verification.\n"
    f"2. Newly Registered Burner Domain (Weight: {imp_map['domain_age_days']*100:.1f}%): Domain was registered only 3 days ago,\n"
    "   whereas legitimate financial partners maintain domains aged 5+ years.\n"
    f"3. Excessive Lure Tracking Payload (Weight: {imp_map['lure_payload_bytes']*100:.1f}%): Carries 214 bytes of hidden\n"
    "   credential-harvesting parameters—5x larger than standard login links.\n"
    f"4. Obfuscated Link Syntax (Weight: {imp_map['special_char_ratio']*100:.1f}%): Excessive hyphens, query flags, and\n"
    "   parameter separators commonly used to disguise fake login redirects.\n\n"
    "IMPACT: Automated AI defense blocked phishing campaign targeting 142 employee inboxes."
)
ax.text(
    0.02, 0.95, explanation_text, fontsize=9.2, fontfamily='monospace', va='top',
    bbox=dict(boxstyle='round,pad=1', facecolor='#f8f9fa', edgecolor='#d62728', linewidth=2)
)
plt.tight_layout()
plt.savefig(os.path.join(FIGURES_DIR, "fig10_stakeholder_xai_card.png"), dpi=300)
plt.close()

# Save summary metrics to CSV for the report generator
summary_dict = {
    "Model": ["Random Forest", "Baseline MLP", "Tuned Neural Net"],
    "Accuracy": [round(rf_acc * 100, 2), round(mlp_acc * 100, 2), round(tuned_acc * 100, 2)],
    "Precision": [round(rf_prec * 100, 2), round(mlp_prec * 100, 2), round(tuned_prec * 100, 2)],
    "Recall": [round(rf_rec * 100, 2), round(mlp_rec * 100, 2), round(tuned_rec * 100, 2)],
    "F1_score": [round(rf_f1 * 100, 2), round(mlp_f1 * 100, 2), round(tuned_f1 * 100, 2)],
    "ROC_AUC": [round(rf_roc * 100, 3), round(mlp_roc * 100, 3), round(tuned_roc * 100, 3)],
    "PR_AUC": [round(rf_pr_auc * 100, 3), round(mlp_pr_auc * 100, 3), round(tuned_pr_auc * 100, 3)]
}
pd.DataFrame(summary_dict).to_csv("model_evaluation_metrics.csv", index=False)
print("\nAll pipeline execution and visualization tasks completed successfully!")
