# AI-Based Phishing and Scam Intelligence System

> **Capstone Project — AI in Cyber Security**  
> **Student Name:** Kashish  
> **Roll No:** 2301730294  
> **Degree & Branch:** B.Tech – Computer Science and Engineering (AI/ML)  
> **Section:** Section E  
> **Subject:** AI in Cyber Security  

---

## 📌 Executive Summary

Modern cyber adversaries routinely exploit human trust, lookalike domains, and high-velocity social engineering campaigns to steal enterprise credentials and defraud users across email, messaging, and web channels. This project implements an autonomous, explainable, and adversarially robust machine learning system designed to detect and neutralize two high-impact threat vectors:

1. **Credential Phishing Campaigns:** Deceptive impersonation portals utilizing brand spoofing, homoglyph character substitutions (`paypa1-verify.urgent-auth-portal.xyz`), psychological urgency triggers, and oversized credential/session lure query payloads.
2. **Financial & Crypto Scam Infrastructure:** Short-lived burner domains promoting fraudulent crypto airdrops, fake tax refunds, tech-support desks, and prize-claim campaigns engineered to evade static domain blocklists.

---

## 🎯 Capstone Core Problem Solved (120 Marks Coverage)

* **Attack Type & Detection Strategy:** Real-time multi-tiered inspection pipeline (sub-millisecond lexical & metadata screening via Random Forest + deep non-linear classification via Multi-Layer Perceptron).
* **Feature Engineering:** 14 discriminative features spanning Information Theory (Shannon & bi-gram entropy), URL structure (path depth, subdomains), linguistic/deception cues (urgency keywords, brand impersonation, homoglyphs), and infrastructure telemetry (domain registration age, lure payload bytes).
* **Adversarial Resilience:** Simulated LLM-crafted **Clean-Lure Phishing** hosted on aged cloud domains that bypass naive keyword/age heuristics (dropping baseline Random Forest accuracy from 100.00% to 0.00% and Tuned NN to 1.53%), and implemented **Adversarial Retraining** to restore 100.00% defensive resilience.
* **Explainable AI (XAI):** Deployed TreeSHAP / Gini global feature importance and engineered an automated translation pipeline converting complex model attributions into an intuitive **Executive Incident Risk Card** for non-technical stakeholders.
* **Ethics & Privacy:** Addressed message/URL surveillance risks and GDPR Article 5 compliance through salted user pseudonymization, query-value stripping, Role-Based Access Control (RBAC), and Human-in-the-Loop decision verification.

---

## 📊 Benchmark Performance Summary

All models were evaluated on 3,000 strictly quarantined, held-out test records:

| Model Architecture | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (120 Trees)** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** |
| **Baseline MLP ([64, 32])** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** |
| **Tuned Neural Net ([64, 32], Tuned)** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** |
| **Adversarial Evasion Traffic (Baseline RF)** | `0.00%` | `—` | `—` | `—` | `—` | `—` |
| **Adversarial Evasion Traffic (Baseline NN)** | `1.53%` | `—` | `—` | `—` | `—` | `—` |
| **Adversarially Retrained Model (Hardened)**| **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** |

---

## 🔬 Feature Engineering Specification

The machine learning models ingest 14 specialized phishing & scam intelligence features:

| Feature Name | Category | Formulation | Cybersecurity Operational Rationale |
| :--- | :--- | :--- | :--- |
| `url_length` | Structural | $\text{Len}(\text{URL})$ | Phishing URLs pack long spoofed subdomains and session parameters. |
| `domain_length` | Structural | $\text{Len}(\text{Host})$ | Captures multi-keyword deceptive hostnames vs concise official domains. |
| `subdomain_count` | Structural | $\text{Count('.') in Host} - 1$ | Identifies nested brand-prefix spoofing (`secure-paypal.account-verify.xyz`). |
| `path_depth` | Structural | $\text{Count('/') segments}$ | Measures multi-stage redirect paths and lure landing directories. |
| `shannon_entropy` | Information Theory | $H(X) = -\sum p(x) \log_2 p(x)$ | Quantifies character randomness from randomized session/promo tokens. |
| `vowel_ratio` | Linguistic | $\text{Vowels} / \text{Host Length}$ | Captures abnormal character distributions in obfuscated domains. |
| `digit_ratio` | Lexical | $\text{Digits} / \text{URL Length}$ | Detects numeric campaign IDs, hex tokens, and leetspeak replacements. |
| `special_char_ratio` | Lexical | $\text{Specials} / \text{URL Length}$ | Detects hyphen, query-flag, and delimiter obfuscation (`-`, `_`, `@`, `?`, `=`, `&`, `%`). |
| `brand_impersonation_score` | Deception | Weighted brand token hits | Flags target brands (`paypal`, `microsoft`, `coinbase`) on non-official roots. |
| `urgency_keyword_count` | Linguistic | Count of urgency triggers | Identifies social-engineering cues (`verify`, `urgent`, `locked`, `claim`, `bonus`). |
| `homoglyph_obfuscation_count` | Encoding | Lookalike & punycode count | Detects digit-for-letter spoofing (`paypa1`, `micr0soft`), `xn--`, and `@` traps. |
| `bigram_entropy` | Markov Transition | 2-gram transition randomness | Captures chaotic character transitions across synthetic hostnames. |
| `domain_age_days` | Infrastructure | Age since domain registration | Burner phishing/scam domains are registered 1–75 days vs 420–5,400 days for benign. |
| `lure_payload_bytes` | Network / URL | Lure query & tracking byte size | Phishing links embed 125–255 bytes of credential/tracking tokens vs 18–62 benign. |

---

## 🛡️ Adversarial Attack Simulation & Defense Mitigation

### 1. The Evasion Attack
Attackers who know security models monitor urgency keywords, homoglyphs, and newly registered domains deploy **Clean-Lure Phishing on Aged Cloud Domains**:
* Rather than using `paypa1` or `urgent`, they craft polite, neutral corporate URLs on compromised/aged domains (`domain_age_days` 450–950), e.g., `https://portal.silver-cloud-cloud.com/shared/documents/review-notice/view`.
* This suppresses `urgency_keyword_count` to 0, `brand_impersonation_score` to 0, and mimics legitimate domain longevity.
* **Result:** Baseline Random Forest collapsed to **0.00% detection accuracy** and the Tuned Neural Network dropped to **1.53%**, misclassifying nearly all evasion traffic as benign.

### 2. The Defense Mitigation (Adversarial Retraining)
* **Adversarial Augmentation:** We injected 1,000 synthetic clean-lure evasion samples into the training dataset.
* **Secondary Invariants:** The model was forced to learn deeper orthogonal discriminators: multi-level path depth, hyphenated subdomain structures, and bi-gram distributions.
* **Result:** Detection accuracy on 500 unseen adversarial evasion samples was fully restored to **100.00%** while maintaining **100.00%** accuracy on the standard test set.

---

## 💡 Explainable AI (XAI) for Non-Technical Stakeholders

When an automated model quarantines a message or blocks a URL, non-technical executives and legal counsel require interpretable evidence rather than raw model probabilities.

Our pipeline translates **TreeSHAP / Gini** feature attributions into an automated **Executive Incident Risk Card**:

```text
=========================================================================================
                    EXECUTIVE NON-TECHNICAL INCIDENT EXPLANATION (XAI CARD)
=========================================================================================
Alert ID: #SEC-PHISH-2026-4418           Threat Level: CRITICAL (Risk Score: 99.1%)
Target URL: 'https://paypa1-verify.urgent-auth-portal.xyz/auth/locked/session?token=9f2a...'
Timestamp: 2026-12-01 13:45:12           Action Taken: QUARANTINED & LINK NEUTRALIZED

Plain-English Business Risk Drivers:
1. PSYCHOLOGICAL URGENCY TRIGGERS (Weight: 26.0%): Combines 'verify', 'urgent', and
   'locked' to pressure recipients into bypassing security verification.
2. NEWLY REGISTERED BURNER DOMAIN (Weight: 24.4%): Domain was registered only 3 days ago,
   whereas legitimate financial partners maintain domains aged 5+ years.
3. EXCESSIVE LURE TRACKING PAYLOAD (Weight: 16.2%): Carries 214 bytes of hidden
   credential-harvesting parameters—5x larger than standard login links.
4. OBFUSCATED LINK SYNTAX (Weight: 14.5%): Excessive hyphens, query flags, and parameter
   separators commonly used to disguise fake login redirects.

BUSINESS OUTCOME: Automated AI defense blocked phishing campaign targeting 142 employee
inboxes with zero manual analyst lag.
=========================================================================================
```

---

## ⚖️ Ethics, Privacy, and Corporate Governance

1. **Message Surveillance & GDPR Compliance:** Inspecting email links and messaging URLs can expose personal digital traces (banking portals, medical appointments, legal consultations, union activities). To comply with **GDPR Article 5 (Data Minimization)**, user identifiers are salted and hashed at ingestion and sensitive query values are stripped after feature extraction.
2. **False-Positive Disciplinary Protection:** Legitimate OAuth callbacks and marketing links share structural traits with phishing URLs. We implement **Mandatory Human-in-the-Loop** verification before any account lockout or punitive escalation.
3. **Role-Based Access Control (RBAC):** Raw unredacted URLs and incident logs can only be viewed after dual-key authorization from InfoSec and Corporate Legal.

---

## 📁 Repository Structure

```text
├── phishing_scam_intelligence_capstone.ipynb  # Complete interactive Jupyter/Colab notebook
├── train_and_evaluate.py                      # Standalone Python training & evaluation pipeline
├── phishing_scam_intelligence_dataset.csv     # 15,000-record structured threat dataset
├── model_evaluation_metrics.csv               # Summary metrics across all model families
├── make_notebook.py                           # Generator script for Jupyter Notebook
├── build_capstone_pdf.py                      # ReportLab generation script for the Capstone report
├── figures/                                   # 10 High-resolution diagnostic figures:
│   ├── fig1_class_distribution.png
│   ├── fig2_entropy_vs_length.png
│   ├── fig3_payload_and_domain_age.png
│   ├── fig4_rf_confusion_matrix.png
│   ├── fig5_mlp_loss_curve.png
│   ├── fig6_tuned_nn_confusion_matrix.png
│   ├── fig7_roc_comparison.png
│   ├── fig8_adversarial_mitigation.png
│   ├── fig9_xai_feature_importance.png
│   └── fig10_stakeholder_xai_card.png
└── README.md                                  # Project documentation and setup guide
```

*(Note: The full academic PDF report `AI_Cybersecurity_Elaborative_Report_Phishing_Scam_Intelligence.pdf` is excluded from version control via `.gitignore`, matching the repository convention).*

---

## 🚀 Installation & How to Run

### Prerequisites
* Python 3.10+
* Virtual environment (recommended)

### 1. Clone the Repository
```bash
git clone https://github.com/kashish/ai-phishing-scam-intelligence.git
cd ai-phishing-scam-intelligence
```

### 2. Install Dependencies
```bash
pip install numpy pandas scikit-learn matplotlib seaborn reportlab
```

### 3. Run the Machine Learning Pipeline
```bash
python train_and_evaluate.py
```
This script will:
* Generate / load the 15,000-record phishing & scam dataset
* Compute all 14 engineered features
* Train Random Forest and Deep MLP models
* Run structured hyperparameter tuning
* Execute the adversarial evasion and defense experiment
* Calculate XAI attributions and output stakeholder cards
* Save all figures into the `figures/` directory

### 4. Generate the Capstone PDF Report (Optional)
```bash
python build_capstone_pdf.py
```

### 5. Run the Jupyter Notebook
```bash
jupyter notebook phishing_scam_intelligence_capstone.ipynb
```

---

## 👨‍🎓 Author Information
* **Name:** Kashish
* **Roll Number:** 2301730294
* **Degree:** B.Tech – Computer Science and Engineering (AI/ML)
* **Section:** Section E
