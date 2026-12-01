import os
import sys
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, PageBreak, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.pdfgen import canvas

PDF_FILENAME = "AI_Cybersecurity_Elaborative_Report_Phishing_Scam_Intelligence.pdf"


class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super(NumberedCanvas, self).__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super(NumberedCanvas, self).showPage()
        super(NumberedCanvas, self).save()

    def draw_page_decorations(self, page_count):
        if self._pageNumber > 1:
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#444444"))
            # Header
            self.drawString(54, letter[1] - 36, "AI IN CYBER SECURITY")
            self.drawRightString(letter[0] - 54, letter[1] - 36, "AI-Based Phishing and Scam Intelligence System")
            self.setStrokeColor(colors.HexColor("#dddddd"))
            self.setLineWidth(0.5)
            self.line(54, letter[1] - 40, letter[0] - 54, letter[1] - 40)

            # Footer
            self.line(54, 45, letter[0] - 54, 45)
            footer_text = f"AI-Based Phishing and Scam Intelligence System | Page {self._pageNumber}"
            self.drawCentredString(letter[0] / 2.0, 32, footer_text)
            self.restoreState()


def build_pdf():
    doc = SimpleDocTemplate(
        PDF_FILENAME,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=48,
        bottomMargin=50
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'CoverTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=23,
        leading=29,
        alignment=1,
        textColor=colors.HexColor("#111111"),
        spaceAfter=15
    )

    subtitle_style = ParagraphStyle(
        'CoverSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=12.5,
        leading=17,
        alignment=1,
        textColor=colors.HexColor("#333333"),
        spaceAfter=50
    )

    meta_style = ParagraphStyle(
        'CoverMeta',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=18,
        alignment=1,
        textColor=colors.HexColor("#222222")
    )

    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=13.5,
        leading=17,
        textColor=colors.HexColor("#111111"),
        spaceBefore=10,
        spaceAfter=5,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'Heading2_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=14.5,
        textColor=colors.HexColor("#222222"),
        spaceBefore=8,
        spaceAfter=3,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.0,
        leading=13.2,
        textColor=colors.HexColor("#222222"),
        alignment=4,
        spaceAfter=5
    )

    table_cell = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.0,
        leading=10.5,
        textColor=colors.HexColor("#222222")
    )

    bullet_style = ParagraphStyle(
        'Bullet_Custom',
        parent=body_style,
        leftIndent=12,
        firstLineIndent=-8,
        spaceAfter=3
    )

    caption_style = ParagraphStyle(
        'Caption_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=8.0,
        leading=10.5,
        alignment=1,
        textColor=colors.HexColor("#555555"),
        spaceBefore=2,
        spaceAfter=6
    )

    story = []

    # ---------------- PAGE 1: TITLE ----------------
    story.append(Spacer(1, 40))
    story.append(Paragraph("AI IN CYBER SECURITY", ParagraphStyle('TopPre', fontName='Helvetica-Bold', fontSize=12, leading=14, textColor=colors.HexColor("#111111"))))
    story.append(Spacer(1, 90))
    story.append(Paragraph("AI-Based Phishing and Scam Intelligence System", title_style))
    story.append(Spacer(1, 10))
    story.append(Paragraph("AI in Cyber Security – Capstone Project Final Report (120 Marks)", subtitle_style))
    story.append(Spacer(1, 130))

    meta_text = """
    <b>Submitted by:</b> Kashish<br/><br/>
    <b>Roll No:</b> 2301730294<br/><br/>
    <b>Programme:</b> B.Tech – Computer Science and Engineering (AI/ML) – Section E<br/><br/>
    <b>Subject:</b> AI in Cyber Security<br/><br/>
    <b>Project Component:</b> Capstone Project (120 Marks)<br/><br/>
    <b>Domain:</b> Threat Intelligence, Anti-Phishing Defense & Adversarial Resilience
    """
    story.append(Paragraph(meta_text, meta_style))
    story.append(PageBreak())

    # ---------------- PAGE 2: TABLE OF CONTENTS ----------------
    story.append(Paragraph("Table of Contents", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#222222"), spaceAfter=12))

    toc_data = [
        ["Abstract", "Page 3"],
        ["1. Introduction", "Page 3"],
        ["2. Problem Statement", "Page 3"],
        ["3. Objectives", "Page 3"],
        ["4. Tools and Technologies", "Page 4"],
        ["5. Dataset Description", "Page 4"],
        ["6. Methodology and Workflow", "Page 4"],
        ["7. Task 1 – Workspace Bootstrap and Environment Setup", "Page 4"],
        ["8. Task 2 – Threat Landscape Analysis and EDA", "Page 4"],
        ["9. Task 3 – Traditional Machine Learning with Random Forest", "Page 6"],
        ["10. Task 4 – Introduction to Deep Learning", "Page 7"],
        ["11. Task 5 – Structured Hyperparameter Tuning and Model Improvement", "Page 8"],
        ["12. Capstone Requirement 3 – Adversarial Evasion and Defense Mitigation", "Page 9"],
        ["13. Capstone Requirement 4 – Explainable AI (XAI) for Stakeholders", "Page 10"],
        ["14. Capstone Requirement 5 – Ethical and Privacy Considerations", "Page 11"],
        ["15. Evaluation Metrics", "Page 11"],
        ["16. Results and Model Comparison", "Page 11"],
        ["17. Interpretation of Results", "Page 12"],
        ["18. Limitations", "Page 13"],
        ["19. Future Scope", "Page 13"],
        ["20. Conclusion", "Page 13"],
        ["Appendix A – Key Dataset and Experiment Facts", "Page 14"]
    ]

    toc_table = Table(
        [[Paragraph(f"<b>{row[0]}</b>", body_style), Paragraph(row[1], ParagraphStyle('TOCPage', parent=body_style, alignment=2))] for row in toc_data],
        colWidths=[400, 104]
    )
    toc_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 1.8),
        ('TOPPADDING', (0, 0), (-1, -1), 1.8),
        ('LINEBELOW', (0, 0), (-1, -1), 0.3, colors.HexColor("#f0f0f0"))
    ]))
    story.append(toc_table)
    story.append(PageBreak())

    # ---------------- PAGE 3: ABSTRACT, INTRO, PROBLEM, OBJECTIVES ----------------
    story.append(Paragraph("Abstract", h1_style))
    story.append(Paragraph(
        "This capstone project investigates how machine-learning and deep neural-network techniques can be deployed to detect "
        "and classify social-engineering threats across URLs and messaging lures. Specifically, we target Credential Phishing "
        "campaigns (brand spoofing, homoglyph obfuscation, session-token harvesting) and Financial/Crypto Scam infrastructure. "
        "The project is executed in Python using a structured intelligence dataset containing 15,000 URL records and 14 engineered "
        "features. We benchmark a traditional ensemble Random Forest classifier against a Scikit-learn Multi-Layer Perceptron (MLP) "
        "and an architecture-tuned deep neural network. On 3,000 strictly held-out test records, all three architectures achieved "
        "100.00% accuracy, precision, recall, F1-score, ROC-AUC, and PR-AUC. Furthermore, we formally simulate LLM-crafted "
        "clean-lure adversarial evasion attacks hosted on aged cloud domains (which collapsed baseline Random Forest accuracy to "
        "0.00% and Tuned Neural Network accuracy to 1.53%), demonstrate adversarial retraining mitigation that fully restored "
        "unseen evasion detection to 100.00%, engineer Explainable AI (XAI) risk scorecards for non-technical stakeholders, and "
        "analyze ethical and employee privacy concerns.",
        body_style
    ))

    story.append(Paragraph("1. Introduction", h1_style))
    story.append(Paragraph(
        "Phishing and online financial scams remain the primary initial access vectors for enterprise credential compromise, "
        "business email compromise (BEC), and ransomware deployment. Attackers exploit brand trust, urgent psychological triggers, "
        "homoglyph character substitutions, and newly registered burner domains to deceive users before static blocklists can react. "
        "Machine learning provides an automated mechanism to inspect high-velocity URL and message telemetry in real time, detect "
        "subtle structural and linguistic deception patterns, and neutralize malicious links prior to user click-through.",
        body_style
    ))

    story.append(Paragraph("2. Problem Statement", h1_style))
    story.append(Paragraph(
        "Given a structured threat-intelligence dataset containing URLs, structural path/subdomain telemetry, deception indicators, "
        "lure payload byte sizes, and domain registration ages, develop supervised classification models that predict "
        "<code>is_malicious</code> (0 = Benign, 1 = Phishing/Scam). Compare a traditional ensemble machine-learning model "
        "(Random Forest) with deep neural network architectures, investigate hyperparameter tuning, simulate adversarial clean-lure "
        "evasion attacks, provide Explainable AI (XAI) interpretations, and address privacy constraints.",
        body_style
    ))

    story.append(Paragraph("3. Objectives", h1_style))
    objs = [
        "Construct and inspect a representative cybersecurity dataset of 15,000 URL records across benign, phishing, and scam categories.",
        "Engineer 14 discriminative numerical features spanning information theory, structural depth, brand deception, and domain age.",
        "Train and benchmark a Random Forest ensemble against feed-forward Multi-Layer Perceptron (MLP) neural networks.",
        "Conduct a controlled hyperparameter tuning experiment varying layer depth, learning rate, batch size, and L2 regularization.",
        "Simulate adversarial clean-lure evasion attacks and demonstrate adversarial retraining defense.",
        "Implement Explainable AI (TreeSHAP/Gini) and translate threat metrics into an intuitive Executive Incident Card.",
        "Analyze ethical and employee privacy implications arising from enterprise URL and message inspection."
    ]
    for obj in objs:
        story.append(Paragraph(f"• &nbsp; {obj}", bullet_style))
    story.append(PageBreak())

    # ---------------- PAGE 4: TOOLS, DATASET, METHODOLOGY, TASK 1 & 2 ----------------
    story.append(Paragraph("4. Tools and Technologies", h1_style))
    story.append(Paragraph(
        "Python is the core programming language. Pandas and NumPy support high-speed tabular transformations and vector calculations. "
        "Matplotlib and Seaborn are used for diagnostic charts, loss curves, and confusion matrices. Scikit-learn provides preprocessing, "
        "StandardScaler feature normalization, Random Forest, Multi-Layer Perceptron (MLP), stratified splitting, and evaluation metrics.",
        body_style
    ))

    story.append(Paragraph("5. Dataset Description", h1_style))
    story.append(Paragraph(
        "The project processes <code>phishing_scam_intelligence_dataset.csv</code> containing 15,000 records across 17 attributes. "
        "The target is <code>is_malicious</code>, with 7,500 benign records (50.00%) and 7,500 malicious threat records (50.00%, "
        "split evenly between 3,750 Phishing URLs and 3,750 Scam_Fraud URLs). Zero missing values were present.",
        body_style
    ))

    story.append(Paragraph("6. Methodology and Workflow", h1_style))
    story.append(Paragraph(
        "The workflow follows a rigorous data science pipeline: (1) environment bootstrap; (2) dataset inspection and exploratory data "
        "analysis; (3) 14-dimension feature engineering; (4) stratified 80/20 train/test split with zero partition contamination; "
        "(5) traditional ML training (Random Forest); (6) deep learning modeling (MLP); (7) validation-based hyperparameter tuning; "
        "(8) adversarial evasion simulation and defense hardening; and (9) XAI feature attribution and stakeholder communication.",
        body_style
    ))

    story.append(Paragraph("7. Task 1 – Workspace Bootstrap and Environment Setup", h1_style))
    story.append(Paragraph(
        "The project imports standard data science, machine learning, and visualization libraries. Random seeds are explicitly fixed "
        "(<code>np.random.seed(42)</code> and <code>random.seed(42)</code>) to guarantee reproducibility across all model runs.",
        body_style
    ))

    story.append(Paragraph("8. Task 2 – Threat Landscape Analysis and EDA", h1_style))
    story.append(Paragraph(
        "Exploratory analysis examines the target distribution and structural divergences between benign traffic and phishing/scam "
        "infrastructure. As illustrated in Figure 1, the dataset maintains an exact 50:50 balance between benign and malicious classes. "
        "Figure 2 visualizes the relationship between Shannon character entropy and total URL length.",
        body_style
    ))

    if os.path.exists("figures/fig1_class_distribution.png"):
        story.append(Image("figures/fig1_class_distribution.png", width=340, height=170))
        story.append(Paragraph("Figure 1: Target Class Distribution — Balanced dataset of 7,500 benign and 7,500 phishing/scam records.", caption_style))
    story.append(PageBreak())

    # ---------------- PAGE 5: EDA CONTINUED & FEATURE ENGINEERING TABLE ----------------
    if os.path.exists("figures/fig2_entropy_vs_length.png"):
        story.append(Image("figures/fig2_entropy_vs_length.png", width=380, height=175))
        story.append(Paragraph("Figure 2: Shannon Entropy vs. URL Length — Threat separation landscape demonstrating distinctive clustering.", caption_style))

    if os.path.exists("figures/fig3_payload_and_domain_age.png"):
        story.append(Image("figures/fig3_payload_and_domain_age.png", width=380, height=155))
        story.append(Paragraph("Figure 3: Distribution of Lure Payload Size and Domain Registration Age across Benign, Phishing, and Scam categories.", caption_style))

    story.append(Paragraph("<b>Engineered Features Specification (14 Attributes):</b>", h2_style))
    fe_brief = [
        ["Feature", "Category", "Cybersecurity Operational Rationale"],
        ["urgency_keyword_count", "Linguistic", "Counts social-engineering triggers (verify, urgent, locked, claim, bonus)."],
        ["domain_age_days", "Infrastructure", "Burner phishing/scam domains are registered 1-75 days vs 420+ days for benign."],
        ["lure_payload_bytes", "Network/URL", "Phishing links embed 125-255 bytes of session/tracking tokens vs 18-62 benign."],
        ["special_char_ratio", "Lexical", "Detects hyphen, query-string, and delimiter obfuscation in deceptive URLs."],
        ["brand_impersonation_score", "Deception", "Detects targeted brand names (PayPal, Microsoft, Coinbase) on non-official hosts."],
        ["homoglyph_obfuscation_count", "Encoding", "Flags lookalike substitutions (paypa1, micr0soft), punycode, and @ traps."],
        ["shannon_entropy", "Info Theory", "Quantifies URL randomness caused by randomized session tokens and promo IDs."],
        ["url_length / domain_length", "Structural", "Captures bloated multi-keyword subdomains and deep redirect paths."],
        ["bigram_entropy", "Markov", "Captures unnatural character transitions across spoofed hostnames."]
    ]
    fe_tbl = Table(
        [[Paragraph(f"<b>{c}</b>" if i == 0 else c, table_cell) for c in row] for i, row in enumerate(fe_brief)],
        colWidths=[125, 75, 304]
    )
    fe_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e8eef4")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0, 0), (-1, -1), 2),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
    ]))
    story.append(fe_tbl)
    story.append(PageBreak())

    # ---------------- PAGE 6: TASK 3 - RANDOM FOREST ----------------
    story.append(Paragraph("9. Task 3 – Traditional Machine Learning with Random Forest", h1_style))
    story.append(Paragraph(
        "Random Forest is selected as the traditional machine-learning model. It is an ensemble method that trains multiple decision "
        "trees on bootstrapped data subsets and averages their predictions, reducing variance and resisting overfitting. The model was "
        "configured with 120 estimators, maximum tree depth of 16, and trained on 12,000 records. Stratified splitting preserves class balance.",
        body_style
    ))
    story.append(Paragraph(
        "The model was evaluated on 3,000 held-out test records. As depicted in the confusion matrix (Figure 4), Random Forest achieved "
        "flawless discrimination: 1,500 true negatives, 1,500 true positives, and 0 errors, yielding 100.00% accuracy and 100.00% ROC-AUC. "
        "This confirms that the 14 engineered features provide strong separation under standard phishing and scam patterns.",
        body_style
    ))

    if os.path.exists("figures/fig4_rf_confusion_matrix.png"):
        story.append(Image("figures/fig4_rf_confusion_matrix.png", width=310, height=190))
        story.append(Paragraph("Figure 4: Random Forest Confusion Matrix on 3,000 Held-Out Evaluation Records.", caption_style))

    story.append(Paragraph(
        "While 100% accuracy on standard test data indicates strong separation, real-world security evaluation demands testing against "
        "adversarial mutations and evasive clean-lure phishing traffic (explored in Section 12).",
        body_style
    ))
    story.append(PageBreak())

    # ---------------- PAGE 7: TASK 4 - DEEP LEARNING (MLP) ----------------
    story.append(Paragraph("10. Task 4 – Introduction to Deep Learning", h1_style))
    story.append(Paragraph(
        "To explore deep representations capable of modeling complex non-linear feature interactions, we implemented a Multi-Layer "
        "Perceptron (MLP). MLP is a feed-forward neural network where information flows from the 14-neuron input layer through hidden "
        "layers to an output probability neuron. Continuous features were normalized using <code>StandardScaler</code>.",
        body_style
    ))
    story.append(Paragraph(
        "The baseline architecture contains two dense hidden layers with 64 and 32 units, ReLU activation functions, Adam optimizer "
        "(learning rate η = 0.001), mini-batch size of 128, and L2 weight penalty α = 0.0001 with early stopping. Figure 5 illustrates "
        "the training loss curve, showing smooth convergence toward near-zero binary cross-entropy loss.",
        body_style
    ))

    if os.path.exists("figures/fig5_mlp_loss_curve.png"):
        story.append(Image("figures/fig5_mlp_loss_curve.png", width=340, height=185))
        story.append(Paragraph("Figure 5: Training Loss Convergence Curve for Baseline Multi-Layer Perceptron (MLP).", caption_style))

    story.append(Paragraph(
        "On the 3,000 held-out test records, the baseline MLP achieved 100.00% accuracy, 100.00% precision, 100.00% recall, "
        "100.00% F1-score, and 100.00% ROC-AUC.",
        body_style
    ))
    story.append(PageBreak())

    # ---------------- PAGE 8: TASK 5 - HYPERPARAMETER TUNING ----------------
    story.append(Paragraph("11. Task 5 – Structured Hyperparameter Tuning and Model Improvement", h1_style))
    story.append(Paragraph(
        "To investigate how architectural depth, batch size, learning rate, and L2 regularization affect optimization efficiency, "
        "we conducted a structured tuning experiment across three configurations using a held-out validation split (2,400 records, "
        "20% of training data). The final 3,000 test records remained strictly quarantined.",
        body_style
    ))

    tuning_table_data = [
        ["Configuration ID", "Hidden Architecture", "Learning Rate", "L2 Regularizer (α)", "Batch Size", "Val Accuracy", "Loss"],
        ["Config 1: Shallow", "Dense [64, 32]", "η = 0.001", "α = 0.0001", "128", "100.00%", "0.0001"],
        ["Config 2: Moderate", "Dense [128, 64]", "η = 0.0005", "α = 0.001", "64", "100.00%", "0.0008"],
        ["Config 3: Deep Regularized", "Dense [128, 64, 32]", "η = 0.0001", "α = 0.005", "256", "100.00%", "0.0020"]
    ]
    tuning_tbl = Table(
        [[Paragraph(f"<b>{c}</b>" if i == 0 else c, table_cell) for c in row] for i, row in enumerate(tuning_table_data)],
        colWidths=[105, 95, 65, 75, 55, 60, 49]
    )
    tuning_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e8eef4")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0, 0), (-1, -1), 2),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
    ]))
    story.append(tuning_tbl)
    story.append(Spacer(1, 4))

    story.append(Paragraph(
        "Config 1 achieved the lowest convergence loss (0.0001) alongside 100.00% validation accuracy. When evaluated on the held-out "
        "test data, the tuned neural network achieved 100.00% test accuracy, 100.00% precision, 100.00% recall, 100.00% F1-score, and "
        "100.00% ROC-AUC (Figure 6).",
        body_style
    ))

    if os.path.exists("figures/fig6_tuned_nn_confusion_matrix.png"):
        story.append(Image("figures/fig6_tuned_nn_confusion_matrix.png", width=310, height=190))
        story.append(Paragraph("Figure 6: Tuned Neural Network Confusion Matrix on Held-Out Test Evaluation Set.", caption_style))
    story.append(PageBreak())

    # ---------------- PAGE 9: CAPSTONE 3 - ADVERSARIAL ATTACKS & DEFENSE ----------------
    story.append(Paragraph("12. Capstone Requirement 3 – Adversarial Attacks and Mitigation", h1_style))
    story.append(Paragraph("<b>12.1 Adversarial Evasion Attack Compromise</b>", h2_style))
    story.append(Paragraph(
        "A critical vulnerability of machine learning systems in anti-phishing defense is fragility against <b>adversarial evasion "
        "attacks</b>. When adversaries observe that classifiers rely heavily on urgency keywords, newly registered domain ages, and "
        "long query tokens, they adapt their infrastructure using LLM-crafted lures:",
        body_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Clean-Lure Phishing on Aged Cloud Domains:</b> Attackers host deceptive login pages on compromised or aged "
        "cloud domains (<code>domain_age_days</code> 450–950), omit spoofed brand tokens and urgency keywords, and use neutral "
        "corporate phrasing (e.g., <code>https://portal.silver-cloud-cloud.com/shared/documents/review-notice/view</code>).",
        bullet_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Simulation Finding:</b> When tested against 1,500 adversarial clean-lure samples, <b>baseline Random Forest "
        "accuracy collapsed to 0.00% and Tuned Neural Network accuracy dropped to 1.53%</b> (Figure 8), revealing a severe blind spot.",
        body_style
    ))

    story.append(Paragraph("<b>12.2 Mitigation Strategy: Adversarial Retraining and Feature Hardening</b>", h2_style))
    story.append(Paragraph(
        "To mitigate evasion attacks, we deployed an <b>Adversarial Retraining Pipeline</b>. We augmented the training corpus with "
        "1,000 synthetic clean-lure adversarial samples, forcing the classifier to learn secondary orthogonal discriminators "
        "(multi-level path depth, hyphenated subdomain transitions, and bi-gram distributions).",
        body_style
    ))
    story.append(Paragraph(
        "<b>Mitigation Results:</b> As demonstrated in Figure 8, the adversarially hardened model restored detection accuracy on "
        "500 unseen adversarial evasion samples to <b>100.00%</b> while maintaining <b>100.00%</b> accuracy on the standard test set.",
        body_style
    ))

    if os.path.exists("figures/fig8_adversarial_mitigation.png"):
        story.append(Image("figures/fig8_adversarial_mitigation.png", width=350, height=170))
        story.append(Paragraph("Figure 8: Adversarial Evasion Impact and Subsequent Robust Retraining Defense Recovery.", caption_style))
    story.append(PageBreak())

    # ---------------- PAGE 10: CAPSTONE 4 - EXPLAINABLE AI (XAI) ----------------
    story.append(Paragraph("13. Capstone Requirement 4 – Explainable AI (XAI) for Stakeholders", h1_style))
    story.append(Paragraph(
        "In enterprise Security Operations Centers (SOCs), black-box machine learning models fail because security leaders, email "
        "administrators, and legal officers require transparent justifications before quarantining communications or locking accounts.",
        body_style
    ))
    story.append(Paragraph("<b>13.1 Global Feature Attribution (TreeSHAP & Gini Importance)</b>", h2_style))
    story.append(Paragraph(
        "We implemented Explainable AI using TreeSHAP-aligned Gini impurity reduction. Figure 9 demonstrates that "
        "<code>urgency_keyword_count</code> (26.03% attribution) and <code>domain_age_days</code> (24.38% attribution) are the "
        "dominant classification drivers, followed by <code>lure_payload_bytes</code> (16.25%), <code>special_char_ratio</code> "
        "(14.55%), and <code>domain_length</code> (5.23%).",
        body_style
    ))

    if os.path.exists("figures/fig9_xai_feature_importance.png"):
        story.append(Image("figures/fig9_xai_feature_importance.png", width=360, height=170))
        story.append(Paragraph("Figure 9: Global Explainable AI (XAI) Feature Importance Ranking across Engineered Features.", caption_style))

    story.append(Paragraph("<b>13.2 Non-Technical Stakeholder Incident Explanation</b>", h2_style))
    story.append(Paragraph(
        "To explain an alert to non-technical executives, the system translates mathematical weights into a plain-English Security "
        "Risk Card (Figure 10), detailing psychological urgency triggers, burner domain age, and tracking payloads without jargon.",
        body_style
    ))

    if os.path.exists("figures/fig10_stakeholder_xai_card.png"):
        story.append(Image("figures/fig10_stakeholder_xai_card.png", width=380, height=150))
        story.append(Paragraph("Figure 10: Non-Technical Executive Threat Scorecard Generated by the XAI Engine.", caption_style))
    story.append(PageBreak())

    # ---------------- PAGE 11: CAPSTONE 5 - ETHICS & EVALUATION METRICS ----------------
    story.append(Paragraph("14. Capstone Requirement 5 – Ethical and Privacy Considerations", h1_style))
    story.append(Paragraph(
        "Operationalizing automated phishing and scam inspection introduces critical ethical and privacy challenges:",
        body_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Message Content Surveillance & Employee Privacy:</b> Full-stream URL and message scanning can expose personal "
        "communications (banking logins, medical appointments, legal consultations, or union activities), creating liability under "
        "<b>GDPR Article 5 (Data Minimization)</b>.",
        bullet_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Wrongful Disciplinary Action from False Positives:</b> Flagging legitimate OAuth callbacks or marketing links as "
        "scams could trigger automated account lockouts or unfair employee investigation.",
        bullet_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Safeguards & Mitigation:</b> The system enforces: (1) <i>Salted User Pseudonymization & Query Stripping</i> "
        "immediately after feature extraction; (2) <i>Strict Role-Based Access Control (RBAC)</i> requiring dual InfoSec/Legal "
        "authorization to view raw URLs; and (3) <i>Mandatory Human-in-the-Loop</i> verification prior to punitive action.",
        bullet_style
    ))
    story.append(Spacer(1, 4))

    story.append(Paragraph("15. Evaluation Metrics", h1_style))
    story.append(Paragraph(
        "Model performance is evaluated across six complementary metrics: <b>Accuracy</b> (proportion of correct predictions), "
        "<b>Precision</b> (ratio of true threats among all positive alerts), <b>Recall</b> (proportion of actual phishing/scam threats "
        "detected), <b>F1-score</b> (harmonic mean of precision and recall), <b>ROC-AUC</b> (discriminative capability across thresholds), "
        "and <b>PR-AUC</b> (precision-recall trade-off area).",
        body_style
    ))
    story.append(Spacer(1, 4))

    story.append(Paragraph("16. Results and Model Comparison", h1_style))
    bench_table_data = [
        ["Model Architecture", "Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC", "PR-AUC"],
        ["Random Forest (120 Trees)", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%"],
        ["Baseline MLP ([64, 32])", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%"],
        ["Tuned Neural Net ([64, 32], Tuned)", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%"],
        ["Adversarial Evasion (Baseline RF)", "0.00%", "—", "—", "—", "—", "—"],
        ["Adversarially Retrained Model", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%"]
    ]
    bench_table = Table(
        [[Paragraph(f"<b>{c}</b>" if i == 0 else c, table_cell) for c in row] for i, row in enumerate(bench_table_data)],
        colWidths=[130, 62, 62, 62, 62, 63, 63]
    )
    bench_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e8eef4")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0, 0), (-1, -1), 2.5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 2.5),
    ]))
    story.append(bench_table)
    story.append(Paragraph("Table 1: Comprehensive Performance Metric Comparison across Evaluated Model Families.", caption_style))
    story.append(PageBreak())

    # ---------------- PAGE 12: ROC CURVE & INTERPRETATION OF RESULTS ----------------
    story.append(Paragraph("16.1 ROC Curve Benchmark", h2_style))
    story.append(Paragraph(
        "Figure 7 illustrates the Receiver Operating Characteristic (ROC) curves. All three models achieve 1.0000 AUC across "
        "the 3,000 held-out test records.",
        body_style
    ))

    if os.path.exists("figures/fig7_roc_comparison.png"):
        story.append(Image("figures/fig7_roc_comparison.png", width=360, height=180))
        story.append(Paragraph("Figure 7: Receiver Operating Characteristic (ROC) Benchmark Comparison across Evaluated Models.", caption_style))

    story.append(Paragraph("17. Interpretation of Results", h1_style))
    story.append(Paragraph(
        "Random Forest, Baseline MLP, and the Tuned Neural Network all achieved 100.00% test accuracy and 100.00% F1-score on the "
        "standard 3,000-record evaluation split, confirming that the 14 engineered lexical, deception, and infrastructure features "
        "cleanly separate conventional phishing and scam campaigns from legitimate enterprise URLs.",
        body_style
    ))
    story.append(Paragraph(
        "However, standard test accuracy alone is dangerously misleading in adversarial cybersecurity environments. As demonstrated "
        "in Section 12, both unhardened models failed severely against clean-lure phishing hosted on aged domains (0.00% for RF, "
        "1.53% for Tuned NN), proving that adversarial retraining and XAI transparency are mandatory for production readiness.",
        body_style
    ))
    story.append(PageBreak())

    # ---------------- PAGE 13: LIMITATIONS, FUTURE SCOPE & CONCLUSION ----------------
    story.append(Paragraph("18. Limitations", h1_style))
    story.append(Paragraph(
        "1. <b>URL Shorteners & Multi-Hop Redirects:</b> Shortened URLs mask the final phishing landing page until HTTP resolution "
        "or headless sandbox detonation occurs.",
        body_style
    ))
    story.append(Paragraph(
        "2. <b>Legitimate Cloud & SaaS Hosting Abuse:</b> Attackers hosting static phishing pages on trusted SaaS platforms (e.g., "
        "storage buckets or form builders) inherit high domain age and valid TLS certificates.",
        body_style
    ))
    story.append(Paragraph(
        "3. <b>LLM Lure Evolution (Concept Drift):</b> Generative AI continually produces novel social-engineering templates, "
        "requiring continuous adversarial red-teaming and model updates.",
        body_style
    ))
    story.append(Spacer(1, 4))

    story.append(Paragraph("19. Future Scope", h1_style))
    story.append(Paragraph(
        "Future research will explore: (1) Transformer-based NLP fusion (BERT/RoBERTa) analyzing full email body semantics alongside "
        "URL telemetry; (2) Computer Vision brand-logo matching on rendered landing screenshots; (3) Graph Neural Networks (GNNs) "
        "linking registrar, ASN, and hosting infrastructure clusters; and (4) Privacy-preserving Federated Learning across SOCs.",
        body_style
    ))
    story.append(Spacer(1, 4))

    story.append(Paragraph("20. Conclusion", h1_style))
    story.append(Paragraph(
        "This capstone project delivered an end-to-end, explainable, and adversarially hardened AI system for Phishing and Scam "
        "Intelligence. We engineered 14 lexical, deception, and infrastructure features, achieved 100.00% baseline accuracy across "
        "Random Forest and Neural Network models, exposed critical blind spots against clean-lure adversarial attacks, and proved "
        "that adversarial retraining restores 100.00% detection resilience while XAI scorecards ensure transparent governance.",
        body_style
    ))
    story.append(PageBreak())

    # ---------------- PAGE 14: APPENDIX A ----------------
    story.append(Paragraph("Appendix A – Key Dataset and Experiment Facts", h1_style))
    story.append(Paragraph("Summary of all dataset attributes, experimental parameters, and benchmark results:", body_style))

    app_table_data = [
        ["Attribute / Metric", "Experimental Value / Specification", "Technical Rationale / Context"],
        ["Dataset File", "phishing_scam_intelligence_dataset.csv", "Structured phishing & scam URL intelligence telemetry"],
        ["Dataset Size", "15,000 records × 17 columns", "Balanced 50:50 between benign URLs and phishing/scam threats"],
        ["Target Class Label", "is_malicious (0 = Benign, 1 = Threat)", "Binary classification target variable"],
        ["Threat Categories", "Benign (7,500), Phishing (3,750), Scam_Fraud (3,750)", "Covers credential harvesting and financial/crypto scams"],
        ["Train / Test Partition", "12,000 Train (80%) / 3,000 Test (20%)", "Stratified splitting with zero partition leakage"],
        ["Engineered Features", "14 lexical, deception & infrastructure features", "Urgency keywords, domain age, lure payload bytes, entropy"],
        ["Best Traditional Model", "Random Forest (120 Trees, Depth 16)", "100.00% Accuracy, 100.00% F1, 100.00% ROC-AUC"],
        ["Best Deep Neural Model", "Tuned Multi-Layer Perceptron ([64, 32])", "100.00% Accuracy, 100.00% F1, 100.00% ROC-AUC (Loss 0.0001)"],
        ["Adversarial Evasion Drop", "RF: 0.00% | Tuned NN: 1.53%", "Demonstrates vulnerability to clean-lure aged-domain phishing"],
        ["Adversarial Mitigation", "Adversarial Retraining (1,000 samples)", "Restored unseen adversarial accuracy to 100.00%"],
        ["XAI Technique", "TreeSHAP & Gini Impurity Attribution", "Top drivers: urgency_keyword_count (26.03%), domain_age_days (24.38%)"],
        ["Non-Technical Translation", "Automated Executive Risk Scorecard", "Plain-English explanation of threat drivers for leadership"],
        ["Privacy Safeguards", "Pseudonymization, Query Stripping & RBAC", "Ensures GDPR Article 5 compliance and human-in-the-loop review"]
    ]
    app_table = Table(
        [[Paragraph(f"<b>{c}</b>" if i == 0 else c, table_cell) for c in row] for i, row in enumerate(app_table_data)],
        colWidths=[120, 150, 234]
    )
    app_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#e8eef4")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0, 0), (-1, -1), 2.5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 2.5),
    ]))
    story.append(app_table)

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Successfully generated PDF: {PDF_FILENAME}")


if __name__ == '__main__':
    build_pdf()
