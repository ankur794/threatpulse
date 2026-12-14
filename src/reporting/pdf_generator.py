"""PDF incident report generator using fpdf2."""

import io
from datetime import datetime
from fpdf import FPDF
import pandas as pd
from loguru import logger

from src.reporting.report_templates import (
    report_header, severity_description, attack_description,
    recommendation_for_attack,
)


class ThreatPulsePDF(FPDF):
    """Custom PDF with ThreatPulse branding."""

    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(100, 100, 100)
        self.cell(0, 8, "ThreatPulse - Incident Report", align="L")
        self.cell(0, 8, datetime.now().strftime("%Y-%m-%d"), align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(59, 130, 246)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}} | CONFIDENTIAL", align="C")

    def section_title(self, title: str):
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(30, 41, 59)
        self.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def body_text(self, text: str):
        self.set_font("Helvetica", "", 10)
        self.set_text_color(51, 65, 85)
        self.multi_cell(0, 5, text)
        self.ln(3)

    def metric_row(self, label: str, value: str):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(30, 41, 59)
        self.cell(60, 7, label)
        self.set_font("Helvetica", "", 10)
        self.set_text_color(51, 65, 85)
        self.cell(0, 7, str(value), new_x="LMARGIN", new_y="NEXT")

    def severity_badge(self, severity: str):
        colors = {
            "Critical": (239, 68, 68),
            "High": (249, 115, 22),
            "Medium": (245, 158, 11),
            "Low": (59, 130, 246),
            "Info": (107, 114, 128),
        }
        r, g, b = colors.get(severity, (107, 114, 128))
        self.set_fill_color(r, g, b)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 9)
        self.cell(25, 6, severity, fill=True, align="C")
        self.set_text_color(0, 0, 0)


class ReportGenerator:
    """Generate various PDF reports from detection results."""

    def executive_summary(self, results: pd.DataFrame) -> bytes:
        """Generate executive summary report."""
        pdf = ThreatPulsePDF()
        pdf.alias_nb_pages()
        pdf.add_page()
        hdr = report_header()

        # Title page info
        pdf.set_font("Helvetica", "B", 24)
        pdf.set_text_color(30, 41, 59)
        pdf.ln(20)
        pdf.cell(0, 15, "Executive Summary", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 12)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 8, f"Generated: {hdr['generated']}", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(15)

        # Key metrics
        pdf.section_title("Key Metrics")
        total = len(results)
        attacks = (results["predicted_label"] != "Benign").sum() if "predicted_label" in results.columns else 0
        critical = (results["severity"] == "Critical").sum() if "severity" in results.columns else 0
        high = (results["severity"] == "High").sum() if "severity" in results.columns else 0

        pdf.metric_row("Total Flows Analyzed:", f"{total:,}")
        pdf.metric_row("Attacks Detected:", f"{attacks:,} ({attacks/max(total,1)*100:.1f}%)")
        pdf.metric_row("Critical Alerts:", str(critical))
        pdf.metric_row("High Alerts:", str(high))
        if "risk_score" in results.columns:
            pdf.metric_row("Average Risk Score:", f"{results['risk_score'].mean():.1f}")
        pdf.ln(5)

        # Severity breakdown
        if "severity" in results.columns:
            pdf.section_title("Severity Distribution")
            for sev in ["Critical", "High", "Medium", "Low", "Info"]:
                count = (results["severity"] == sev).sum()
                if count > 0:
                    pdf.severity_badge(sev)
                    pdf.set_font("Helvetica", "", 10)
                    pdf.cell(5, 6, "")
                    pdf.cell(0, 6, f" {count} detections - {severity_description(sev)}", new_x="LMARGIN", new_y="NEXT")
            pdf.ln(5)

        # Attack types
        if "predicted_label" in results.columns:
            pdf.section_title("Attack Types Detected")
            attack_counts = results[results["predicted_label"] != "Benign"]["predicted_label"].value_counts()
            for attack_type, count in attack_counts.items():
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(0, 7, f"{attack_type} ({count} occurrences)", new_x="LMARGIN", new_y="NEXT")
                pdf.body_text(attack_description(attack_type))

        # Recommendations
        pdf.add_page()
        pdf.section_title("Recommendations")
        if "predicted_label" in results.columns:
            seen_types = results[results["predicted_label"] != "Benign"]["predicted_label"].unique()
            for i, attack_type in enumerate(seen_types, 1):
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(0, 7, f"{i}. {attack_type}", new_x="LMARGIN", new_y="NEXT")
                pdf.body_text(recommendation_for_attack(attack_type))

        return bytes(pdf.output())

    def full_incident_report(self, results: pd.DataFrame) -> bytes:
        """Generate detailed incident report."""
        pdf = ThreatPulsePDF()
        pdf.alias_nb_pages()
        pdf.add_page()

        pdf.set_font("Helvetica", "B", 24)
        pdf.set_text_color(30, 41, 59)
        pdf.ln(20)
        pdf.cell(0, 15, "Full Incident Report", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 12)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 8, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(15)

        # Detection summary
        pdf.section_title("Detection Summary")
        total = len(results)
        attacks_df = results[results["predicted_label"] != "Benign"] if "predicted_label" in results.columns else pd.DataFrame()
        pdf.metric_row("Total Flows:", f"{total:,}")
        pdf.metric_row("Malicious Flows:", f"{len(attacks_df):,}")
        pdf.metric_row("Unique Source IPs:", f"{attacks_df['src_ip'].nunique() if len(attacks_df) > 0 else 0}")
        pdf.metric_row("Unique Target IPs:", f"{attacks_df['dst_ip'].nunique() if len(attacks_df) > 0 else 0}")
        pdf.ln(5)

        # Top incidents table
        if not attacks_df.empty:
            pdf.section_title("Top Incidents (by Risk Score)")
            top = attacks_df.nlargest(15, "risk_score") if "risk_score" in attacks_df.columns else attacks_df.head(15)

            # Table header
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_fill_color(241, 245, 249)
            col_widths = [30, 30, 20, 25, 20, 20, 45]
            headers = ["Source IP", "Dest IP", "Port", "Attack Type", "Severity", "Risk", "Timestamp"]
            for w, h in zip(col_widths, headers):
                pdf.cell(w, 7, h, border=1, fill=True, align="C")
            pdf.ln()

            # Table rows
            pdf.set_font("Helvetica", "", 7)
            for _, row in top.iterrows():
                pdf.cell(col_widths[0], 6, str(row.get("src_ip", ""))[:18], border=1)
                pdf.cell(col_widths[1], 6, str(row.get("dst_ip", ""))[:18], border=1)
                pdf.cell(col_widths[2], 6, str(row.get("dst_port", "")), border=1, align="C")
                pdf.cell(col_widths[3], 6, str(row.get("predicted_label", "")), border=1, align="C")
                pdf.cell(col_widths[4], 6, str(row.get("severity", "")), border=1, align="C")
                pdf.cell(col_widths[5], 6, f"{row.get('risk_score', 0):.1f}", border=1, align="C")
                ts = str(row.get("timestamp", ""))[:19]
                pdf.cell(col_widths[6], 6, ts, border=1, align="C")
                pdf.ln()

        # Incident Analysis (MITRE + SHAP explanations for top 5)
        if not attacks_df.empty:
            pdf.add_page()
            pdf.section_title("Incident Analysis")
            pdf.body_text(
                "SHAP-based explanations and MITRE ATT&CK mappings for the "
                "highest-risk incidents."
            )
            top5 = attacks_df.nlargest(5, "risk_score") if "risk_score" in attacks_df.columns else attacks_df.head(5)

            try:
                from src.detection.alert_explainer import AlertExplainer
                from src.detection.mitre_mapping import get_mitre_mapping
                from src.data_pipeline.feature_engineering import get_feature_columns

                explainer = AlertExplainer()
                feature_cols = get_feature_columns()

                for idx, (_, row) in enumerate(top5.iterrows(), 1):
                    predicted = str(row.get("predicted_label", "Unknown"))
                    confidence = float(row.get("classification_confidence", 0.0))
                    risk = float(row.get("risk_score", 0.0))

                    pdf.set_font("Helvetica", "B", 11)
                    pdf.set_text_color(30, 41, 59)
                    pdf.cell(
                        0, 8,
                        f"Incident {idx}: {predicted} - Risk {risk:.1f} "
                        f"({row.get('src_ip', '?')} -> {row.get('dst_ip', '?')})",
                        new_x="LMARGIN", new_y="NEXT",
                    )

                    # MITRE mapping
                    mitre = get_mitre_mapping(predicted)
                    if mitre.get("technique_id"):
                        pdf.metric_row(
                            "MITRE ATT&CK:",
                            f"{mitre['technique_id']} - {mitre['name']} ({mitre['tactic']})",
                        )
                    else:
                        pdf.metric_row("MITRE ATT&CK:", mitre["name"])

                    # SHAP explanation
                    try:
                        fv = {col: float(row.get(col, 0.0)) for col in feature_cols}
                        explanation = explainer.explain_flow(fv, predicted, confidence)
                        # Sanitize for fpdf2 (ASCII only)
                        summary = explanation["summary"].replace("\u2014", "-").replace("\u2013", "-")
                        pdf.body_text(summary)
                    except Exception:
                        pdf.body_text("SHAP explanation unavailable for this flow.")

                    pdf.ln(2)
            except Exception as e:
                logger.warning(f"Could not generate incident analysis: {e}")
                pdf.body_text(
                    "Incident analysis unavailable - models may need retraining."
                )

        # Recommendations
        pdf.add_page()
        pdf.section_title("Recommendations")
        if "predicted_label" in results.columns:
            for i, atype in enumerate(results[results["predicted_label"] != "Benign"]["predicted_label"].unique(), 1):
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(0, 7, f"{i}. {atype}", new_x="LMARGIN", new_y="NEXT")
                pdf.body_text(recommendation_for_attack(atype))

        return bytes(pdf.output())

    def top_threats_report(self, results: pd.DataFrame) -> bytes:
        """Generate top threats summary report."""
        pdf = ThreatPulsePDF()
        pdf.alias_nb_pages()
        pdf.add_page()

        pdf.set_font("Helvetica", "B", 24)
        pdf.set_text_color(30, 41, 59)
        pdf.ln(20)
        pdf.cell(0, 15, "Top Threats Report", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(15)

        if "predicted_label" not in results.columns:
            pdf.body_text("No detection data available.")
            return bytes(pdf.output())

        attacks = results[results["predicted_label"] != "Benign"]
        if attacks.empty:
            pdf.body_text("No threats detected in the analyzed data.")
            return bytes(pdf.output())

        # Top IPs
        pdf.section_title("Top Threat Sources")
        top_ips = attacks.groupby("src_ip").agg(
            count=("predicted_label", "count"),
            avg_risk=("risk_score", "mean"),
            types=("predicted_label", lambda x: ", ".join(x.unique())),
        ).sort_values("count", ascending=False).head(10)

        for ip, row in top_ips.iterrows():
            pdf.set_font("Helvetica", "B", 10)
            pdf.cell(0, 7, f"{ip} - {row['count']} attacks (avg risk: {row['avg_risk']:.1f})", new_x="LMARGIN", new_y="NEXT")
            pdf.body_text(f"Attack types: {row['types']}")

        return bytes(pdf.output())
