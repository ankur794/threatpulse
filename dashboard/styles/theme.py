"""Professional dark cybersecurity theme for the ThreatPulse dashboard."""

# Color palette
COLORS = {
    "bg_primary": "#0a0e17",
    "bg_secondary": "#111827",
    "bg_card": "#1a1f2e",
    "bg_card_hover": "#1e2538",
    "text_primary": "#e2e8f0",
    "text_secondary": "#94a3b8",
    "accent_blue": "#3b82f6",
    "accent_cyan": "#06b6d4",
    "accent_green": "#10b981",
    "accent_yellow": "#f59e0b",
    "accent_orange": "#f97316",
    "accent_red": "#ef4444",
    "accent_purple": "#8b5cf6",
    "border": "#1e293b",
    "glow_cyan": "rgba(6, 182, 212, 0.3)",
    "glow_red": "rgba(239, 68, 68, 0.3)",
}

SEVERITY_COLORS = {
    "Critical": "#ef4444",
    "High": "#f97316",
    "Medium": "#f59e0b",
    "Low": "#3b82f6",
    "Info": "#6b7280",
}

ATTACK_COLORS = {
    "Benign": "#10b981",
    "DDoS": "#ef4444",
    "PortScan": "#f97316",
    "BruteForce": "#f59e0b",
    "Botnet": "#8b5cf6",
    "WebAttack": "#06b6d4",
}

PLOTLY_TEMPLATE = {
    "layout": {
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(26,31,46,0.6)",
        "font": {"color": COLORS["text_primary"], "family": "'Inter', 'Segoe UI', sans-serif", "size": 12},
        "xaxis": {
            "gridcolor": "rgba(30,41,59,0.5)",
            "zerolinecolor": COLORS["border"],
            "title_font": {"size": 11, "color": COLORS["text_secondary"]},
            "tickfont": {"size": 10, "color": COLORS["text_secondary"]},
        },
        "yaxis": {
            "gridcolor": "rgba(30,41,59,0.5)",
            "zerolinecolor": COLORS["border"],
            "title_font": {"size": 11, "color": COLORS["text_secondary"]},
            "tickfont": {"size": 10, "color": COLORS["text_secondary"]},
        },
        "colorway": [
            COLORS["accent_cyan"], COLORS["accent_blue"], COLORS["accent_green"],
            COLORS["accent_yellow"], COLORS["accent_orange"], COLORS["accent_red"],
            COLORS["accent_purple"],
        ],
        "margin": {"l": 50, "r": 20, "t": 50, "b": 50},
        "title": {"font": {"size": 14, "color": COLORS["text_secondary"]}},
        "hoverlabel": {
            "bgcolor": COLORS["bg_card"],
            "font_size": 12,
            "font_color": COLORS["text_primary"],
            "bordercolor": COLORS["accent_cyan"],
        },
    }
}

CUSTOM_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

    .stApp {
        background: linear-gradient(135deg, #0a0e17 0%, #0d1322 50%, #0a0e17 100%);
        font-family: 'Inter', 'Segoe UI', sans-serif;
    }

    /* ---- Sidebar ---- */
    div[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1525 0%, #111827 100%);
        border-right: 1px solid rgba(6, 182, 212, 0.15);
    }
    div[data-testid="stSidebar"] .stRadio > label {
        color: #94a3b8 !important;
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        font-weight: 600;
    }
    div[data-testid="stSidebar"] .stRadio > div > label {
        padding: 8px 12px !important;
        border-radius: 8px;
        transition: all 0.2s ease;
    }
    div[data-testid="stSidebar"] .stRadio > div > label:hover {
        background: rgba(6, 182, 212, 0.08);
    }
    div[data-testid="stSidebar"] .stRadio > div > label[data-checked="true"] {
        background: rgba(6, 182, 212, 0.12);
        border-left: 3px solid #06b6d4;
    }

    /* ---- Headers ---- */
    h1 {
        color: #e2e8f0 !important;
        font-weight: 700 !important;
        letter-spacing: -0.02em;
    }
    h2, h3 {
        color: #cbd5e1 !important;
        font-weight: 600 !important;
    }

    /* ---- KPI Cards ---- */
    div[data-testid="stMetric"] {
        background: linear-gradient(145deg, #1a1f2e 0%, #151a28 100%);
        border: 1px solid rgba(30, 41, 59, 0.8);
        border-radius: 12px;
        padding: 20px 24px;
        box-shadow: 0 4px 24px rgba(0, 0, 0, 0.3), inset 0 1px 0 rgba(255,255,255,0.03);
        transition: all 0.3s ease;
    }
    div[data-testid="stMetric"]:hover {
        border-color: rgba(6, 182, 212, 0.3);
        box-shadow: 0 4px 24px rgba(0, 0, 0, 0.3), 0 0 20px rgba(6, 182, 212, 0.08);
    }
    div[data-testid="stMetric"] label {
        color: #64748b !important;
        font-size: 0.75rem !important;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        font-weight: 600;
    }
    div[data-testid="stMetric"] [data-testid="stMetricValue"] {
        color: #f1f5f9 !important;
        font-weight: 700 !important;
        font-size: 1.8rem !important;
        font-family: 'JetBrains Mono', monospace !important;
    }
    div[data-testid="stMetric"] [data-testid="stMetricDelta"] {
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.8rem !important;
    }

    /* ---- Data Tables ---- */
    .stDataFrame {
        border: 1px solid rgba(30, 41, 59, 0.6);
        border-radius: 12px;
        overflow: hidden;
    }
    .stDataFrame [data-testid="stDataFrameResizable"] {
        border-radius: 12px;
    }

    /* ---- Tabs ---- */
    .stTabs [data-baseweb="tab-list"] {
        gap: 4px;
        background: rgba(26, 31, 46, 0.5);
        border-radius: 12px;
        padding: 4px;
    }
    .stTabs [data-baseweb="tab"] {
        background: transparent;
        border-radius: 8px;
        color: #94a3b8;
        padding: 10px 20px;
        font-weight: 500;
        font-size: 0.85rem;
        transition: all 0.2s ease;
    }
    .stTabs [data-baseweb="tab"]:hover {
        color: #e2e8f0;
        background: rgba(59, 130, 246, 0.1);
    }
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #3b82f6, #2563eb) !important;
        color: white !important;
        font-weight: 600;
        box-shadow: 0 2px 12px rgba(59, 130, 246, 0.3);
    }

    /* ---- Buttons ---- */
    .stButton > button[kind="primary"] {
        background: linear-gradient(135deg, #06b6d4, #0891b2) !important;
        border: none;
        border-radius: 8px;
        font-weight: 600;
        letter-spacing: 0.02em;
        box-shadow: 0 2px 12px rgba(6, 182, 212, 0.3);
        transition: all 0.3s ease;
    }
    .stButton > button[kind="primary"]:hover {
        box-shadow: 0 4px 20px rgba(6, 182, 212, 0.5);
        transform: translateY(-1px);
    }

    /* ---- Download Button ---- */
    .stDownloadButton > button {
        background: linear-gradient(135deg, #10b981, #059669) !important;
        border: none;
        border-radius: 8px;
        color: white !important;
        font-weight: 600;
        box-shadow: 0 2px 12px rgba(16, 185, 129, 0.3);
    }

    /* ---- Selectbox / Multiselect ---- */
    .stSelectbox > div > div,
    .stMultiSelect > div > div {
        background: #1a1f2e !important;
        border-color: #1e293b !important;
        border-radius: 8px;
    }

    /* ---- Plotly chart containers ---- */
    .stPlotlyChart {
        background: linear-gradient(145deg, rgba(26,31,46,0.4) 0%, rgba(21,26,40,0.4) 100%);
        border: 1px solid rgba(30,41,59,0.5);
        border-radius: 12px;
        padding: 8px;
        box-shadow: 0 4px 24px rgba(0, 0, 0, 0.2);
    }

    /* ---- Dividers ---- */
    hr {
        border-color: rgba(30, 41, 59, 0.5) !important;
        margin: 1.5rem 0 !important;
    }

    /* ---- Expander ---- */
    .streamlit-expanderHeader {
        background: #1a1f2e;
        border-radius: 8px;
        font-weight: 500;
    }

    /* ---- Scrollbar ---- */
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: #0a0e17; }
    ::-webkit-scrollbar-thumb { background: #1e293b; border-radius: 3px; }
    ::-webkit-scrollbar-thumb:hover { background: #334155; }

    /* ---- KPI card word-break fix ---- */
    div[data-testid="stMetric"] label,
    div[data-testid="stMetric"] [data-testid="stMetricValue"],
    div[data-testid="stMetric"] [data-testid="stMetricDelta"] {
        word-break: keep-all !important;
        overflow-wrap: normal !important;
        white-space: nowrap !important;
    }

    /* ---- Mobile responsive ---- */
    @media (max-width: 768px) {
        div[data-testid="stMetric"] {
            padding: 12px 14px;
        }
        div[data-testid="stMetric"] [data-testid="stMetricValue"] {
            font-size: 1.3rem !important;
        }
        /* Force KPI columns to stack on mobile */
        div[data-testid="stHorizontalBlock"] {
            flex-wrap: wrap !important;
        }
        div[data-testid="stHorizontalBlock"] > div[data-testid="stColumn"] {
            min-width: 100% !important;
            flex: 1 1 100% !important;
        }
    }
    @media (min-width: 769px) and (max-width: 1024px) {
        /* Medium screens: 2 cards per row */
        div[data-testid="stHorizontalBlock"] {
            flex-wrap: wrap !important;
        }
        div[data-testid="stHorizontalBlock"] > div[data-testid="stColumn"] {
            min-width: 45% !important;
            flex: 1 1 45% !important;
        }
    }

    /* ---- Status pulse animation ---- */
    @keyframes pulse-glow {
        0%, 100% { box-shadow: 0 0 8px rgba(6, 182, 212, 0.4); }
        50% { box-shadow: 0 0 20px rgba(6, 182, 212, 0.7); }
    }
    .live-indicator {
        display: inline-block;
        width: 8px; height: 8px;
        background: #10b981;
        border-radius: 50%;
        animation: pulse-glow 2s ease-in-out infinite;
        margin-right: 8px;
    }
</style>
"""

# HTML building blocks
def severity_badge_html(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#6b7280")
    return f'<span style="background:{color};color:white;padding:3px 10px;border-radius:4px;font-size:0.75rem;font-weight:600;letter-spacing:0.05em">{severity.upper()}</span>'

def status_dot_html(color: str = "#10b981") -> str:
    return f'<span style="display:inline-block;width:8px;height:8px;background:{color};border-radius:50%;margin-right:6px;box-shadow:0 0 8px {color}"></span>'
