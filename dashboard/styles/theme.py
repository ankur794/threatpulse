"""Dark cybersecurity theme for the dashboard."""

# Color palette
COLORS = {
    "bg_primary": "#0a0e17",
    "bg_secondary": "#111827",
    "bg_card": "#1a1f2e",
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
        "paper_bgcolor": COLORS["bg_card"],
        "plot_bgcolor": COLORS["bg_card"],
        "font": {"color": COLORS["text_primary"], "family": "Inter, sans-serif"},
        "xaxis": {
            "gridcolor": COLORS["border"],
            "zerolinecolor": COLORS["border"],
        },
        "yaxis": {
            "gridcolor": COLORS["border"],
            "zerolinecolor": COLORS["border"],
        },
        "colorway": [
            COLORS["accent_cyan"], COLORS["accent_blue"], COLORS["accent_green"],
            COLORS["accent_yellow"], COLORS["accent_orange"], COLORS["accent_red"],
            COLORS["accent_purple"],
        ],
        "margin": {"l": 40, "r": 20, "t": 40, "b": 40},
    }
}

CUSTOM_CSS = """
<style>
    .stApp {
        background-color: #0a0e17;
    }
    .stMetric {
        background-color: #1a1f2e;
        padding: 15px;
        border-radius: 10px;
        border: 1px solid #1e293b;
    }
    .stMetric label {
        color: #94a3b8 !important;
    }
    .stMetric [data-testid="stMetricValue"] {
        color: #e2e8f0 !important;
    }
    div[data-testid="stSidebar"] {
        background-color: #111827;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: #1a1f2e;
        border-radius: 8px;
        color: #94a3b8;
        padding: 8px 16px;
    }
    .stTabs [aria-selected="true"] {
        background-color: #3b82f6;
        color: white;
    }
    h1, h2, h3 {
        color: #e2e8f0 !important;
    }
    .stDataFrame {
        border: 1px solid #1e293b;
        border-radius: 8px;
    }
</style>
"""
