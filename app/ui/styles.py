"""Mobile-friendly, emoji-free CSS styling for IntraSocial."""

from __future__ import annotations

import html

APP_CSS = """
<style>
    /* Global layout & mobile-first spacing */
    .block-container {
        max-width: 860px;
        padding-top: 1.25rem;
        padding-bottom: 3rem;
        padding-left: 1rem;
        padding-right: 1rem;
    }

    /* Hide default Streamlit chrome clutter for clean UX */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}

    /* Header banner */
    .intra-topbar {
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 10px;
        padding: 0.9rem 1.1rem;
        margin-bottom: 1rem;
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.5rem;
    }
    .intra-brand {
        font-size: 1.25rem;
        font-weight: 700;
        color: #0F172A;
        letter-spacing: -0.01em;
    }
    .intra-subtitle {
        font-size: 0.82rem;
        color: #475569;
    }
    .intra-pill {
        display: inline-block;
        background: #EFF6FF;
        color: #1D4ED8;
        border: 1px solid #BFDBFE;
        border-radius: 999px;
        padding: 0.2rem 0.65rem;
        font-size: 0.78rem;
        font-weight: 600;
    }
    .intra-pill-sec {
        display: inline-block;
        background: #ECFDF5;
        color: #047857;
        border: 1px solid #A7F3D0;
        border-radius: 999px;
        padding: 0.2rem 0.65rem;
        font-size: 0.78rem;
        font-weight: 600;
    }
    .intra-fingerprint {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.78rem;
        background: #F1F5F9;
        color: #1E293B;
        padding: 0.3rem 0.55rem;
        border-radius: 6px;
        border: 1px solid #CBD5E1;
        word-break: break-all;
    }
    .intra-msg-mine {
        background: #EFF6FF;
        border: 1px solid #BFDBFE;
        border-radius: 10px;
        padding: 0.65rem 0.85rem;
        margin-bottom: 0.5rem;
    }
    .intra-msg-peer {
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 10px;
        padding: 0.65rem 0.85rem;
        margin-bottom: 0.5rem;
    }
    .intra-msg-meta {
        font-size: 0.75rem;
        color: #64748B;
        margin-bottom: 0.2rem;
    }
    .intra-msg-body {
        font-size: 0.94rem;
        color: #0F172A;
        white-space: pre-wrap;
        word-break: break-word;
    }

    /* Touch-friendly controls for mobile devices */
    div.stButton > button,
    div.stFormSubmitButton > button {
        min-height: 44px;
        border-radius: 8px;
        font-weight: 600;
    }
    input, textarea, select {
        font-size: 16px !important;
    }

    @media (max-width: 640px) {
        .block-container {
            padding-top: 0.75rem;
            padding-left: 0.65rem;
            padding-right: 0.65rem;
        }
        .intra-topbar {
            padding: 0.75rem 0.85rem;
        }
    }
</style>
"""


def esc(value: object) -> str:
    """Escape text safely before rendering inside HTML templates."""
    return html.escape(str(value or ""), quote=True)
