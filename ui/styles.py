"""Responsive, emoji-free minimalist CSS for the IntraSocial Streamlit interface."""

APP_CSS = """
<style>
    :root {
        --bg-page: #f4f6f9;
        --bg-card: #ffffff;
        --text-primary: #111827;
        --text-secondary: #4b5563;
        --text-muted: #6b7280;
        --border-subtle: #e5e7eb;
        --accent: #1d4ed8;
        --accent-soft: #eff6ff;
        --badge-bg: #f3f4f6;
        --success-bg: #ecfdf5;
        --success-fg: #065f46;
    }

    .stApp {
        background-color: var(--bg-page);
        color: var(--text-primary);
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }

    .block-container {
        max-width: 960px;
        padding-top: 1.5rem;
        padding-bottom: 3rem;
        padding-left: 1.25rem;
        padding-right: 1.25rem;
    }

    .isoc-header {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.25rem;
        margin-bottom: 1rem;
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.75rem;
    }

    .isoc-brand {
        font-size: 1.25rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--text-primary);
        margin: 0;
    }

    .isoc-subtitle {
        font-size: 0.85rem;
        color: var(--text-muted);
        margin: 0.15rem 0 0 0;
    }

    .isoc-pill {
        display: inline-block;
        padding: 0.2rem 0.6rem;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        background: var(--accent-soft);
        color: var(--accent);
        border: 1px solid #bfdbfe;
    }

    .isoc-pill-secure {
        background: var(--success-bg);
        color: var(--success-fg);
        border: 1px solid #a7f3d0;
    }

    .isoc-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.75rem;
    }

    .isoc-card-title {
        font-size: 1.02rem;
        font-weight: 600;
        color: var(--text-primary);
        margin: 0 0 0.35rem 0;
    }

    .isoc-meta {
        font-size: 0.8rem;
        color: var(--text-muted);
        margin-bottom: 0.6rem;
    }

    .isoc-body {
        font-size: 0.94rem;
        line-height: 1.55;
        color: var(--text-secondary);
        white-space: pre-wrap;
        word-break: break-word;
    }

    .isoc-tag {
        display: inline-block;
        margin-right: 0.35rem;
        margin-top: 0.45rem;
        padding: 0.15rem 0.5rem;
        border-radius: 6px;
        background: var(--badge-bg);
        color: var(--text-secondary);
        font-size: 0.75rem;
        font-weight: 500;
    }

    .isoc-msg {
        border-radius: 10px;
        padding: 0.75rem 0.95rem;
        margin-bottom: 0.55rem;
        border: 1px solid var(--border-subtle);
        max-width: 85%;
        word-break: break-word;
    }

    .isoc-msg-mine {
        background: var(--accent-soft);
        border-color: #bfdbfe;
        margin-left: auto;
    }

    .isoc-msg-peer {
        background: var(--bg-card);
        margin-right: auto;
    }

    .isoc-msg-meta {
        font-size: 0.74rem;
        color: var(--text-muted);
        margin-bottom: 0.25rem;
    }

    .isoc-fp {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.78rem;
        background: #f8fafc;
        border: 1px solid var(--border-subtle);
        padding: 0.25rem 0.5rem;
        border-radius: 6px;
        color: var(--text-primary);
    }

    div.stButton > button {
        border-radius: 8px;
        font-weight: 500;
        min-height: 2.5rem;
    }

    @media (max-width: 768px) {
        .block-container {
            padding-top: 0.75rem;
            padding-left: 0.75rem;
            padding-right: 0.75rem;
        }
        .isoc-header {
            padding: 0.85rem;
        }
        .isoc-msg {
            max-width: 96%;
        }
        div.stButton > button {
            width: 100%;
        }
    }
</style>
"""
