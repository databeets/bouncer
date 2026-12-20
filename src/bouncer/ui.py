"""Zero-dependency single-page Web UI for bouncer — MCP Capability Gateway.

Served on GET / when BouncerServer(..., enable_ui=True). Uses pure HTML/CSS/JS
with native <dialog>, Light/Dark/System theme switching, accessible semantic
markup, nonce-protected inline script/style, cookie-backed authentication
(zero embedded secrets), and DOM-only textContent rendering (zero innerHTML,
zero external CDNs or fonts).
"""

from __future__ import annotations

import base64
import html
import json
import struct

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<style>'
    '.bg{fill:#FFFFFF;stroke:#DDD9D0}.frame{stroke:#1B1E24}.door,.floor{fill:#1B1E24}'
    '@media(prefers-color-scheme:dark){'
    '.bg{fill:#1B1E24;stroke:#3A4252}.frame{stroke:#5A667E}.door{fill:#2B3240}.floor{fill:#5A667E}}'
    '</style>'
    '<rect class="bg" x="1" y="1" width="30" height="30" rx="7" stroke-width="1.5"/>'
    '<rect class="frame" x="8.5" y="5.5" width="15" height="20.5" rx="1.4" fill="#F7CD3E" stroke-width="1.8" stroke-linejoin="round"/>'
    '<path class="door" d="M9 6L20 7.7V24.6L9 25.8Z"/>'
    '<circle cx="17.2" cy="16.4" r="1.8" fill="#F7CD3E"/>'
    '<rect class="floor" x="6.5" y="25.2" width="19" height="1.8" rx="0.9"/>'
    '</svg>'
)

_FAVICON_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAAAXNSR0IArs4c6QAAADhlWElmTU0A"
    "KgAAAAgAAYdpAAQAAAABAAAAGgAAAAAAAqACAAQAAAABAAAAQKADAAQAAAABAAAAQAAAAABlmWCK"
    "AAAGIElEQVR4Ae1bTWwbRRR+9q7t/NZJ7Pw4Py0hAhK4gRAHuHClByQEBwRqkCgSXKuooCIVcaAg"
    "QConLlwoAi4g6AGJAycECCFxCyghaQnNvxsnsfPr/zDf2OPdNZv1rOLN2thPWo3nd9/35s3M2/F7"
    "niNGZIOy2QylU4eUyaQpn8uRze423iTX1OPxkFdRyOfzkz/QSqrqk+tYbKXKtAbo3cQW7e/GKZ1O"
    "ynRxrY3f30LtnV3UGeyREobHSgPy+Rxtx6K0k4i5PtN2JQrNOBMMU3e4n7xe5djuxwrg8GCP7q7f"
    "oVw2a+zMBm4JtJEvECBFgQJ5jPWnnjuiXC5LmVSKkqkDYjNl4EBRVeobOEetbR2GcpExFQDUfSO6"
    "JNrwNNDSSsGuXmrrCDKJeg11tZLJ5/N0sJegRHyDUslDA1u9/SN8WRgKWeY/AigHD/UJ9w9TB1tX"
    "9UR7bL+KRZcJy1iQmRAMAoDary3fFu3J5w/QwOAoT0uFdfQjk07R+uoCIRUUGR4zLIeSLkNSWPOC"
    "AH5o5L66BQ8cZhiAUa8VJQFgtxcbHtQeM4/ztd4JGDiW4kkAjMAqiNsBOOdx1AnCmof0ZGn2rzm6"
    "8dkXNDM7Sym2GztJAXb6TIyP0+SFF2j8gfulXgUswHR3raDhwBrs6eV2At8DtjejtL25zgfDbj90"
    "Vm5gdPjq629o6vIVdhRpm40UVydspLCZ/fD9a/Tcs89Ij7SyOFc6HbpDA9QdYjYCesPCE4SjTpYw"
    "826AB38QON4NHmRJj01gVrltL8xbZuTgnJclqL1+5n1sQbW3eijgY4+/kPqZaQ6rrFoUi+dofTNP"
    "h8O7wcO777wtNTzHBl6YsQSTHthVfNgIgoVnx8jBmtdThhmN8V1YYpo1prJ99OyASmNDKo2yZ2yY"
    "pYOFNNhR2oP1w1j+zmSP6MlXoyUhlPNg1RnYgDGZ3OfNgF3FV50gmLd2SGbDy7Kt4e+VLH/Kx+4J"
    "euneojC4cIpCGulTmJltrjU+1UPhLqUkABke9O8FRiEAYFfxSSuoYNuLnPPpViJPW4k0/T6jTQLe"
    "iqV0T6SgMR+/3lNVRvQYgV01fs+bS72qHEgMhqU0v5Tlj0Rzm000jMBufxHafF2tN28KoNZnyGn+"
    "mhrgtIRrffymBtT6DDnNX1MDnJZwrY/f1IBanyGn+Wt4DeB3gk5L2Wr8Ryb8dOGpdoqEFZpbzNAn"
    "3+7RnXXtC9WqbzXqXBXA+cdb6PqlbnYJU/hCe3jcT+efaKXn34zR7D9lf8lVA63JGK4tAYW9+epF"
    "/M2mfZ6Cv842L70xecaEVWeKXBMArsVC7GbHjB590N7NlNkYsmWuCWD3oHCxacbozv7xdWbtT1Lm"
    "mgCiW3n6ddr8T5SbP2oXtScBJ9PXNQGAuamPtmlmIWPg84ffDun6lzuGMiczrp4C0IKnpzbosYf8"
    "NMCOwfnFLP1x2ygQJ8FjbFcFAAaYTwNbCsZbYZSfFrm6BE4LpNV7mgKwkk4j1DU1oBFm2QpjUwOs"
    "pNMIdU0NaIRZtsLY1ACj/47m2mIltfqu0zACu6p3hoTXtR2Cz141CK4ykRBzaAx52aNQP/+t8HvC"
    "8vHhIwRHKUF2edBjBHYVkRaC4HIuQ6tra/Tpjc8pHk9UbA6nLNx6wcGcPzzPojyK+aLTFq3Gcvwh"
    "sv4aTKbydKhjMxHfoWvvfUAvTb5Ig5FIRX70GIFdRZiJIPjbw+W8kqfYy6+8RtPTf4pulinc93N4"
    "DJc8mhoWOpfnLYc0VM7fukV4fvr5F/r+u5uGuvIMsPGYgmIFsHsRY4MwE06MW/jbV6KlxeVKTU69"
    "XoYnjg0zwgiYgZ2fAoixEYRgg0r01tUrFAye3s1tJX7AC3iqRHpsAjP3FYbH5NLCTCkuqC9yru4C"
    "JCqBRwCFcJbG7j8yOqFpAFQBAUaCEGmhDzIQ5fWaAgswCQJWEV5XMoQQXYUAIxACChBpoXeiFJ3r"
    "LQUGjqUYOgOMwCqoJAAESSC6ShCktrI0X9eaYIYBGPVhdIaYIYBv6KApMfvlQkB5w4TNCSE0dOCk"
    "EAI2EITTNGTorBACUtgJWBYNFzytF4L4zUNs/kfh8/8CsK+wH0i6zvQAAAAASUVORK5CYII="
)
FAVICON_PNG_BYTES = base64.b64decode(_FAVICON_PNG_B64)
FAVICON_ICO_BYTES = (
    struct.pack("<HHH", 0, 1, 1)
    + struct.pack("<BBBBHHII", 64, 64, 0, 0, 1, 32, len(FAVICON_PNG_BYTES), 22)
    + FAVICON_PNG_BYTES
)

_BRAND_DOOR_SVG = """<svg class="brand-icon" viewBox="0 0 1024 1024" aria-hidden="true">
          <rect x="64" y="64" width="896" height="896" rx="200" fill="var(--brand-tile-bg)" stroke="var(--brand-tile-stroke)" stroke-width="24"/>
          <rect x="292" y="218" width="440" height="588" rx="22" fill="#F7CD3E" stroke="var(--brand-frame)" stroke-width="26" stroke-linejoin="round"/>
          <path d="M305 224 L616 266 L616 764 L305 796 Z" fill="var(--brand-door)"/>
          <path d="M332 254 L590 288 L590 742 L332 768 Z" fill="var(--brand-door-bevel)"/>
          <path d="M616 266 L638 269 L638 761 L616 764 Z" fill="var(--brand-door-edge)"/>
          <circle cx="548" cy="526" r="46" fill="#F7CD3E" stroke="#1B1E24" stroke-width="14"/>
          <circle cx="536" cy="514" r="11" fill="#FFF3B8" opacity="0.88"/>
          <rect x="244" y="794" width="536" height="26" rx="13" fill="var(--brand-frame)"/>
        </svg>"""

_THEME_INIT_JS = """(function () {
      try {
        var saved = localStorage.getItem("bouncer-theme");
        if (saved === "light" || saved === "dark") {
          document.documentElement.setAttribute("data-theme", saved);
        }
      } catch (_e) {}
    })();"""

_THEME_PALETTE_CSS = """    :root {
      /* Light palette */
      --bg-light: #f4f6f8;
      --surface-light: #ffffff;
      --surface-2-light: #f8fafc;
      --surface-inset-light: #eef2f6;
      --border-light: #cbd5e1;
      --border-subtle-light: #e2e8f0;
      --text-light: #0f172a;
      --text-muted-light: #475569;
      --accent-light: #1d4ed8;
      --accent-text-light: #ffffff;
      --ok-light: #15803d;
      --ok-bg-light: #dcfce7;
      --ok-border-light: #86efac;
      --warn-light: #b45309;
      --warn-bg-light: #fef3c7;
      --warn-border-light: #fcd34d;
      --bad-light: #b91c1c;
      --bad-bg-light: #fee2e2;
      --bad-border-light: #fca5a5;
      --info-light: #0369a1;
      --info-bg-light: #e0f2fe;
      --info-border-light: #7dd3fc;
      --live-light: #c2410c;
      --live-bg-light: #ffedd5;
      --live-border-light: #fdba74;
      --focus-light: #1d4ed8;
      --shadow-light: 0 1px 2px rgba(15, 23, 42, 0.06);
      --backdrop-light: rgba(15, 23, 42, 0.48);

      /* Dark palette */
      --bg-dark: #0b1120;
      --surface-dark: #111827;
      --surface-2-dark: #172033;
      --surface-inset-dark: #0f172a;
      --border-dark: #334155;
      --border-subtle-dark: #1e293b;
      --text-dark: #f1f5f9;
      --text-muted-dark: #94a3b8;
      --accent-dark: #60a5fa;
      --accent-text-dark: #0b1120;
      --ok-dark: #4ade80;
      --ok-bg-dark: rgba(22, 101, 52, 0.32);
      --ok-border-dark: #166534;
      --warn-dark: #fbbf24;
      --warn-bg-dark: rgba(146, 64, 14, 0.32);
      --warn-border-dark: #92400e;
      --bad-dark: #f87171;
      --bad-bg-dark: rgba(153, 27, 27, 0.34);
      --bad-border-dark: #991b1b;
      --info-dark: #38bdf8;
      --info-bg-dark: rgba(7, 89, 133, 0.34);
      --info-border-dark: #075985;
      --live-dark: #fb923c;
      --live-bg-dark: rgba(154, 52, 18, 0.36);
      --live-border-dark: #9a3412;
      --focus-dark: #93c5fd;
      --shadow-dark: 0 1px 3px rgba(0, 0, 0, 0.45);
      --backdrop-dark: rgba(2, 6, 23, 0.72);

      /* Fallback defaults (light) */
      --bg: var(--bg-light);
      --surface: var(--surface-light);
      --surface-2: var(--surface-2-light);
      --surface-inset: var(--surface-inset-light);
      --border: var(--border-light);
      --border-subtle: var(--border-subtle-light);
      --text: var(--text-light);
      --text-muted: var(--text-muted-light);
      --accent: var(--accent-light);
      --accent-text: var(--accent-text-light);
      --ok: var(--ok-light);
      --ok-bg: var(--ok-bg-light);
      --ok-border: var(--ok-border-light);
      --warn: var(--warn-light);
      --warn-bg: var(--warn-bg-light);
      --warn-border: var(--warn-border-light);
      --bad: var(--bad-light);
      --bad-bg: var(--bad-bg-light);
      --bad-border: var(--bad-border-light);
      --info: var(--info-light);
      --info-bg: var(--info-bg-light);
      --info-border: var(--info-border-light);
      --live: var(--live-light);
      --live-bg: var(--live-bg-light);
      --live-border: var(--live-border-light);
      --focus: var(--focus-light);
      --shadow: var(--shadow-light);
      --backdrop: var(--backdrop-light);
      --brand-tile-bg: #ffffff;
      --brand-tile-stroke: #ddd9d0;
      --brand-frame: #1b1e24;
      --brand-door: #1b1e24;
      --brand-door-bevel: #262b35;
      --brand-door-edge: #3a4252;

      color-scheme: light dark;
      accent-color: var(--accent);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }

    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg: var(--bg-dark);
        --surface: var(--surface-dark);
        --surface-2: var(--surface-2-dark);
        --surface-inset: var(--surface-inset-dark);
        --border: var(--border-dark);
        --border-subtle: var(--border-subtle-dark);
        --text: var(--text-dark);
        --text-muted: var(--text-muted-dark);
        --accent: var(--accent-dark);
        --accent-text: var(--accent-text-dark);
        --ok: var(--ok-dark);
        --ok-bg: var(--ok-bg-dark);
        --ok-border: var(--ok-border-dark);
        --warn: var(--warn-dark);
        --warn-bg: var(--warn-bg-dark);
        --warn-border: var(--warn-border-dark);
        --bad: var(--bad-dark);
        --bad-bg: var(--bad-bg-dark);
        --bad-border: var(--bad-border-dark);
        --info: var(--info-dark);
        --info-bg: var(--info-bg-dark);
        --info-border: var(--info-border-dark);
        --live: var(--live-dark);
        --live-bg: var(--live-bg-dark);
        --live-border: var(--live-border-dark);
        --focus: var(--focus-dark);
        --shadow: var(--shadow-dark);
        --backdrop: var(--backdrop-dark);
        --brand-tile-bg: #1b1e24;
        --brand-tile-stroke: #3a4252;
        --brand-frame: #535f76;
        --brand-door: #252b36;
        --brand-door-bevel: #303847;
        --brand-door-edge: #4b566c;
      }
    }

    :root[data-theme="light"] {
      color-scheme: light;
      --bg: var(--bg-light);
      --surface: var(--surface-light);
      --surface-2: var(--surface-2-light);
      --surface-inset: var(--surface-inset-light);
      --border: var(--border-light);
      --border-subtle: var(--border-subtle-light);
      --text: var(--text-light);
      --text-muted: var(--text-muted-light);
      --accent: var(--accent-light);
      --accent-text: var(--accent-text-light);
      --ok: var(--ok-light);
      --ok-bg: var(--ok-bg-light);
      --ok-border: var(--ok-border-light);
      --warn: var(--warn-light);
      --warn-bg: var(--warn-bg-light);
      --warn-border: var(--warn-border-light);
      --bad: var(--bad-light);
      --bad-bg: var(--bad-bg-light);
      --bad-border: var(--bad-border-light);
      --info: var(--info-light);
      --info-bg: var(--info-bg-light);
      --info-border: var(--info-border-light);
      --live: var(--live-light);
      --live-bg: var(--live-bg-light);
      --live-border: var(--live-border-light);
      --focus: var(--focus-light);
      --shadow: var(--shadow-light);
      --backdrop: var(--backdrop-light);
      --brand-tile-bg: #ffffff;
      --brand-tile-stroke: #ddd9d0;
      --brand-frame: #1b1e24;
      --brand-door: #1b1e24;
      --brand-door-bevel: #262b35;
      --brand-door-edge: #3a4252;
    }

    :root[data-theme="dark"] {
      color-scheme: dark;
      --bg: var(--bg-dark);
      --surface: var(--surface-dark);
      --surface-2: var(--surface-2-dark);
      --surface-inset: var(--surface-inset-dark);
      --border: var(--border-dark);
      --border-subtle: var(--border-subtle-dark);
      --text: var(--text-dark);
      --text-muted: var(--text-muted-dark);
      --accent: var(--accent-dark);
      --accent-text: var(--accent-text-dark);
      --ok: var(--ok-dark);
      --ok-bg: var(--ok-bg-dark);
      --ok-border: var(--ok-border-dark);
      --warn: var(--warn-dark);
      --warn-bg: var(--warn-bg-dark);
      --warn-border: var(--warn-border-dark);
      --bad: var(--bad-dark);
      --bad-bg: var(--bad-bg-dark);
      --bad-border: var(--bad-border-dark);
      --info: var(--info-dark);
      --info-bg: var(--info-bg-dark);
      --info-border: var(--info-border-dark);
      --live: var(--live-dark);
      --live-bg: var(--live-bg-dark);
      --live-border: var(--live-border-dark);
      --focus: var(--focus-dark);
      --shadow: var(--shadow-dark);
      --backdrop: var(--backdrop-dark);
      --brand-tile-bg: #1b1e24;
      --brand-tile-stroke: #3a4252;
      --brand-frame: #535f76;
      --brand-door: #252b36;
      --brand-door-bevel: #303847;
      --brand-door-edge: #4b566c;
    }

    @supports (color: light-dark(white, black)) {
      :root {
        --bg: light-dark(var(--bg-light), var(--bg-dark));
        --surface: light-dark(var(--surface-light), var(--surface-dark));
        --surface-2: light-dark(var(--surface-2-light), var(--surface-2-dark));
        --surface-inset: light-dark(var(--surface-inset-light), var(--surface-inset-dark));
        --border: light-dark(var(--border-light), var(--border-dark));
        --border-subtle: light-dark(var(--border-subtle-light), var(--border-subtle-dark));
        --text: light-dark(var(--text-light), var(--text-dark));
        --text-muted: light-dark(var(--text-muted-light), var(--text-muted-dark));
        --accent: light-dark(var(--accent-light), var(--accent-dark));
        --accent-text: light-dark(var(--accent-text-light), var(--accent-text-dark));
        --ok: light-dark(var(--ok-light), var(--ok-dark));
        --ok-bg: light-dark(var(--ok-bg-light), var(--ok-bg-dark));
        --ok-border: light-dark(var(--ok-border-light), var(--ok-border-dark));
        --warn: light-dark(var(--warn-light), var(--warn-dark));
        --warn-bg: light-dark(var(--warn-bg-light), var(--warn-bg-dark));
        --warn-border: light-dark(var(--warn-border-light), var(--warn-border-dark));
        --bad: light-dark(var(--bad-light), var(--bad-dark));
        --bad-bg: light-dark(var(--bad-bg-light), var(--bad-bg-dark));
        --bad-border: light-dark(var(--bad-border-light), var(--bad-border-dark));
        --info: light-dark(var(--info-light), var(--info-dark));
        --info-bg: light-dark(var(--info-bg-light), var(--info-bg-dark));
        --info-border: light-dark(var(--info-border-light), var(--info-border-dark));
        --live: light-dark(var(--live-light), var(--live-dark));
        --live-bg: light-dark(var(--live-bg-light), var(--live-bg-dark));
        --live-border: light-dark(var(--live-border-light), var(--live-border-dark));
        --focus: light-dark(var(--focus-light), var(--focus-dark));
        --shadow: light-dark(var(--shadow-light), var(--shadow-dark));
        --backdrop: light-dark(var(--backdrop-light), var(--backdrop-dark));
        --brand-tile-bg: light-dark(#ffffff, #1b1e24);
        --brand-tile-stroke: light-dark(#ddd9d0, #3a4252);
        --brand-frame: light-dark(#1b1e24, #535f76);
        --brand-door: light-dark(#1b1e24, #252b36);
        --brand-door-bevel: light-dark(#262b35, #303847);
        --brand-door-edge: light-dark(#3a4252, #4b566c);
      }
    }

    .brand-icon {
      width: 30px;
      height: 30px;
      flex: 0 0 auto;
      display: block;
      filter: drop-shadow(0 1px 2px rgba(0, 0, 0, 0.14));
    }

    .theme-switch {
      display: inline-flex;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      overflow: hidden;
      background: var(--surface-inset);
    }

    .theme-switch button {
      border: none;
      border-radius: 0;
      min-block-size: 32px;
      padding: 0.28rem 0.58rem;
      font-size: 0.76rem;
      font-weight: 600;
      background: transparent;
      color: var(--text-muted);
    }

    .theme-switch button + button {
      border-inline-start: 1px solid var(--border-subtle);
    }

    .theme-switch button[aria-pressed="true"] {
      background: var(--surface);
      color: var(--text);
      box-shadow: inset 0 0 0 1px var(--border);
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    html, body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    :where(a, button, input, textarea, select, summary, [tabindex="0"]):focus-visible {
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }

    .visually-hidden:where(:not(:focus-within, :active)) {
      position: absolute !important;
      clip-path: inset(50%) !important;
      overflow: hidden !important;
      width: 1px !important;
      height: 1px !important;
      margin: -1px !important;
      padding: 0 !important;
      border: 0 !important;
      white-space: nowrap !important;
    }

    button {
      font: inherit;
      font-size: 0.85rem;
      font-weight: 600;
      line-height: 1.2;
      min-block-size: 34px;
      min-inline-size: 34px;
      padding: 0.45rem 0.8rem;
      border-radius: 0.5rem;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.35rem;
      transition: background-color 120ms ease, border-color 120ms ease;
    }

    button:hover:not(:disabled) {
      background: var(--surface-inset);
    }

    button:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    button.primary {
      background: var(--accent);
      color: var(--accent-text);
      border-color: var(--accent);
    }

    button.primary:hover:not(:disabled) {
      filter: brightness(1.06);
      background: var(--accent);
    }"""


def render_login_required_html(
    *,
    display_host_port: str,
    csp_nonce: str,
    error_message: str | None = None,
) -> str:
    """Render the static, zero-secret sign-in gate page for GET / and invalid /login."""
    nonce_escaped = html.escape(csp_nonce, quote=True)
    host_label_html = html.escape(display_host_port, quote=True)
    heading_text = "Sign-in link invalid or expired" if error_message else "Sign in to bouncer"
    heading_html = html.escape(heading_text, quote=True)
    badge_cls = "bad" if error_message else "info"
    badge_label = "Link expired" if error_message else "Session required"
    error_block = ""
    if error_message:
        err_html = html.escape(error_message, quote=True)
        error_block = (
            '      <div class="login-alert" role="alert">\n'
            f"        {err_html}\n"
            "      </div>\n"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="icon" href="/favicon.ico" sizes="any">
  <link rel="apple-touch-icon" href="/favicon.png">
  <title>bouncer — Sign In Required</title>
  <script nonce="{nonce_escaped}">
    {_THEME_INIT_JS}
  </script>
  <style nonce="{nonce_escaped}">
{_THEME_PALETTE_CSS}

    .login-page {{
      min-block-size: 100dvh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }}

    .login-card {{
      inline-size: min(520px, 100%);
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.9rem;
      padding: 1.5rem 1.6rem;
      box-shadow: var(--shadow);
    }}

    .login-header {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding-block-end: 1rem;
      margin-block-end: 1.15rem;
      border-block-end: 1px solid var(--border-subtle);
    }}

    .brand {{
      display: flex;
      align-items: center;
      gap: 0.65rem;
    }}

    .brand-title {{
      font-size: 1.1rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }}

    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      padding: 0.18rem 0.58rem;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      color: var(--text);
      margin-block-end: 0.6rem;
    }}

    .badge.info {{
      color: var(--info);
      background: var(--info-bg);
      border-color: var(--info-border);
    }}

    .badge.bad {{
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }}

    .login-card h1 {{
      margin: 0 0 0.55rem;
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }}

    .login-copy {{
      margin: 0 0 1rem;
      font-size: 0.92rem;
      color: var(--text-muted);
    }}

    .login-alert {{
      margin-block-end: 1rem;
      padding: 0.7rem 0.85rem;
      border-radius: 0.55rem;
      border: 1px solid var(--bad-border);
      background: var(--bad-bg);
      color: var(--bad);
      font-size: 0.85rem;
      font-weight: 600;
      overflow-wrap: anywhere;
    }}

    .cmd-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.6rem;
      padding: 0.65rem 0.85rem;
      border-radius: 0.6rem;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      margin-block-end: 1.15rem;
    }}

    .cmd-row code {{
      font-family: var(--mono);
      font-size: 0.95rem;
      font-weight: 700;
      color: var(--text);
    }}

    .login-meta {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.45rem 1rem;
      padding-block-start: 0.95rem;
      border-block-start: 1px solid var(--border-subtle);
      font-size: 0.78rem;
      color: var(--text-muted);
    }}

    .login-meta code {{
      font-family: var(--mono);
      color: var(--text);
    }}

    @media (forced-colors: active) {{
      .login-card, .badge, .login-alert, .cmd-row {{
        border: 1px solid CanvasText;
      }}
    }}
  </style>
</head>
<body>
  <div class="login-page">
    <main class="login-card">
      <div class="login-header">
        <div class="brand">
          {_BRAND_DOOR_SVG}
          <span class="brand-title">bouncer &middot; MCP Gateway</span>
        </div>
        <div class="theme-switch" role="group" aria-label="Color theme">
          <button type="button" data-theme-choice="system" aria-pressed="true">System</button>
          <button type="button" data-theme-choice="light" aria-pressed="false">Light</button>
          <button type="button" data-theme-choice="dark" aria-pressed="false">Dark</button>
        </div>
      </div>

      <span class="badge {badge_cls}">{badge_label}</span>
      <h1>{heading_html}</h1>
{error_block}      <p class="login-copy">This admin dashboard is protected by a loopback-only session cookie. Run this command in your terminal to open an authenticated session:</p>

      <div class="cmd-row">
        <code id="login-cmd">bouncer ui</code>
        <button id="btn-copy-cmd" type="button" class="primary">Copy command</button>
      </div>

      <div id="login-announcer" class="visually-hidden" role="status" aria-live="polite" aria-atomic="true"></div>

      <div class="login-meta">
        <span>Gateway: <code>{host_label_html}</code></span>
        <span>HttpOnly SameSite=Strict &middot; Zero embedded secrets</span>
      </div>
    </main>
  </div>

  <script nonce="{nonce_escaped}">
    (function () {{
      "use strict";

      const announcer = document.getElementById("login-announcer");
      function announce(msg) {{
        if (!announcer) return;
        announcer.textContent = "";
        window.setTimeout(() => {{
          announcer.textContent = msg;
        }}, 25);
      }}

      const themeButtons = Array.from(document.querySelectorAll("[data-theme-choice]"));
      function applyTheme(choice, persist) {{
        const normalized = choice === "light" || choice === "dark" ? choice : "system";
        if (normalized === "system") {{
          document.documentElement.removeAttribute("data-theme");
        }} else {{
          document.documentElement.setAttribute("data-theme", normalized);
        }}
        for (const btn of themeButtons) {{
          btn.setAttribute("aria-pressed", btn.dataset.themeChoice === normalized ? "true" : "false");
        }}
        if (persist) {{
          try {{
            if (normalized === "system") {{
              localStorage.removeItem("bouncer-theme");
            }} else {{
              localStorage.setItem("bouncer-theme", normalized);
            }}
          }} catch (_e) {{}}
        }}
      }}

      for (const btn of themeButtons) {{
        btn.addEventListener("click", () => {{
          const choice = btn.dataset.themeChoice || "system";
          applyTheme(choice, true);
          announce("Theme set to " + choice + ".");
        }});
      }}

      let initialTheme = "system";
      try {{
        const storedTheme = localStorage.getItem("bouncer-theme");
        if (storedTheme === "light" || storedTheme === "dark") initialTheme = storedTheme;
      }} catch (_e) {{}}
      applyTheme(initialTheme, false);

      const copyBtn = document.getElementById("btn-copy-cmd");
      const cmdNode = document.getElementById("login-cmd");
      if (copyBtn && cmdNode) {{
        copyBtn.addEventListener("click", async () => {{
          const cmdText = cmdNode.textContent || "bouncer ui";
          try {{
            if (navigator.clipboard && navigator.clipboard.writeText) {{
              await navigator.clipboard.writeText(cmdText);
              copyBtn.textContent = "Copied";
              announce("Copied bouncer ui command.");
              window.setTimeout(() => {{
                copyBtn.textContent = "Copy command";
              }}, 2000);
              return;
            }}
          }} catch (_err) {{}}
          announce("Run bouncer ui in your terminal.");
        }});
      }}
    }})();
  </script>
</body>
</html>
"""


def render_dashboard_html(
    *,
    admin_secret: str = "",
    display_host_port: str,
    csp_nonce: str,
) -> str:
    """Render the self-contained MCP Gateway dashboard HTML document.

    Authentication relies exclusively on the HttpOnly SameSite=Strict session
    cookie issued by GET /login?code=...; ``admin_secret`` is retained only
    for backwards-compatible call signatures and is NEVER embedded in HTML/JS.
    """
    _ = admin_secret  # Intentionally unused: zero secrets are ever embedded in HTML/JS.
    nonce_escaped = html.escape(csp_nonce, quote=True)
    host_label_js = json.dumps(display_host_port).replace("<", "\\u003c").replace(">", "\\u003e")
    host_label_html = html.escape(display_host_port, quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="icon" href="/favicon.ico" sizes="any">
  <link rel="apple-touch-icon" href="/favicon.png">
  <title>bouncer — MCP Gateway</title>
  <script nonce="{nonce_escaped}">
    {_THEME_INIT_JS}
  </script>
  <style nonce="{nonce_escaped}">
{_THEME_PALETTE_CSS}

    .skip-link:focus {{
      position: fixed;
      inset-block-start: 0.75rem;
      inset-inline-start: 0.75rem;
      z-index: 100;
      padding: 0.6rem 1rem;
      background: var(--accent);
      color: var(--accent-text);
      border-radius: 0.5rem;
      text-decoration: none;
      font-weight: 600;
    }}

    .shell {{
      max-inline-size: 1280px;
      margin-inline: auto;
      padding: 1.25rem;
    }}

    /* Header */
    .topbar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding-block-end: 1.25rem;
      border-block-end: 1px solid var(--border-subtle);
    }}

    .brand {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.75rem;
    }}

    .brand h1 {{
      margin: 0;
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }}

    .status-pill {{
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.78rem;
      font-weight: 600;
      background: var(--ok-bg);
      color: var(--ok);
      border: 1px solid var(--ok-border);
    }}

    .status-pill[data-state="error"] {{
      background: var(--bad-bg);
      color: var(--bad);
      border-color: var(--bad-border);
    }}

    .status-pill[data-state="warning"] {{
      background: var(--warn-bg);
      color: var(--warn);
      border-color: var(--warn-border);
    }}

    .dot {{
      inline-size: 0.5rem;
      block-size: 0.5rem;
      border-radius: 50%;
      background: currentColor;
      flex-shrink: 0;
    }}

    .controls {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }}

    .meta-updated {{
      font-size: 0.78rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
      margin-inline-end: 0.25rem;
    }}

    button.danger {{
      color: var(--bad);
      border-color: var(--bad-border);
      background: var(--surface);
    }}

    button.danger:hover:not(:disabled),
    button.danger[data-armed="true"] {{
      background: var(--bad-bg);
      color: var(--bad);
      border-color: var(--bad);
    }}

    button.warn-action {{
      color: var(--text);
      border-color: var(--border);
      background: var(--surface);
    }}

    button.warn-action:hover:not(:disabled) {{
      background: var(--surface-inset);
    }}

    button.warn-action[data-armed="true"] {{
      background: var(--warn-bg);
      color: var(--warn);
      border-color: var(--warn);
    }}

    button.toggle-btn[aria-pressed="true"] {{
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
    }}

    button.btn-sm {{
      min-block-size: 30px;
      padding: 0.3rem 0.65rem;
      font-size: 0.78rem;
    }}

    button.btn-danger-ghost {{
      color: var(--text-muted);
      border-color: transparent;
      background: transparent;
    }}

    button.btn-danger-ghost:hover:not(:disabled) {{
      color: var(--bad);
      border-color: var(--bad-border);
      background: var(--bad-bg);
    }}

    button.btn-danger-ghost[data-armed="true"] {{
      color: var(--bad);
      border-color: var(--bad);
      background: var(--bad-bg);
    }}

    /* Banners */
    .banner {{
      margin-block-start: 1rem;
      padding: 0.9rem 1rem;
      border-radius: 0.65rem;
      border: 1px solid var(--info-border);
      background: var(--info-bg);
      color: var(--text);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }}

    .banner.ok {{
      border-color: var(--ok-border);
      background: var(--ok-bg);
    }}

    .banner.warn {{
      border-color: var(--warn-border);
      background: var(--warn-bg);
    }}

    .banner.error {{
      border-color: var(--bad-border);
      background: var(--bad-bg);
    }}

    .banner[hidden] {{
      display: none;
    }}

    .banner-main {{
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      min-inline-size: 0;
      flex: 1 1 320px;
    }}

    .banner-title {{
      font-weight: 700;
      font-size: 0.9rem;
    }}

    .banner-url {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }}

    .banner-url input {{
      flex: 1 1 260px;
      min-inline-size: 0;
      font-family: var(--mono);
      font-size: 0.82rem;
      padding: 0.45rem 0.6rem;
      border-radius: 0.4rem;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
    }}

    .banner-actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.4rem;
      align-items: center;
    }}

    /* Summary stat grid */
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 0.75rem;
      margin-block-start: 1.25rem;
    }}

    .stat-card {{
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.75rem;
      padding: 0.9rem 1rem;
      box-shadow: var(--shadow);
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }}

    .stat-label {{
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}

    .stat-value {{
      font-size: 1.65rem;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      line-height: 1.15;
    }}

    .stat-card[data-kind="allowed"] .stat-value {{ color: var(--ok); }}
    .stat-card[data-kind="shadowed"] .stat-value {{ color: var(--warn); }}
    .stat-card[data-kind="denied"] .stat-value {{ color: var(--bad); }}
    .stat-card[data-kind="needs_auth"] .stat-value {{ color: var(--info); }}

    /* Sections */
    .section {{
      margin-block-start: 1.75rem;
    }}

    .section-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-block-end: 0.85rem;
    }}

    .section-head h2 {{
      margin: 0;
      font-size: 1.05rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }}

    .section-head-main {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.55rem 0.75rem;
      min-inline-size: 0;
    }}

    .section-head-actions {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }}

    .config-badge {{
      display: inline-flex;
      align-items: center;
      padding: 0.16rem 0.55rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.73rem;
      color: var(--text-muted);
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      max-inline-size: 100%;
      overflow-wrap: anywhere;
    }}

    .config-badge[hidden] {{
      display: none;
    }}

    .count-note {{
      font-size: 0.82rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }}

    /* Cards grid */
    .grid-cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
      gap: 0.9rem;
    }}

    .grants-list {{
      display: flex;
      flex-direction: column;
      gap: 0.8rem;
    }}

    .card {{
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.75rem;
      padding: 1rem 1.1rem;
      box-shadow: var(--shadow);
    }}

    .card.inactive {{
      opacity: 0.72;
      background: var(--surface-2);
    }}

    .card-top {{
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: 0.6rem;
    }}

    .badge-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: flex-end;
      gap: 0.35rem;
    }}

    .provider-name {{
      margin: 0;
      font-size: 1rem;
      font-weight: 700;
    }}

    .provider-url {{
      font-family: var(--mono);
      font-size: 0.76rem;
      color: var(--text-muted);
      overflow-wrap: anywhere;
      margin-block-start: 0.15rem;
    }}

    .kv-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
      gap: 0.65rem;
      margin-block-start: 0.85rem;
      padding-block-start: 0.75rem;
      border-block-start: 1px solid var(--border-subtle);
    }}

    .kv-label {{
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}

    .kv-val {{
      font-size: 0.85rem;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
      overflow-wrap: anywhere;
    }}

    .kv-val.mono {{
      font-family: var(--mono);
      font-size: 0.78rem;
      font-weight: 500;
    }}

    .provider-footer {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      margin-block-start: 0.85rem;
      padding-block-start: 0.75rem;
      border-block-start: 1px solid var(--border-subtle);
    }}

    .provider-actions {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
    }}

    .provider-notice {{
      margin-block-start: 0.65rem;
      padding: 0.45rem 0.65rem;
      border-radius: 0.45rem;
      font-size: 0.78rem;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      color: var(--text);
      overflow-wrap: anywhere;
    }}

    .provider-notice.ok {{
      color: var(--ok);
      background: var(--ok-bg);
      border-color: var(--ok-border);
    }}

    .provider-notice.warn {{
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }}

    .provider-notice.error {{
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }}

    /* Expandable discovered tools details */
    details.tools-details {{
      margin-block-start: 0.75rem;
      padding-block-start: 0.65rem;
      border-block-start: 1px solid var(--border-subtle);
    }}

    details.tools-details summary {{
      cursor: pointer;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--info);
      list-style-position: inside;
    }}

    .tools-detail-list {{
      list-style: none;
      margin: 0.55rem 0 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      max-block-size: 240px;
      overflow: auto;
    }}

    .tool-detail-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.35rem 0.6rem;
      padding: 0.35rem 0.55rem;
      border-radius: 0.4rem;
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      font-size: 0.76rem;
    }}

    .tool-detail-main {{
      display: flex;
      align-items: center;
      gap: 0.45rem;
      min-inline-size: 0;
      flex: 1 1 160px;
    }}

    .tool-detail-name {{
      font-family: var(--mono);
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--text);
      overflow-wrap: anywhere;
    }}

    .tool-detail-reason {{
      font-family: var(--mono);
      font-size: 0.71rem;
      color: var(--text-muted);
      overflow-wrap: anywhere;
    }}

    /* Badges */
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      padding: 0.18rem 0.55rem;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      line-height: 1.3;
      white-space: nowrap;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      color: var(--text);
    }}

    .badge.ok {{
      color: var(--ok);
      background: var(--ok-bg);
      border-color: var(--ok-border);
    }}

    .badge.warn {{
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }}

    .badge.bad {{
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }}

    .badge.info {{
      color: var(--info);
      background: var(--info-bg);
      border-color: var(--info-border);
    }}

    .badge.live {{
      color: var(--live);
      background: var(--live-bg);
      border-color: var(--live-border);
    }}

    /* Grant row layout */
    .grant-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
    }}

    .grant-identity {{
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      min-inline-size: 0;
    }}

    .grant-title {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      margin: 0;
      font-size: 0.96rem;
      font-weight: 700;
    }}

    .grant-sub {{
      font-size: 0.8rem;
      color: var(--text-muted);
      font-family: var(--mono);
      overflow-wrap: anywhere;
    }}

    .grant-controls {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }}

    /* Segmented mode control */
    .segmented {{
      display: inline-flex;
      border-radius: 0.55rem;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      padding: 0.18rem;
      gap: 0.15rem;
    }}

    .segmented button {{
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-muted);
      border-radius: 0.4rem;
      min-block-size: 30px;
      padding: 0.3rem 0.65rem;
      font-size: 0.78rem;
      font-weight: 700;
    }}

    .segmented button:hover:not(:disabled):not([aria-pressed="true"]) {{
      color: var(--text);
      background: var(--surface);
    }}

    .segmented button[data-mode="readonly"][aria-pressed="true"] {{
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
    }}

    .segmented button[data-mode="shadow"][aria-pressed="true"] {{
      background: var(--warn-bg);
      color: var(--warn);
      border-color: var(--warn-border);
    }}

    .segmented button[data-mode="live"][aria-pressed="true"] {{
      background: var(--live-bg);
      color: var(--live);
      border-color: var(--live-border);
    }}

    .grant-tools-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.45rem 0.75rem;
      margin-block-start: 0.65rem;
    }}

    .tags {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
      margin: 0;
      padding: 0;
      list-style: none;
    }}

    .tag {{
      font-family: var(--mono);
      font-size: 0.74rem;
      padding: 0.15rem 0.48rem;
      border-radius: 0.35rem;
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      color: var(--text);
    }}

    .allowlist-editor {{
      margin-block-start: 0.65rem;
      padding: 0.65rem 0.75rem;
      border-radius: 0.5rem;
      background: var(--surface-inset);
      border: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }}

    .allowlist-editor-label {{
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--text-muted);
    }}

    .allowlist-editor-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }}

    .allowlist-editor input[type="text"] {{
      flex: 1 1 240px;
      min-inline-size: 0;
      font-family: var(--mono);
      font-size: 0.8rem;
      padding: 0.4rem 0.6rem;
      border-radius: 0.4rem;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      min-block-size: 34px;
    }}

    .allowlist-editor-error {{
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--bad);
    }}

    .grant-scope-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem 0.55rem;
      margin-block-start: 0.65rem;
    }}

    .grant-scope-label {{
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}

    .provider-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.3rem;
    }}

    .provider-pills button {{
      min-block-size: 26px;
      min-inline-size: 28px;
      padding: 0.16rem 0.54rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--text-muted);
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
    }}

    .provider-pills button:hover:not(:disabled):not([aria-pressed="true"]) {{
      color: var(--text);
      background: var(--surface);
      border-color: var(--border);
    }}

    .provider-pills button[aria-pressed="true"] {{
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
      font-weight: 700;
    }}

    .grant-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.6rem 1.25rem;
      margin-block-start: 0.65rem;
      font-size: 0.8rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }}

    .grant-meta code {{
      font-family: var(--mono);
      color: var(--text);
      font-size: 0.76rem;
    }}

    /* Filter pills */
    .filter-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }}

    .filter-pills button {{
      min-block-size: 30px;
      padding: 0.28rem 0.68rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--text-muted);
      background: var(--surface);
      border-color: var(--border);
    }}

    .filter-pills button[aria-pressed="true"] {{
      background: var(--accent);
      color: var(--accent-text);
      border-color: var(--accent);
    }}

    /* Responsive Audit Table */
    .table-card {{
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.75rem;
      box-shadow: var(--shadow);
      overflow: hidden;
    }}

    .table-wrapper {{
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(560px, 72vh);
      container-type: inline-size;
    }}

    table {{
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.82rem;
    }}

    thead {{
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--surface-2);
    }}

    th, td {{
      text-align: start;
      padding: 0.6rem 0.75rem;
      border-block-end: 1px solid var(--border-subtle);
      vertical-align: top;
    }}

    thead th {{
      font-size: 0.73rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      white-space: nowrap;
      border-block-end: 1px solid var(--border);
    }}

    tbody th {{
      font-weight: 600;
      font-family: var(--mono);
      font-size: 0.77rem;
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
      position: sticky;
      inset-inline-start: 0;
      background: var(--surface);
      z-index: 1;
    }}

    tbody tr:hover td,
    tbody tr:hover th {{
      background: var(--surface-2);
    }}

    tbody tr:last-child th,
    tbody tr:last-child td {{
      border-block-end: 0;
    }}

    .mono-cell {{
      font-family: var(--mono);
      font-size: 0.77rem;
      overflow-wrap: anywhere;
    }}

    .num-cell {{
      font-family: var(--mono);
      font-size: 0.77rem;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      text-align: end;
    }}

    .reason-cell {{
      max-inline-size: 320px;
      overflow-wrap: anywhere;
      color: var(--text-muted);
    }}

    details.args-box summary {{
      cursor: pointer;
      color: var(--info);
      font-weight: 600;
      font-size: 0.76rem;
      white-space: nowrap;
      list-style-position: inside;
    }}

    details.args-box pre {{
      margin: 0.4rem 0 0;
      padding: 0.55rem;
      border-radius: 0.45rem;
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      font-family: var(--mono);
      font-size: 0.72rem;
      line-height: 1.4;
      max-inline-size: 340px;
      max-block-size: 200px;
      overflow: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      color: var(--text);
    }}

    .empty-state {{
      padding: 1.5rem 1rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.88rem;
    }}

    @container (width < 720px) {{
      table, thead, tbody, tr, th, td {{
        display: block;
      }}
      thead {{
        display: none;
      }}
      tbody tr {{
        margin: 0.65rem;
        border: 1px solid var(--border);
        border-radius: 0.6rem;
        overflow: hidden;
        background: var(--surface);
      }}
      tbody th {{
        position: sticky;
        inset-block-start: 0;
        background: var(--surface-2);
        border-block-end: 1px solid var(--border-subtle);
      }}
      tbody td {{
        border-block-end: 1px solid var(--border-subtle);
        display: flex;
        flex-wrap: wrap;
        gap: 0.35rem;
        align-items: baseline;
      }}
      tbody td::before {{
        font-size: 0.72rem;
        font-weight: 700;
        text-transform: uppercase;
        color: var(--text-muted);
        min-inline-size: 5.5rem;
      }}
      tbody td:nth-child(2)::before {{ content: "Decision: "; }}
      tbody td:nth-child(3)::before {{ content: "Mode: "; }}
      tbody td:nth-child(4)::before {{ content: "Provider: "; }}
      tbody td:nth-child(5)::before {{ content: "Tool: "; }}
      tbody td:nth-child(6)::before {{ content: "Latency: "; }}
      tbody td:nth-child(7)::before {{ content: "Reason: "; }}
      tbody td:nth-child(8)::before {{ content: "Args: "; }}
      .num-cell {{ text-align: start; }}
      .reason-cell {{ max-inline-size: none; }}
    }}

    /* Native Modal Dialog */
    dialog:modal {{
      overscroll-behavior: contain;
      inline-size: min(520px, calc(100vw - 2rem));
      max-block-size: calc(100dvh - 2rem);
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 0.85rem;
      background: var(--surface);
      color: var(--text);
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }}

    dialog::backdrop {{
      overflow: hidden;
      overscroll-behavior: contain;
      background: var(--backdrop);
      backdrop-filter: blur(2px);
    }}

    .dialog-inner {{
      padding: 1.25rem;
    }}

    .dialog-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-block-end: 1rem;
    }}

    .dialog-head h1 {{
      margin: 0;
      font-size: 1.15rem;
      font-weight: 700;
    }}

    .field {{
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      margin-block-end: 0.9rem;
    }}

    .field label {{
      font-size: 0.84rem;
      font-weight: 600;
    }}

    .field .hint {{
      font-size: 0.76rem;
      color: var(--text-muted);
    }}

    .field input[type="text"],
    .field input[type="url"],
    .field input[type="password"],
    .field textarea {{
      font: inherit;
      font-size: max(0.95rem, 1em);
      padding: 0.5rem 0.65rem;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      min-block-size: 40px;
      inline-size: 100%;
    }}

    .field input:disabled {{
      opacity: 0.55;
      cursor: not-allowed;
    }}

    .field input[type="text"].mono,
    .field input[type="url"].mono,
    .field input[type="password"].mono,
    .field textarea.mono {{
      font-family: var(--mono);
      font-size: 0.85rem;
    }}

    .field input:user-invalid,
    .field textarea:user-invalid,
    .field input[aria-invalid="true"],
    .field textarea[aria-invalid="true"] {{
      border-color: var(--bad);
    }}

    .password-row {{
      display: flex;
      align-items: stretch;
      gap: 0.4rem;
    }}

    .password-row input {{
      flex: 1 1 auto;
      min-inline-size: 0;
    }}

    .password-row button {{
      flex-shrink: 0;
      min-block-size: 40px;
      padding-inline: 0.7rem;
      font-size: 0.78rem;
    }}

    .mode-tabs {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
      gap: 0.35rem;
    }}

    .mode-tab {{
      position: relative;
      display: flex;
      cursor: pointer;
    }}

    .mode-tab span {{
      inline-size: 100%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      text-align: center;
      min-block-size: 38px;
      padding: 0.4rem 0.55rem;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text-muted);
      font-size: 0.8rem;
      font-weight: 600;
      line-height: 1.25;
      transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
    }}

    .mode-tab:hover span {{
      color: var(--text);
      background: var(--surface-inset);
    }}

    .mode-tab input:checked + span {{
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
      font-weight: 700;
    }}

    .mode-tab input:focus-visible + span {{
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }}

    .checkbox-group {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.55rem 1.25rem;
      margin-block-end: 0.9rem;
    }}

    .checkbox-row {{
      display: flex;
      align-items: center;
      gap: 0.5rem;
      margin-block-end: 0.9rem;
      font-size: 0.84rem;
      cursor: pointer;
    }}

    .checkbox-group .checkbox-row {{
      margin-block-end: 0;
    }}

    .checkbox-row input[type="checkbox"] {{
      inline-size: 1.05rem;
      block-size: 1.05rem;
      margin: 0;
      flex-shrink: 0;
    }}

    .mode-section[hidden] {{
      display: none;
    }}

    .field-row {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 0.75rem;
    }}

    fieldset.mode-set {{
      border: 1px solid var(--border-subtle);
      border-radius: 0.5rem;
      padding: 0.65rem 0.75rem;
      margin: 0 0 0.95rem;
    }}

    fieldset.mode-set legend {{
      font-size: 0.84rem;
      font-weight: 600;
      padding-inline: 0.25rem;
    }}

    .radio-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.85rem;
    }}

    .radio-opt {{
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      font-size: 0.86rem;
      cursor: pointer;
    }}

    .provider-checks {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.55rem 0.9rem;
      margin-block-end: 0.35rem;
    }}

    .check-opt {{
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      font-size: 0.84rem;
      cursor: pointer;
    }}

    .check-opt input[type="checkbox"] {{
      inline-size: 1rem;
      block-size: 1rem;
      margin: 0;
      flex-shrink: 0;
    }}

    fieldset.mode-set .hint {{
      display: block;
      font-size: 0.76rem;
      color: var(--text-muted);
    }}

    .form-error {{
      margin-block-end: 0.85rem;
      padding: 0.55rem 0.75rem;
      border-radius: 0.45rem;
      border: 1px solid var(--bad-border);
      background: var(--bad-bg);
      color: var(--bad);
      font-size: 0.82rem;
      font-weight: 600;
    }}

    .form-error[hidden] {{
      display: none;
    }}

    .dialog-actions {{
      display: flex;
      justify-content: flex-end;
      gap: 0.5rem;
      margin-block-start: 1rem;
      padding-block-start: 0.85rem;
      border-block-start: 1px solid var(--border-subtle);
    }}

    footer {{
      margin-block-start: 2rem;
      padding-block-start: 1rem;
      border-block-start: 1px solid var(--border-subtle);
      font-size: 0.78rem;
      color: var(--text-muted);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.5rem;
    }}

    @media (forced-colors: active) {{
      .badge, .config-badge, .banner, .stat-card, .card, .provider-notice, .tool-detail-row, .allowlist-editor, .segmented button[aria-pressed="true"], .filter-pills button[aria-pressed="true"], .provider-pills button[aria-pressed="true"], .mode-tab input:checked + span, button.btn-danger-ghost[data-armed="true"], button.warn-action[data-armed="true"] {{
        border: 1px solid CanvasText;
      }}
      .segmented button[aria-pressed="true"], .filter-pills button[aria-pressed="true"], .provider-pills button[aria-pressed="true"], .mode-tab input:checked + span {{
        outline: 2px solid Highlight;
      }}
    }}
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link visually-hidden">Skip to main content</a>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        {_BRAND_DOOR_SVG}
        <h1>bouncer &middot; MCP Gateway</h1>
        <span id="gateway-status" class="status-pill" data-state="ok">
          <span class="dot" aria-hidden="true"></span>
          <span id="gateway-status-text">{host_label_html}</span>
        </span>
      </div>
      <div class="controls">
        <span id="last-updated" class="meta-updated">Connecting…</span>
        <div class="theme-switch" role="group" aria-label="Color theme">
          <button type="button" data-theme-choice="system" aria-pressed="true">System</button>
          <button type="button" data-theme-choice="light" aria-pressed="false">Light</button>
          <button type="button" data-theme-choice="dark" aria-pressed="false">Dark</button>
        </div>
        <button id="btn-auto-refresh" type="button" class="toggle-btn" aria-pressed="true">Pause (2s)</button>
        <button id="btn-refresh" type="button">Refresh</button>
        <button id="btn-new-grant" type="button" class="primary">+ New Grant</button>
        <button id="btn-logout" type="button">Sign out</button>
      </div>
    </header>

    <div id="live-announcer" class="visually-hidden" role="status" aria-live="polite" aria-atomic="true"></div>

    <div id="session-expired-banner" class="banner error" role="alert" hidden>
      <div class="banner-main">
        <span class="banner-title">Session expired — run 'bouncer ui' in your terminal to sign in again.</span>
        <span>Auto-refresh has been paused until you start a new authenticated session.</span>
      </div>
      <div class="banner-actions">
        <button id="btn-reload-session" type="button">Reload</button>
      </div>
    </div>

    <div id="conn-error" class="banner error" role="alert" hidden>
      <div class="banner-main">
        <span class="banner-title">Admin API request failed</span>
        <span id="conn-error-detail"></span>
      </div>
      <div class="banner-actions">
        <button id="btn-retry" type="button">Retry</button>
      </div>
    </div>

    <div id="minted-banner" class="banner" role="region" aria-label="One-time grant URL" hidden>
      <div class="banner-main">
        <span class="banner-title" id="minted-title">New grant created — copy this URL now (shown once)</span>
        <div class="banner-url">
          <label for="minted-url-input" class="visually-hidden">One-time MCP capability URL</label>
          <input id="minted-url-input" type="text" readonly spellcheck="false" autocomplete="off">
        </div>
      </div>
      <div class="banner-actions">
        <button id="btn-copy-minted" type="button" class="primary">Copy URL</button>
        <button id="btn-dismiss-minted" type="button">Dismiss</button>
      </div>
    </div>

    <main id="main-content" tabindex="-1">
      <div id="oauth-banner" class="banner" role="status" hidden>
        <div class="banner-main">
          <span class="banner-title" id="oauth-banner-title"></span>
          <span id="oauth-banner-detail"></span>
        </div>
        <div class="banner-actions">
          <button id="btn-dismiss-oauth" type="button">Dismiss</button>
        </div>
      </div>

      <section aria-label="Summary metrics" class="stats">
        <div class="stat-card" data-kind="allowed">
          <span class="stat-label">Allowed</span>
          <span class="stat-value" id="stat-allowed">0</span>
        </div>
        <div class="stat-card" data-kind="shadowed">
          <span class="stat-label">Shadowed</span>
          <span class="stat-value" id="stat-shadowed">0</span>
        </div>
        <div class="stat-card" data-kind="denied">
          <span class="stat-label">Denied</span>
          <span class="stat-value" id="stat-denied">0</span>
        </div>
        <div class="stat-card" data-kind="needs_auth">
          <span class="stat-label">Needs Auth</span>
          <span class="stat-value" id="stat-needs-auth">0</span>
        </div>
      </section>

      <section class="section" aria-labelledby="providers-heading">
        <div class="section-head">
          <div class="section-head-main">
            <h2 id="providers-heading">Providers &amp; OAuth Health</h2>
            <span id="providers-count" class="count-note"></span>
            <span id="config-path-badge" class="config-badge" hidden></span>
          </div>
          <div class="section-head-actions">
            <button id="add-provider-btn" type="button" class="primary">+ Add Provider</button>
          </div>
        </div>
        <div id="providers-container" class="grid-cards">
          <div class="card empty-state">Loading providers…</div>
        </div>
      </section>

      <section class="section" aria-labelledby="grants-heading">
        <div class="section-head">
          <h2 id="grants-heading">Active Grants</h2>
          <span id="grants-count" class="count-note"></span>
        </div>
        <div id="grants-container" class="grants-list">
          <div class="card empty-state">Loading grants…</div>
        </div>
      </section>

      <section class="section" aria-labelledby="audit-heading">
        <div class="section-head">
          <div>
            <h2 id="audit-heading">Live Audit Log</h2>
            <span id="audit-count" class="count-note"></span>
          </div>
          <div role="group" aria-label="Filter audit log by decision" class="filter-pills" id="audit-filters">
            <button type="button" data-filter="all" aria-pressed="true">All</button>
            <button type="button" data-filter="allowed" aria-pressed="false">Allowed</button>
            <button type="button" data-filter="shadowed" aria-pressed="false">Shadowed</button>
            <button type="button" data-filter="denied" aria-pressed="false">Denied</button>
            <button type="button" data-filter="needs_auth" aria-pressed="false">Needs Auth</button>
          </div>
        </div>
        <div class="table-card">
          <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper">
            <table>
              <caption class="visually-hidden">Latest 100 audit events, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Provider</th>
                  <th scope="col">Tool</th>
                  <th scope="col">Latency</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Args</th>
                </tr>
              </thead>
              <tbody id="audit-tbody">
                <tr><td colspan="8" class="empty-state">Loading audit events…</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </main>

    <footer>
      <span>Loopback-only control plane &middot; Zero external dependencies</span>
      <span>Tokens are masked and never returned by list/overview endpoints</span>
    </footer>
  </div>

  <dialog id="new-grant-dialog" closedby="any" aria-labelledby="new-grant-title">
    <div class="dialog-inner">
      <div class="dialog-head">
        <h1 id="new-grant-title">New Capability Grant</h1>
        <button id="btn-dialog-close" type="button" aria-label="Close dialog">&times;</button>
      </div>
      <form id="new-grant-form" method="post" action="/admin/grants">
        <div id="form-error" class="form-error" role="alert" hidden></div>

        <div class="field">
          <label for="grant-name">Grant Name (optional)</label>
          <input id="grant-name" name="name" type="text" class="mono" placeholder="opencode, claude-code" pattern="[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}" autofocus aria-describedby="grant-name-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          <span id="grant-name-hint" class="hint">Optional stable name (e.g. <code>opencode</code>, <code>claude-code</code>). Typing a name defaults to persistent with no expiry.</span>
        </div>

        <div class="checkbox-group">
          <label class="checkbox-row">
            <input id="grant-persistent" name="persistent" type="checkbox">
            <span>Persistent (survives restarts)</span>
          </label>
          <label class="checkbox-row">
            <input id="grant-no-expiry" name="no_expiry" type="checkbox">
            <span>No expiry</span>
          </label>
        </div>

        <div class="field-row">
          <div class="field">
            <label for="grant-owner">Owner <span aria-hidden="true">*</span></label>
            <input id="grant-owner" name="owner" type="text" required value="local" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          </div>
          <div class="field">
            <label for="grant-ttl">TTL (seconds)</label>
            <input id="grant-ttl" name="ttl_seconds" type="text" inputmode="numeric" pattern="[0-9]+" required value="3600" aria-describedby="grant-ttl-hint" autocomplete="off">
            <span id="grant-ttl-hint" class="hint">Positive integer (e.g. 900 = 15m, 3600 = 1h), or check No expiry.</span>
          </div>
        </div>

        <div class="field-row">
          <div class="field">
            <label for="grant-workflow">Workflow</label>
            <input id="grant-workflow" name="workflow" type="text" required value="interactive" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          </div>
          <div class="field">
            <label for="grant-lane">Lane</label>
            <input id="grant-lane" name="lane" type="text" required value="proxy" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          </div>
        </div>

        <div class="field">
          <label for="grant-run-id">Run ID</label>
          <input id="grant-run-id" name="run_id" type="text" required autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
        </div>

        <fieldset class="mode-set">
          <legend>Initial mode</legend>
          <div class="radio-row">
            <label class="radio-opt">
              <input type="radio" name="mode" value="readonly">
              <span>Read-only</span>
            </label>
            <label class="radio-opt">
              <input type="radio" name="mode" value="shadow" checked>
              <span>Shadow</span>
            </label>
            <label class="radio-opt">
              <input type="radio" name="mode" value="live">
              <span>Live</span>
            </label>
          </div>
        </fieldset>

        <fieldset id="grant-providers-fieldset" class="mode-set">
          <legend>Providers</legend>
          <div id="grant-providers-list" class="provider-checks">
            <label class="check-opt">
              <input id="grant-provider-all" type="checkbox" name="allowed_providers_all" value="*" checked>
              <span>All providers (*)</span>
            </label>
          </div>
          <span id="grant-providers-hint" class="hint">Keep &ldquo;All providers (*)&rdquo; checked, or uncheck it to pick specific providers.</span>
        </fieldset>

        <div class="field">
          <label for="grant-tools">Allowed tools <span aria-hidden="true">*</span></label>
          <span id="grant-tools-hint" class="hint">Comma-separated <code>&lt;provider&gt;__&lt;tool&gt;</code> glob patterns (e.g. <code>*, linear__list_*, *__get_*</code>).</span>
          <textarea id="grant-tools" name="allowed_tools" rows="2" class="mono" required placeholder="*, linear__list_*, *__get_*" aria-describedby="grant-tools-hint" autocorrect="off" autocapitalize="none" spellcheck="false">*</textarea>
        </div>

        <div class="dialog-actions">
          <button id="btn-dialog-cancel" type="button">Cancel</button>
          <button id="btn-dialog-submit" type="submit" class="primary">Create Grant</button>
        </div>
      </form>
    </div>
  </dialog>

  <dialog id="add-provider-dialog" closedby="any" aria-labelledby="add-provider-title">
    <div class="dialog-inner">
      <div class="dialog-head">
        <h1 id="add-provider-title">Add MCP Provider</h1>
        <button id="btn-provider-dialog-close" type="button" aria-label="Close dialog">&times;</button>
      </div>
      <form id="add-provider-form" method="post" action="/admin/providers" aria-labelledby="add-provider-title">
        <div id="provider-form-error" class="form-error" role="alert" hidden></div>

        <fieldset class="mode-set">
          <legend>Authentication mode</legend>
          <div class="mode-tabs">
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="oauth_auto" class="visually-hidden" checked>
              <span>OAuth (Auto / DCR)</span>
            </label>
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="oauth_app" class="visually-hidden">
              <span>OAuth (App Credentials)</span>
            </label>
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="static" class="visually-hidden">
              <span>Static Token / API Key</span>
            </label>
          </div>
        </fieldset>

        <div class="field">
          <label for="provider-name">Provider Name <span aria-hidden="true">*</span></label>
          <input id="provider-name" name="name" type="text" class="mono" required pattern="[a-z0-9][a-z0-9_-]{{0,63}}" placeholder="linear" autofocus aria-describedby="provider-name-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          <span id="provider-name-hint" class="hint">Lowercase letters, digits, hyphens, or underscores (<code>[a-z0-9][a-z0-9_-]*</code>).</span>
        </div>

        <div class="field">
          <label for="provider-url">MCP Server URL <span aria-hidden="true">*</span></label>
          <input id="provider-url" name="url" type="url" class="mono" required placeholder="https://mcp.linear.app/mcp" aria-describedby="provider-url-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          <span id="provider-url-hint" class="hint">Use <code>https://</code> for remote servers (or <code>http://127.0.0.1:...</code> for local).</span>
        </div>

        <div id="provider-oauth-app-fields" class="mode-section" hidden>
          <div class="field">
            <label for="provider-client-id">Client ID <span aria-hidden="true">*</span></label>
            <input id="provider-client-id" name="client_id" type="text" class="mono" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          </div>
          <div class="field">
            <label for="provider-client-secret">Client Secret</label>
            <div class="password-row">
              <input id="provider-client-secret" name="client_secret" type="password" class="mono" aria-describedby="provider-client-secret-hint" autocomplete="new-password">
              <button id="btn-toggle-client-secret" type="button" aria-pressed="false" aria-label="Show client secret">Show</button>
            </div>
            <span id="provider-client-secret-hint" class="hint">Write-only &mdash; cleared immediately on submit/close and never written to <code>bouncer.toml</code>.</span>
          </div>
        </div>

        <div id="provider-oauth-common-fields" class="mode-section">
          <div class="field">
            <label for="provider-scope">Scope (optional)</label>
            <input id="provider-scope" name="scope" type="text" class="mono" placeholder="read write" aria-describedby="provider-scope-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
            <span id="provider-scope-hint" class="hint">Leave blank to use server-advertised default scopes.</span>
          </div>
          <label class="checkbox-row">
            <input id="provider-save-only" name="save_only" type="checkbox">
            <span>Save only (skip immediate OAuth redirect)</span>
          </label>
        </div>

        <div id="provider-static-fields" class="mode-section" hidden>
          <div class="field">
            <label for="provider-token">Token / API Key <span aria-hidden="true">*</span></label>
            <div class="password-row">
              <input id="provider-token" name="token" type="password" class="mono" aria-describedby="provider-token-hint" autocomplete="new-password">
              <button id="btn-toggle-provider-token" type="button" aria-pressed="false" aria-label="Show token">Show</button>
            </div>
            <span id="provider-token-hint" class="hint">Write-only &mdash; saved to credential store and cleared immediately on submit/close.</span>
          </div>
          <div class="field-row">
            <div class="field">
              <label for="provider-auth-header">Auth Header</label>
              <input id="provider-auth-header" name="auth_header" type="text" class="mono" value="Authorization" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
            </div>
            <div class="field">
              <label for="provider-auth-scheme">Auth Scheme</label>
              <input id="provider-auth-scheme" name="auth_scheme" type="text" class="mono" value="Bearer" aria-describedby="provider-auth-scheme-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
              <span id="provider-auth-scheme-hint" class="hint">Leave blank for raw headers like <code>X-API-Key</code>.</span>
            </div>
          </div>
        </div>

        <div class="dialog-actions">
          <button id="btn-provider-dialog-cancel" type="button">Cancel</button>
          <button id="btn-provider-dialog-submit" type="submit" class="primary">Save &amp; Connect with OAuth</button>
        </div>
      </form>
    </div>
  </dialog>

  <script nonce="{nonce_escaped}">
    (function () {{
      "use strict";

      const HOST_LABEL = {host_label_js};
      const REFRESH_INTERVAL_MS = 2000;
      const GRANT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$/;

      const state = {{
        autoRefresh: true,
        sessionExpired: false,
        timer: null,
        inFlight: false,
        queuedRefresh: false,
        auditFilter: "all",
        lastOverview: null,
        serverOffsetMs: 0,
        allowDynamicProviders: true,
        configPath: null,
        tokenStoreBackend: "memory",
        expandedAuditKeys: new Set(),
        expandedToolProviders: new Set(),
        armedRevokeId: null,
        armedRevokeTimer: null,
        armedRotateId: null,
        armedRotateTimer: null,
        armedRemoveProvider: null,
        armedRemoveTimer: null,
        pendingGrantIds: new Set(),
        pendingRotateIds: new Set(),
        pendingGrantProviders: new Map(),
        pendingRefreshProviders: new Set(),
        pendingOAuthProviders: new Set(),
        pendingRemoveProviders: new Set(),
        providerFeedback: new Map(),
        editingAllowlistId: null,
        editingAllowlistDraft: "",
        editingAllowlistError: null,
      }};

      const $ = (id) => document.getElementById(id);

      function el(tag, attrs, ...children) {{
        const node = document.createElement(tag);
        if (attrs) {{
          for (const [k, v] of Object.entries(attrs)) {{
            if (v === null || v === undefined || v === false) continue;
            if (k === "className") {{
              node.className = String(v);
            }} else if (k === "text") {{
              node.textContent = String(v);
            }} else if (k === "dataset" && typeof v === "object") {{
              for (const [dk, dv] of Object.entries(v)) {{
                node.dataset[dk] = String(dv);
              }}
            }} else if (k.startsWith("on") && typeof v === "function") {{
              node.addEventListener(k.slice(2), v);
            }} else {{
              node.setAttribute(k, v === true ? "" : String(v));
            }}
          }}
        }}
        for (const child of children) {{
          if (child === null || child === undefined || child === false) continue;
          if (typeof child === "string" || typeof child === "number") {{
            node.appendChild(document.createTextNode(String(child)));
          }} else {{
            node.appendChild(child);
          }}
        }}
        return node;
      }}

      function announce(msg) {{
        const node = $("live-announcer");
        node.textContent = "";
        window.setTimeout(() => {{
          node.textContent = msg;
        }}, 25);
      }}

      function tokenStoreLabel(backend) {{
        const b = backend !== undefined ? backend : state.tokenStoreBackend;
        if (b === "keychain") return "macOS Keychain";
        if (b === "file") return "0600 file store";
        return "in-memory store";
      }}

      function handleSessionExpired() {{
        state.sessionExpired = true;
        state.autoRefresh = false;
        syncAutoRefreshTimer();
        $("conn-error").hidden = true;
        $("session-expired-banner").hidden = false;
        const pill = $("gateway-status");
        pill.dataset.state = "error";
        $("gateway-status-text").textContent = HOST_LABEL + " · signed out";
        announce("Session expired. Run bouncer ui in your terminal to sign in again.");
      }}

      async function apiFetch(path, options) {{
        const opts = Object.assign({{}}, options || {{}});
        const headers = new Headers(opts.headers || {{}});
        headers.set("Accept", "application/json");
        if (opts.body !== undefined && !headers.has("Content-Type")) {{
          headers.set("Content-Type", "application/json");
        }}
        opts.headers = headers;
        opts.credentials = "same-origin";
        opts.cache = "no-store";
        const resp = await fetch(path, opts);
        let data = null;
        try {{
          data = await resp.json();
        }} catch (_err) {{
          data = null;
        }}
        if (resp.status === 401) {{
          handleSessionExpired();
          const err401 = new Error("Session expired — run 'bouncer ui' in your terminal to sign in again.");
          err401.status = 401;
          throw err401;
        }}
        if (!resp.ok) {{
          const msg = (data && data.error) ? String(data.error) : ("HTTP " + resp.status);
          const err = new Error(msg);
          err.status = resp.status;
          throw err;
        }}
        return data;
      }}

      function formatDuration(seconds) {{
        if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) {{
          return "No expiry";
        }}
        const s = Math.max(0, Math.floor(seconds));
        if (s === 0) return "Expired";
        const d = Math.floor(s / 86400);
        const h = Math.floor((s % 86400) / 3600);
        const m = Math.floor((s % 3600) / 60);
        const rem = s % 60;
        if (d > 0) return d + "d " + h + "h";
        if (h > 0) return h + "h " + m + "m";
        if (m > 0) return m + "m " + rem + "s";
        return rem + "s";
      }}

      function formatRelativeAgo(tsSeconds) {{
        if (typeof tsSeconds !== "number" || !Number.isFinite(tsSeconds)) return "";
        const nowServer = (Date.now() + state.serverOffsetMs) / 1000;
        const diff = Math.max(0, Math.floor(nowServer - tsSeconds));
        if (diff < 5) return "just now";
        if (diff < 60) return diff + "s ago";
        if (diff < 3600) return Math.floor(diff / 60) + "m ago";
        if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
        return Math.floor(diff / 86400) + "d ago";
      }}

      function formatClock(tsSeconds) {{
        if (!Number.isFinite(tsSeconds)) return "—";
        const d = new Date(tsSeconds * 1000);
        return d.toLocaleTimeString([], {{
          hour12: false,
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }});
      }}

      function providerBadgeInfo(status) {{
        switch (status) {{
          case "healthy":
            return {{ cls: "ok", sym: "●", label: "Healthy" }};
          case "expiring_soon":
            return {{ cls: "warn", sym: "▲", label: "Expiring soon" }};
          case "expired":
            return {{ cls: "bad", sym: "✕", label: "Expired" }};
          case "revoked":
            return {{ cls: "bad", sym: "✕", label: "Revoked" }};
          case "static":
            return {{ cls: "info", sym: "◆", label: "Static" }};
          case "missing":
          default:
            return {{ cls: "bad", sym: "!", label: "Missing" }};
        }}
      }}

      function decisionBadgeInfo(decision) {{
        switch (decision) {{
          case "allowed":
            return {{ cls: "ok", sym: "✓", label: "Allowed" }};
          case "shadowed":
            return {{ cls: "warn", sym: "◈", label: "Shadowed" }};
          case "denied":
            return {{ cls: "bad", sym: "✕", label: "Denied" }};
          case "needs_auth":
            return {{ cls: "info", sym: "!", label: "Needs Auth" }};
          case "error":
            return {{ cls: "bad", sym: "!", label: "Error" }};
          default:
            return {{ cls: "", sym: "•", label: String(decision || "unknown") }};
        }}
      }}

      function modeLabel(mode) {{
        if (mode === "readonly") return "Read-only";
        if (mode === "shadow") return "Shadow";
        if (mode === "live") return "Live";
        return String(mode || "—");
      }}

      function modeBadgeClass(mode) {{
        if (mode === "readonly") return "info";
        if (mode === "shadow") return "warn";
        if (mode === "live") return "live";
        return "";
      }}

      function remainingSeconds(expiresAt, fallbackRemaining) {{
        if (typeof expiresAt === "number" && Number.isFinite(expiresAt)) {{
          const nowServer = (Date.now() + state.serverOffsetMs) / 1000;
          return Math.max(0, expiresAt - nowServer);
        }}
        if (typeof fallbackRemaining === "number" && Number.isFinite(fallbackRemaining)) {{
          return Math.max(0, fallbackRemaining);
        }}
        return null;
      }}

      function renderSummary(summary) {{
        const s = summary || {{}};
        $("stat-allowed").textContent = String(s.allowed || 0);
        $("stat-shadowed").textContent = String(s.shadowed || 0);
        $("stat-denied").textContent = String(s.denied || 0);
        $("stat-needs-auth").textContent = String(s.needs_auth || 0);
      }}

      function providerRefreshKey(p) {{
        return String(p.provider || "") + "::" + String(p.owner || "");
      }}

      function autoRefreshBadgeInfo(p) {{
        if (p.has_refresh_token && !p.needs_auth) {{
          const countSuffix = (typeof p.refresh_count === "number" && p.refresh_count > 0)
            ? (" (refreshed " + p.refresh_count + "×)")
            : "";
          return {{ cls: "ok", sym: "↻", label: "Auto-refresh: ON" + countSuffix }};
        }}
        if (p.auth_mode === "static" || (p.expires_in_seconds == null && p.status === "healthy")) {{
          return {{ cls: "info", sym: "◆", label: "Static token" }};
        }}
        return {{ cls: p.needs_auth ? "bad" : "warn", sym: "!", label: "Manual re-login" }};
      }}

      function clearProviderFeedback(key) {{
        const prev = state.providerFeedback.get(key);
        if (prev && prev.timer) {{
          window.clearTimeout(prev.timer);
        }}
        state.providerFeedback.delete(key);
      }}

      function setProviderFeedback(key, kind, message, ttlMs) {{
        clearProviderFeedback(key);
        const timer = window.setTimeout(() => {{
          state.providerFeedback.delete(key);
          if (state.lastOverview) renderProviders(state.lastOverview.providers);
        }}, ttlMs);
        state.providerFeedback.set(key, {{ kind, message, timer }});
      }}

      async function refreshProviderToken(p) {{
        const key = providerRefreshKey(p);
        if (state.pendingRefreshProviders.has(key)) return;
        state.pendingRefreshProviders.add(key);
        clearProviderFeedback(key);
        if (state.lastOverview) renderProviders(state.lastOverview.providers);
        try {{
          const payload = p.owner ? {{ owner: p.owner }} : {{}};
          const res = await apiFetch(
            "/admin/providers/" + encodeURIComponent(p.provider) + "/refresh",
            {{
              method: "POST",
              body: JSON.stringify(payload),
            }}
          );
          const expText = formatDuration(res ? res.expires_in_seconds : null);
          const msg = "Refreshed " + p.provider + " token — expires in " + expText;
          setProviderFeedback(key, "ok", msg, 8000);
          announce(msg);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            const msg = "Refresh failed: " + err.message;
            setProviderFeedback(key, "error", msg, 12000);
            announce("Failed to refresh " + p.provider + " token: " + err.message);
          }}
        }} finally {{
          state.pendingRefreshProviders.delete(key);
          if (!state.sessionExpired) await refreshNow(true);
          if (state.lastOverview) renderProviders(state.lastOverview.providers);
        }}
      }}

      function formatConfigPath(rawPath) {{
        if (!rawPath || typeof rawPath !== "string") return "";
        return rawPath.replace(/^\\/(?:Users|home)\\/[^/]+\\//, "~/");
      }}

      function syncProviderHeaderMeta(data) {{
        const allowDyn = !data || data.allow_dynamic_providers !== false;
        state.allowDynamicProviders = allowDyn;
        state.configPath = (data && typeof data.config_path === "string" && data.config_path.trim())
          ? data.config_path.trim()
          : null;
        if (data && typeof data.token_store_backend === "string" && data.token_store_backend.trim()) {{
          state.tokenStoreBackend = data.token_store_backend.trim();
        }}

        const addBtn = $("add-provider-btn");
        if (addBtn) addBtn.hidden = !allowDyn;

        const cfgBadge = $("config-path-badge");
        if (cfgBadge) {{
          if (state.configPath) {{
            cfgBadge.textContent = formatConfigPath(state.configPath);
            cfgBadge.title = "Config file: " + state.configPath;
            cfgBadge.hidden = false;
          }} else {{
            cfgBadge.textContent = "";
            cfgBadge.removeAttribute("title");
            cfgBadge.hidden = true;
          }}
        }}

        const tokenHint = $("provider-token-hint");
        if (tokenHint) {{
          tokenHint.textContent = "Write-only — saved to " + tokenStoreLabel() + " and cleared immediately on submit/close.";
        }}
      }}

      async function startProviderOAuth(p) {{
        const key = providerRefreshKey(p);
        if (state.pendingOAuthProviders.has(key) || state.pendingRemoveProviders.has(p.provider)) return;
        state.pendingOAuthProviders.add(key);
        clearProviderFeedback(key);
        if (state.lastOverview) renderProviders(state.lastOverview.providers);
        try {{
          const payload = p.owner ? {{ owner: p.owner }} : {{}};
          const res = await apiFetch(
            "/admin/providers/" + encodeURIComponent(p.provider) + "/oauth/start",
            {{
              method: "POST",
              body: JSON.stringify(payload),
            }}
          );
          if (!res || typeof res.authorize_url !== "string" || !res.authorize_url) {{
            throw new Error("Server did not return an OAuth authorize_url.");
          }}
          announce("Redirecting to OAuth login for " + p.provider + "…");
          window.location.assign(res.authorize_url);
        }} catch (err) {{
          state.pendingOAuthProviders.delete(key);
          if (!err || err.status !== 401) {{
            const msg = "OAuth start failed: " + err.message;
            setProviderFeedback(key, "error", msg, 12000);
            announce("Failed to start OAuth for " + p.provider + ": " + err.message);
          }}
          if (state.lastOverview) renderProviders(state.lastOverview.providers);
        }}
      }}

      async function removeProvider(p) {{
        const pname = String(p.provider || "");
        if (!pname || state.pendingRemoveProviders.has(pname)) return;
        if (state.armedRemoveProvider !== pname) {{
          state.armedRemoveProvider = pname;
          if (state.armedRemoveTimer) window.clearTimeout(state.armedRemoveTimer);
          state.armedRemoveTimer = window.setTimeout(() => {{
            state.armedRemoveProvider = null;
            if (state.lastOverview) renderProviders(state.lastOverview.providers);
          }}, 4000);
          if (state.lastOverview) renderProviders(state.lastOverview.providers);
          announce("Press Confirm remove again to remove provider " + pname + ".");
          return;
        }}
        if (state.armedRemoveTimer) {{
          window.clearTimeout(state.armedRemoveTimer);
          state.armedRemoveTimer = null;
        }}
        state.armedRemoveProvider = null;
        state.pendingRemoveProviders.add(pname);
        clearProviderFeedback(providerRefreshKey(p));
        if (state.lastOverview) renderProviders(state.lastOverview.providers);
        try {{
          await apiFetch("/admin/providers/" + encodeURIComponent(pname), {{
            method: "DELETE",
          }});
          announce("Provider " + pname + " removed.");
          await refreshNow(true);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            const msg = "Remove failed: " + err.message;
            setProviderFeedback(providerRefreshKey(p), "error", msg, 12000);
            announce("Failed to remove provider " + pname + ": " + err.message);
          }}
        }} finally {{
          state.pendingRemoveProviders.delete(pname);
          if (state.lastOverview) renderProviders(state.lastOverview.providers);
        }}
      }}

      function renderProviders(providers) {{
        const container = $("providers-container");
        const list = Array.isArray(providers) ? providers : [];
        $("providers-count").textContent = list.length + (list.length === 1 ? " provider" : " providers");

        if (list.length === 0) {{
          const emptyMsg = state.allowDynamicProviders
            ? "No upstream providers configured yet. Click + Add Provider to connect an MCP server."
            : "No upstream providers configured.";
          container.replaceChildren(el("div", {{ className: "card empty-state", text: emptyMsg }}));
          return;
        }}

        const frag = document.createDocumentFragment();
        for (const p of list) {{
          const info = providerBadgeInfo(p.status);
          const arInfo = autoRefreshBadgeInfo(p);
          const key = providerRefreshKey(p);
          const isRefreshing = state.pendingRefreshProviders.has(key);
          const isOAuthBusy = state.pendingOAuthProviders.has(key);
          const isRemoving = state.pendingRemoveProviders.has(p.provider);
          const isCardBusy = isRefreshing || isOAuthBusy || isRemoving;
          const isRemoveArmed = state.armedRemoveProvider === p.provider;
          const feedback = state.providerFeedback.get(key);
          const tools = p.tools || {{ total: 0, read_only: 0, write: 0 }};
          const toolsText = tools.total > 0
            ? (tools.total + " total · " + tools.read_only + " read · " + tools.write + " write")
            : "Pending discovery";
          const rem = remainingSeconds(p.expires_at, p.expires_in_seconds);
          let expiryText;
          if (p.status === "missing") expiryText = "Not configured";
          else if (p.status === "revoked") expiryText = "Revoked";
          else if (p.status === "static" && rem === null) expiryText = "Static token";
          else expiryText = formatDuration(rem);
          const scopeText = p.scope ? String(p.scope) : "—";
          const headingText = p.owner ? (p.provider + " (" + p.owner + ")") : p.provider;

          const arTitle = (typeof p.last_refreshed_at === "number" && Number.isFinite(p.last_refreshed_at))
            ? ("Last refreshed at " + formatClock(p.last_refreshed_at))
            : null;
          const actionButtons = [];
          if (p.can_refresh || p.has_refresh_token) {{
            actionButtons.push(
              el("button", {{
                type: "button",
                className: "btn btn-sm",
                disabled: isCardBusy || !p.can_refresh,
                "aria-label": "Refresh " + p.provider + " token now",
                text: isRefreshing ? "Refreshing…" : "Refresh now",
                onclick: () => refreshProviderToken(p),
              }})
            );
          }}

          const isOAuthProvider = p.auth_mode === "oauth" || (p.auth_mode === "missing" && p.configured_auth === "oauth");
          if (isOAuthProvider) {{
            const needsConnect = Boolean(p.needs_auth || p.status === "missing" || p.status === "revoked");
            actionButtons.push(
              el("button", {{
                type: "button",
                className: needsConnect ? "btn btn-sm primary" : "btn btn-sm",
                disabled: isCardBusy,
                "aria-label": (needsConnect ? "Connect " : "Reconnect ") + p.provider + " via OAuth",
                text: isOAuthBusy ? "Connecting…" : (needsConnect ? "Connect" : "Reconnect"),
                onclick: () => startProviderOAuth(p),
              }})
            );
          }}

          if (state.allowDynamicProviders) {{
            actionButtons.push(
              el("button", {{
                type: "button",
                className: "btn btn-sm btn-danger-ghost",
                disabled: isCardBusy,
                dataset: {{ armed: isRemoveArmed ? "true" : "false" }},
                "aria-label": isRemoveArmed
                  ? ("Confirm remove provider " + p.provider)
                  : ("Remove provider " + p.provider),
                text: isRemoving ? "Removing…" : (isRemoveArmed ? "Confirm remove?" : "Remove"),
                onclick: () => removeProvider(p),
              }})
            );
          }}

          const footerChildren = [
            el("span", {{ className: "badge " + arInfo.cls, title: arTitle }},
              el("span", {{ "aria-hidden": "true", text: arInfo.sym }}),
              arInfo.label
            )
          ];
          if (actionButtons.length > 0) {{
            footerChildren.push(el("div", {{ className: "provider-actions" }}, ...actionButtons));
          }}

          const topBadges = [
            el("span", {{ className: "badge " + info.cls }},
              el("span", {{ "aria-hidden": "true", text: info.sym }}),
              info.label
            )
          ];
          if (p.save_pending) {{
            topBadges.push(
              el("span", {{ className: "badge warn" }},
                el("span", {{ "aria-hidden": "true", text: "▲" }}),
                "Save pending"
              )
            );
          }}

          const cardChildren = [
            el("div", {{ className: "card-top" }},
              el("div", null,
                el("h3", {{ className: "provider-name", text: headingText }}),
                el("div", {{ className: "provider-url", text: p.mcp_url || "—" }})
              ),
              el("div", {{ className: "badge-row" }}, ...topBadges)
            ),
            el("div", {{ className: "kv-grid" }},
              el("div", null,
                el("div", {{ className: "kv-label", text: "Token expiry" }}),
                el("div", {{ className: "kv-val", text: expiryText }})
              ),
              el("div", null,
                el("div", {{ className: "kv-label", text: "Scope" }}),
                el("div", {{ className: "kv-val mono", text: scopeText }})
              ),
              el("div", null,
                el("div", {{ className: "kv-label", text: "Discovered tools" }}),
                el("div", {{ className: "kv-val", text: toolsText }})
              )
            ),
            el("div", {{ className: "provider-footer" }}, ...footerChildren)
          ];

          if (p.save_pending) {{
            const saveDetail = p.save_error ? (": " + String(p.save_error)) : "";
            cardChildren.push(
              el("div", {{
                className: "provider-notice warn",
                role: "alert",
                text: "Tokens active in memory — pending save to store (" + tokenStoreLabel() + ")" + saveDetail,
              }})
            );
          }}
          if (p.discovery_error) {{
            cardChildren.push(
              el("div", {{
                className: "provider-notice warn",
                role: "alert",
                text: "Tool discovery degraded (serving cached tools): " + String(p.discovery_error),
              }})
            );
          }}
          if (feedback) {{
            cardChildren.push(
              el("div", {{
                className: "provider-notice " + feedback.kind,
                role: feedback.kind === "error" ? "alert" : "status",
                text: feedback.message,
              }})
            );
          }}
          if (p.reason) {{
            cardChildren.push(
              el("div", {{ className: "kv-grid" }},
                el("div", null,
                  el("div", {{ className: "kv-label", text: "Detail" }}),
                  el("div", {{ className: "kv-val mono", text: p.reason }})
                )
              )
            );
          }}

          const toolsDetail = Array.isArray(p.tools_detail) ? p.tools_detail : [];
          if (toolsDetail.length > 0) {{
            const toolRows = toolsDetail.map((td) => {{
              const isRead = Boolean(td && td.is_read_only);
              const clsReason = (td && (td.reason || td.classification_reason)) || "default:fail_closed";
              const toolName = td && td.name ? String(td.name) : "";
              return el("li", {{ className: "tool-detail-row" }},
                el("div", {{ className: "tool-detail-main" }},
                  el("span", {{
                    className: "badge " + (isRead ? "ok" : "live"),
                    text: isRead ? "read" : "write",
                  }}),
                  el("code", {{ className: "tool-detail-name", text: toolName }})
                ),
                el("span", {{ className: "tool-detail-reason", text: String(clsReason) }})
              );
            }});
            const det = el("details", {{ className: "tools-details" }},
              el("summary", {{ text: "Inspect tools (" + toolsDetail.length + ")" }}),
              el("ul", {{ className: "tools-detail-list", role: "list" }}, ...toolRows)
            );
            if (state.expandedToolProviders.has(key)) {{
              det.open = true;
            }}
            det.addEventListener("toggle", () => {{
              if (det.open) state.expandedToolProviders.add(key);
              else state.expandedToolProviders.delete(key);
            }});
            cardChildren.push(det);
          }}

          frag.appendChild(el("article", {{ className: "card" }}, ...cardChildren));
        }}
        container.replaceChildren(frag);
      }}

      function registeredProviderNames() {{
        const provs = (state.lastOverview && Array.isArray(state.lastOverview.providers))
          ? state.lastOverview.providers
          : [];
        const seen = new Set();
        const names = [];
        for (const p of provs) {{
          const pname = p && typeof p.provider === "string" ? p.provider : "";
          if (pname && !seen.has(pname)) {{
            seen.add(pname);
            names.push(pname);
          }}
        }}
        return names;
      }}

      function grantDisplayName(g) {{
        return (g && g.name) ? String(g.name) : String(g && g.grant_id ? g.grant_id : "");
      }}

      async function switchGrantMode(grantId, newMode) {{
        state.pendingGrantIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {{
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {{
            method: "PATCH",
            body: JSON.stringify({{ mode: newMode }}),
          }});
          announce("Grant " + grantId + " switched to " + modeLabel(newMode) + " mode.");
          await refreshNow(true);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            announce("Failed to update grant mode: " + err.message);
            showConnectionError(err.message);
          }}
        }} finally {{
          state.pendingGrantIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }}
      }}

      async function updateGrantProviders(grantId, nextProviders) {{
        if (state.pendingGrantIds.has(grantId)) return;
        const payloadProviders = Array.isArray(nextProviders) && nextProviders.length > 0
          ? nextProviders.slice()
          : ["*"];
        state.pendingGrantIds.add(grantId);
        state.pendingGrantProviders.set(grantId, payloadProviders);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {{
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {{
            method: "PATCH",
            body: JSON.stringify({{ allowed_providers: payloadProviders }}),
          }});
          const scopeText = payloadProviders.includes("*")
            ? "all providers"
            : payloadProviders.join(", ");
          announce("Grant " + grantId + " scoped to " + scopeText + ".");
          await refreshNow(true);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            announce("Failed to update grant providers: " + err.message);
            showConnectionError(err.message);
          }}
        }} finally {{
          state.pendingGrantIds.delete(grantId);
          state.pendingGrantProviders.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }}
      }}

      async function saveGrantAllowlist(grantId, rawTools) {{
        if (state.pendingGrantIds.has(grantId)) return;
        const parsed = String(rawTools || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (parsed.length === 0) {{
          state.editingAllowlistError = "Enter at least one tool pattern (e.g. *, linear__list_*, *__get_*).";
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          return;
        }}
        state.editingAllowlistError = null;
        state.pendingGrantIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {{
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {{
            method: "PATCH",
            body: JSON.stringify({{ allowed_tools: parsed }}),
          }});
          state.editingAllowlistId = null;
          state.editingAllowlistDraft = "";
          state.editingAllowlistError = null;
          announce("Updated allowed tools for grant " + grantId + ".");
          await refreshNow(true);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            state.editingAllowlistError = "Update failed: " + err.message;
            announce("Failed to update grant allowlist: " + err.message);
          }}
        }} finally {{
          state.pendingGrantIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }}
      }}

      async function rotateGrant(g) {{
        const grantId = g.grant_id;
        if (state.pendingGrantIds.has(grantId)) return;
        if (state.armedRotateId !== grantId) {{
          state.armedRotateId = grantId;
          if (state.armedRotateTimer) window.clearTimeout(state.armedRotateTimer);
          state.armedRotateTimer = window.setTimeout(() => {{
            state.armedRotateId = null;
            if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          }}, 4000);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          announce("Press Confirm rotate again to rotate grant " + grantDisplayName(g) + ".");
          return;
        }}
        if (state.armedRotateTimer) {{
          window.clearTimeout(state.armedRotateTimer);
          state.armedRotateTimer = null;
        }}
        state.armedRotateId = null;
        state.pendingGrantIds.add(grantId);
        state.pendingRotateIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {{
          const rotated = await apiFetch("/admin/grants/" + encodeURIComponent(grantId) + "/rotate", {{
            method: "POST",
            body: JSON.stringify({{}}),
          }});
          const fullUrl = window.location.origin + "/mcp/" + rotated.token;
          showMintedUrl(grantDisplayName(rotated), fullUrl, "rotated");
          await refreshNow(true);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            announce("Failed to rotate grant: " + err.message);
            showConnectionError(err.message);
          }}
        }} finally {{
          state.pendingGrantIds.delete(grantId);
          state.pendingRotateIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }}
      }}

      async function revokeGrant(grantId) {{
        if (state.armedRevokeId !== grantId) {{
          state.armedRevokeId = grantId;
          if (state.armedRevokeTimer) window.clearTimeout(state.armedRevokeTimer);
          state.armedRevokeTimer = window.setTimeout(() => {{
            state.armedRevokeId = null;
            if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          }}, 4000);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          announce("Press Confirm revoke again to revoke grant " + grantId + ".");
          return;
        }}
        if (state.armedRevokeTimer) {{
          window.clearTimeout(state.armedRevokeTimer);
          state.armedRevokeTimer = null;
        }}
        state.armedRevokeId = null;
        state.pendingGrantIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {{
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {{
            method: "DELETE",
          }});
          if (state.editingAllowlistId === grantId) {{
            state.editingAllowlistId = null;
            state.editingAllowlistDraft = "";
            state.editingAllowlistError = null;
          }}
          announce("Grant " + grantId + " revoked.");
          await refreshNow(true);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            announce("Failed to revoke grant: " + err.message);
            showConnectionError(err.message);
          }}
        }} finally {{
          state.pendingGrantIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }}
      }}

      function renderGrants(grants, forceRender) {{
        const container = $("grants-container");
        const list = Array.isArray(grants) ? grants : [];
        const activeCount = list.filter((g) => {{
          if (g.revoked) return false;
          const r = remainingSeconds(g.expires_at, g.expires_in_seconds);
          return r === null || r > 0;
        }}).length;
        $("grants-count").textContent = activeCount + " active · " + list.length + " total";

        if (!forceRender && state.editingAllowlistId !== null && container.contains(document.activeElement)) {{
          return;
        }}

        if (list.length === 0) {{
          container.replaceChildren(el("div", {{ className: "card empty-state", text: "No grants minted yet. Use + New Grant to issue one." }}));
          return;
        }}

        const frag = document.createDocumentFragment();
        for (const g of list) {{
          const hasNoExpiry = g.expires_at === null || g.expires_at === undefined;
          const rem = hasNoExpiry ? null : remainingSeconds(g.expires_at, g.expires_in_seconds);
          const expired = !hasNoExpiry && rem !== null && rem <= 0;
          const inactive = Boolean(g.revoked) || expired;
          const busy = state.pendingGrantIds.has(g.grant_id);
          const armed = state.armedRevokeId === g.grant_id;
          const rotateArmed = state.armedRotateId === g.grant_id;
          const isRotating = state.pendingRotateIds.has(g.grant_id);
          const isEditingAllowlist = state.editingAllowlistId === g.grant_id;

          let statusBadge = null;
          if (g.revoked) {{
            statusBadge = el("span", {{ className: "badge bad" }}, el("span", {{ "aria-hidden": "true", text: "✕" }}), "Revoked");
          }} else if (expired) {{
            statusBadge = el("span", {{ className: "badge bad" }}, el("span", {{ "aria-hidden": "true", text: "✕" }}), "Expired");
          }} else {{
            statusBadge = el("span", {{ className: "badge " + modeBadgeClass(g.mode), text: modeLabel(g.mode) }});
          }}

          const titleChildren = [
            el("span", {{ text: g.name ? String(g.name) : (g.workflow + " / " + g.lane) }})
          ];
          if (g.persistent) {{
            titleChildren.push(el("span", {{ className: "badge info", text: "Persistent" }}));
          }}
          titleChildren.push(statusBadge);

          const subText = g.name
            ? (g.grant_id + " · " + g.workflow + " / " + g.lane + " · owner=" + g.owner + " · run=" + g.run_id)
            : (g.grant_id + " · owner=" + g.owner + " · run=" + g.run_id);

          const modeGroup = el("div", {{
            className: "segmented",
            role: "group",
            "aria-label": "Mode for grant " + grantDisplayName(g),
          }},
            ...["readonly", "shadow", "live"].map((m) =>
              el("button", {{
                type: "button",
                dataset: {{ mode: m }},
                "aria-pressed": g.mode === m ? "true" : "false",
                disabled: inactive || busy,
                text: modeLabel(m),
                onclick: () => {{
                  if (g.mode !== m) switchGrantMode(g.grant_id, m);
                }},
              }})
            )
          );

          const rotateBtn = el("button", {{
            type: "button",
            className: "warn-action",
            disabled: inactive || busy,
            dataset: {{ armed: rotateArmed ? "true" : "false" }},
            "aria-label": rotateArmed
              ? ("Confirm rotate grant " + grantDisplayName(g))
              : ("Rotate grant " + grantDisplayName(g)),
            text: isRotating ? "Rotating…" : (rotateArmed ? "Confirm rotate?" : "Rotate"),
            onclick: () => rotateGrant(g),
          }});

          const revokeBtn = el("button", {{
            type: "button",
            className: "danger",
            disabled: g.revoked || busy,
            dataset: {{ armed: armed ? "true" : "false" }},
            "aria-label": armed
              ? ("Confirm revoke grant " + grantDisplayName(g))
              : ("Revoke grant " + grantDisplayName(g)),
            text: g.revoked ? "Revoked" : (armed ? "Confirm revoke" : "Revoke"),
            onclick: () => revokeGrant(g.grant_id),
          }});

          const tagList = el("ul", {{ className: "tags", role: "list", "aria-label": "Allowed tools" }},
            ...(Array.isArray(g.allowed_tools) ? g.allowed_tools : []).map((pat) =>
              el("li", {{ className: "tag", text: pat }})
            )
          );

          const toolsRowChildren = [tagList];
          if (!inactive && !isEditingAllowlist) {{
            toolsRowChildren.push(
              el("button", {{
                type: "button",
                className: "btn-sm",
                disabled: busy,
                "aria-label": "Edit allowlist for grant " + grantDisplayName(g),
                text: "Edit allowlist",
                onclick: () => {{
                  state.editingAllowlistId = g.grant_id;
                  state.editingAllowlistDraft = (Array.isArray(g.allowed_tools) ? g.allowed_tools : []).join(", ");
                  state.editingAllowlistError = null;
                  if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
                  const inp = $("allowlist-input-" + g.grant_id);
                  if (inp) {{
                    inp.focus();
                    inp.select();
                  }}
                }},
              }})
            );
          }}
          const toolsRow = el("div", {{ className: "grant-tools-row" }}, ...toolsRowChildren);

          let allowlistEditor = null;
          if (isEditingAllowlist && !inactive) {{
            const inputId = "allowlist-input-" + g.grant_id;
            const editInput = el("input", {{
              id: inputId,
              type: "text",
              value: state.editingAllowlistDraft,
              placeholder: "*, linear__list_*, *__get_*",
              disabled: busy,
              autocorrect: "off",
              autocapitalize: "none",
              spellcheck: "false",
              autocomplete: "off",
              oninput: (ev) => {{
                state.editingAllowlistDraft = ev.target.value;
              }},
            }});
            const editorChildren = [
              el("label", {{
                className: "allowlist-editor-label",
                for: inputId,
                text: "Allowed tools (comma-separated <provider>__<tool> globs)",
              }}),
              el("div", {{ className: "allowlist-editor-row" }},
                editInput,
                el("button", {{
                  type: "submit",
                  className: "btn-sm primary",
                  disabled: busy,
                  text: busy ? "Saving…" : "Save",
                }}),
                el("button", {{
                  type: "button",
                  className: "btn-sm",
                  disabled: busy,
                  text: "Cancel",
                  onclick: () => {{
                    state.editingAllowlistId = null;
                    state.editingAllowlistDraft = "";
                    state.editingAllowlistError = null;
                    if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
                  }},
                }})
              ),
            ];
            if (state.editingAllowlistError) {{
              editorChildren.push(
                el("div", {{
                  className: "allowlist-editor-error",
                  role: "alert",
                  text: state.editingAllowlistError,
                }})
              );
            }}
            allowlistEditor = el("form", {{
              className: "allowlist-editor",
              onsubmit: (ev) => {{
                ev.preventDefault();
                saveGrantAllowlist(g.grant_id, editInput.value);
              }},
            }}, ...editorChildren);
          }}

          const regNames = registeredProviderNames();
          const effectiveProviders = state.pendingGrantProviders.get(g.grant_id)
            || (Array.isArray(g.allowed_providers) && g.allowed_providers.length > 0
              ? g.allowed_providers
              : ["*"]);
          const isAllProviders = effectiveProviders.includes("*");
          const selectedProviderSet = new Set(isAllProviders ? [] : effectiveProviders);
          const pillNames = regNames.slice();
          for (const pname of effectiveProviders) {{
            if (pname !== "*" && !pillNames.includes(pname)) {{
              pillNames.push(pname);
            }}
          }}

          let providerScopeRow;
          if (pillNames.length === 0) {{
            providerScopeRow = el("div", {{ className: "grant-scope-row" }},
              el("span", {{ className: "grant-scope-label", text: "Providers:" }}),
              el("span", {{ className: "tag", text: "All providers" }})
            );
          }} else {{
            const pillButtons = [
              el("button", {{
                type: "button",
                dataset: {{ providerPill: "*" }},
                "aria-pressed": isAllProviders ? "true" : "false",
                disabled: inactive || busy,
                text: "All",
                onclick: () => {{
                  if (!isAllProviders) updateGrantProviders(g.grant_id, ["*"]);
                }},
              }}),
              ...pillNames.map((pname) => {{
                const active = !isAllProviders && selectedProviderSet.has(pname);
                return el("button", {{
                  type: "button",
                  dataset: {{ providerPill: pname }},
                  "aria-pressed": active ? "true" : "false",
                  disabled: inactive || busy,
                  text: pname,
                  onclick: () => {{
                    let next;
                    if (isAllProviders) {{
                      next = [pname];
                    }} else if (active) {{
                      next = effectiveProviders.filter((x) => x !== pname);
                      if (next.length === 0) next = ["*"];
                    }} else {{
                      next = effectiveProviders.concat([pname]);
                    }}
                    updateGrantProviders(g.grant_id, next);
                  }},
                }});
              }}),
            ];
            providerScopeRow = el("div", {{ className: "grant-scope-row" }},
              el("span", {{ className: "grant-scope-label", text: "Providers:" }}),
              el("div", {{
                className: "provider-pills",
                role: "group",
                "aria-label": "Allowed providers for grant " + grantDisplayName(g),
              }}, ...pillButtons)
            );
          }}

          let expiresValue;
          if (g.revoked) expiresValue = "Revoked";
          else if (hasNoExpiry) expiresValue = "Never";
          else expiresValue = formatDuration(rem);

          const metaChildren = [
            el("span", null, "Expires: ", el("strong", {{ text: expiresValue }})),
          ];
          if (g.last_seen_client) {{
            const ago = (typeof g.last_seen_at === "number" && Number.isFinite(g.last_seen_at))
              ? (" · " + formatRelativeAgo(g.last_seen_at))
              : "";
            metaChildren.push(
              el("span", null, "Last client: ", el("strong", {{ text: String(g.last_seen_client) + ago }}))
            );
          }}
          metaChildren.push(
            el("span", null, "URL: ", el("code", {{ text: g.mcp_url_masked || "—" }}))
          );

          const card = el("article", {{ className: "card" + (inactive ? " inactive" : "") }},
            el("div", {{ className: "grant-head" }},
              el("div", {{ className: "grant-identity" }},
                el("h3", {{ className: "grant-title" }}, ...titleChildren),
                el("div", {{ className: "grant-sub", text: subText }})
              ),
              el("div", {{ className: "grant-controls" }}, modeGroup, rotateBtn, revokeBtn)
            ),
            providerScopeRow,
            toolsRow,
            allowlistEditor,
            el("div", {{ className: "grant-meta" }}, ...metaChildren)
          );
          frag.appendChild(card);
        }}
        container.replaceChildren(frag);
      }}

      function auditRowKey(entry) {{
        return String(entry.ts || "") + "|" + String(entry.grant_id || "") + "|" + String(entry.tool || entry.method || "") + "|" + String(entry.latency_ms || "");
      }}

      function renderAudit(entries) {{
        const tbody = $("audit-tbody");
        const all = Array.isArray(entries) ? entries : [];
        const filtered = state.auditFilter === "all"
          ? all
          : all.filter((e) => e.decision === state.auditFilter);
        $("audit-count").textContent = "Showing " + filtered.length + " of " + all.length + " latest events";

        if (filtered.length === 0) {{
          tbody.replaceChildren(
            el("tr", null,
              el("td", {{
                colspan: "8",
                className: "empty-state",
                text: all.length === 0
                  ? "No audit events recorded yet."
                  : "No events match the selected filter.",
              }})
            )
          );
          return;
        }}

        const frag = document.createDocumentFragment();
        for (const e of filtered) {{
          const key = auditRowKey(e);
          const badge = decisionBadgeInfo(e.decision);
          let argsNode = el("span", {{ className: "count-note", text: "—" }});
          if (e.arguments && typeof e.arguments === "object" && Object.keys(e.arguments).length > 0) {{
            const det = el("details", {{ className: "args-box" }},
              el("summary", {{ text: "JSON" }}),
              el("pre", {{ text: JSON.stringify(e.arguments, null, 2) }})
            );
            if (state.expandedAuditKeys.has(key)) {{
              det.open = true;
            }}
            det.addEventListener("toggle", () => {{
              if (det.open) state.expandedAuditKeys.add(key);
              else state.expandedAuditKeys.delete(key);
            }});
            argsNode = det;
          }}

          const row = el("tr", null,
            el("th", {{ scope: "row", text: formatClock(e.ts) }}),
            el("td", null,
              el("span", {{ className: "badge " + badge.cls }},
                el("span", {{ "aria-hidden": "true", text: badge.sym }}),
                badge.label
              )
            ),
            el("td", null,
              e.mode
                ? el("span", {{ className: "badge " + modeBadgeClass(e.mode), text: modeLabel(e.mode) }})
                : "—"
            ),
            el("td", {{ className: "mono-cell", text: e.provider || "—" }}),
            el("td", {{ className: "mono-cell", text: e.tool || e.method || "—" }}),
            el("td", {{ className: "num-cell", text: (typeof e.latency_ms === "number" ? e.latency_ms.toFixed(1) + " ms" : "—") }}),
            el("td", {{ className: "reason-cell", text: e.reason || "—" }}),
            el("td", null, argsNode)
          );
          frag.appendChild(row);
        }}
        tbody.replaceChildren(frag);
      }}

      function showConnectionError(msg) {{
        if (state.sessionExpired) return;
        const banner = $("conn-error");
        $("conn-error-detail").textContent = msg;
        banner.hidden = false;
        const pill = $("gateway-status");
        pill.dataset.state = "error";
        $("gateway-status-text").textContent = HOST_LABEL + " · offline";
      }}

      function clearConnectionError(overallStatus) {{
        state.sessionExpired = false;
        $("session-expired-banner").hidden = true;
        $("conn-error").hidden = true;
        const pill = $("gateway-status");
        if (overallStatus === "needs_auth") {{
          pill.dataset.state = "error";
          $("gateway-status-text").textContent = HOST_LABEL + " · needs auth";
        }} else if (overallStatus === "warning") {{
          pill.dataset.state = "warning";
          $("gateway-status-text").textContent = HOST_LABEL + " · warning";
        }} else {{
          pill.dataset.state = "ok";
          $("gateway-status-text").textContent = HOST_LABEL + " · live";
        }}
      }}

      async function refreshNow(force) {{
        if (state.inFlight) {{
          if (force) state.queuedRefresh = true;
          return;
        }}
        state.inFlight = true;
        try {{
          const data = await apiFetch("/admin/overview");
          state.lastOverview = data;
          if (typeof data.server_time === "number") {{
            state.serverOffsetMs = data.server_time * 1000 - Date.now();
          }}
          clearConnectionError(data.overall_status);
          syncProviderHeaderMeta(data);
          renderSummary(data.summary);
          renderProviders(data.providers);
          renderGrants(data.grants, Boolean(force));
          renderAudit(data.audit);
          $("last-updated").textContent = "Updated " + formatClock(Date.now() / 1000);
        }} catch (err) {{
          if (!err || err.status !== 401) {{
            showConnectionError(err.message);
          }}
        }} finally {{
          state.inFlight = false;
          if (state.queuedRefresh) {{
            state.queuedRefresh = false;
            if (!state.sessionExpired) refreshNow(false);
          }}
        }}
      }}

      function syncAutoRefreshTimer() {{
        if (state.timer) {{
          window.clearInterval(state.timer);
          state.timer = null;
        }}
        const btn = $("btn-auto-refresh");
        btn.setAttribute("aria-pressed", state.autoRefresh ? "true" : "false");
        btn.textContent = state.autoRefresh ? "Pause (2s)" : "Resume (2s)";
        if (state.autoRefresh) {{
          state.timer = window.setInterval(() => {{
            if (!document.hidden && !state.sessionExpired) refreshNow();
          }}, REFRESH_INTERVAL_MS);
        }}
      }}

      function showMintedUrl(label, fullUrl, actionVerb) {{
        const verb = actionVerb || "created";
        $("minted-title").textContent = "Grant " + label + " " + verb + " — copy this URL now (shown once)";
        $("minted-url-input").value = fullUrl;
        $("btn-copy-minted").textContent = "Copy URL";
        $("minted-banner").hidden = false;
        announce("Grant " + label + " " + verb + ".");
      }}

      // Wire header controls
      $("btn-auto-refresh").addEventListener("click", () => {{
        if (state.sessionExpired) return;
        state.autoRefresh = !state.autoRefresh;
        syncAutoRefreshTimer();
      }});
      $("btn-refresh").addEventListener("click", () => refreshNow(true));
      $("btn-retry").addEventListener("click", () => refreshNow(true));
      $("btn-reload-session").addEventListener("click", () => window.location.reload());
      $("btn-logout").addEventListener("click", async () => {{
        const btn = $("btn-logout");
        btn.disabled = true;
        state.autoRefresh = false;
        syncAutoRefreshTimer();
        try {{
          await apiFetch("/admin/logout", {{
            method: "POST",
            body: JSON.stringify({{}}),
          }});
        }} catch (_err) {{
          // Proceed to signed-out gate even if session already expired.
        }} finally {{
          window.location.assign("/");
        }}
      }});

      document.addEventListener("visibilitychange", () => {{
        if (!document.hidden && state.autoRefresh && !state.sessionExpired) refreshNow();
      }});

      // Audit filter pills
      $("audit-filters").addEventListener("click", (ev) => {{
        const btn = ev.target.closest("button[data-filter]");
        if (!btn) return;
        const val = btn.dataset.filter;
        state.auditFilter = val;
        for (const b of $("audit-filters").querySelectorAll("button[data-filter]")) {{
          b.setAttribute("aria-pressed", b.dataset.filter === val ? "true" : "false");
        }}
        if (state.lastOverview) renderAudit(state.lastOverview.audit);
      }});

      // Minted URL banner
      $("btn-copy-minted").addEventListener("click", async () => {{
        const input = $("minted-url-input");
        const val = input.value;
        try {{
          if (navigator.clipboard && navigator.clipboard.writeText) {{
            await navigator.clipboard.writeText(val);
            $("btn-copy-minted").textContent = "Copied";
            announce("Grant URL copied to clipboard.");
            return;
          }}
        }} catch (_err) {{
          // Fall back to selection below.
        }}
        input.focus();
        input.select();
        announce("URL selected; copy with Command+C or Control+C.");
      }});
      $("btn-dismiss-minted").addEventListener("click", () => {{
        $("minted-url-input").value = "";
        $("minted-banner").hidden = true;
      }});

      // Server-bound OAuth callback flash banner (?oauth_flash=<id>)
      function extractOAuthFlashId() {{
        const params = new URLSearchParams(window.location.search);
        const flashId = (params.get("oauth_flash") || "").trim();
        if (flashId && window.history && typeof window.history.replaceState === "function") {{
          window.history.replaceState({{}}, "", window.location.pathname);
        }}
        return flashId;
      }}

      async function handleOAuthFlash(flashId) {{
        if (!flashId || state.sessionExpired) return;
        try {{
          const flash = await apiFetch("/admin/oauth-flash/" + encodeURIComponent(flashId));
          if (!flash || typeof flash !== "object") return;
          const banner = $("oauth-banner");
          const titleEl = $("oauth-banner-title");
          const detailEl = $("oauth-banner-detail");
          const prov = typeof flash.provider === "string" ? flash.provider.trim() : "";
          const msg = typeof flash.message === "string" ? flash.message.trim() : "";
          const store = tokenStoreLabel();
          if (flash.ok) {{
            const savePending = msg.toLowerCase().includes("save pending");
            banner.className = savePending ? "banner warn" : "banner ok";
            banner.setAttribute("role", savePending ? "alert" : "status");
            const title = savePending
              ? (prov
                ? ("Connected " + prov + " via OAuth — pending save to " + store)
                : ("Connected via OAuth — pending save to " + store))
              : (prov
                ? ("Connected " + prov + " via OAuth — tokens saved to " + store)
                : ("Connected via OAuth — tokens saved to " + store));
            titleEl.textContent = title;
            detailEl.textContent = msg || "Upstream tools will be discovered on the next MCP request.";
            announce(title);
          }} else {{
            banner.className = "banner error";
            banner.setAttribute("role", "alert");
            const title = prov ? ("OAuth failed for " + prov) : "OAuth authorization failed";
            titleEl.textContent = title;
            detailEl.textContent = msg || "Authorization did not complete.";
            announce(title + (msg ? (": " + msg) : ""));
          }}
          banner.hidden = false;
        }} catch (_err) {{
          // Expired/consumed flash (404) or session expired (401) already handled.
        }}
      }}

      $("btn-dismiss-oauth").addEventListener("click", () => {{
        $("oauth-banner").hidden = true;
      }});

      // Shared light-dismiss fallback for native <dialog closedby="any">
      if (!("closedBy" in HTMLDialogElement.prototype)) {{
        const isOutsideDialog = (e, dlg) => {{
          const r = dlg.getBoundingClientRect();
          return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        }};
        for (const dlg of document.querySelectorAll('dialog[closedby="any"]')) {{
          let pressedOutside = false;
          dlg.addEventListener("pointerdown", (e) => {{
            pressedOutside = isOutsideDialog(e, dlg);
          }});
          dlg.addEventListener("pointerup", (e) => {{
            if (pressedOutside && isOutsideDialog(e, dlg)) dlg.close();
            pressedOutside = false;
          }});
        }}
      }}

      // New Grant <dialog> wiring
      const dialog = $("new-grant-dialog");
      const form = $("new-grant-form");
      const formError = $("form-error");
      const grantNameInput = $("grant-name");
      const grantPersistentBox = $("grant-persistent");
      const grantNoExpiryBox = $("grant-no-expiry");
      const grantTtlInput = $("grant-ttl");
      let userTouchedPersistent = false;
      let userTouchedNoExpiry = false;

      function syncGrantTtlState() {{
        const noExp = grantNoExpiryBox.checked;
        grantTtlInput.disabled = noExp;
        grantTtlInput.required = !noExp;
      }}

      function syncGrantNameDefaults() {{
        const hasName = grantNameInput.value.trim().length > 0;
        if (!userTouchedPersistent) {{
          grantPersistentBox.checked = hasName;
        }}
        if (!userTouchedNoExpiry) {{
          grantNoExpiryBox.checked = hasName;
        }}
        $("grant-workflow").required = !hasName;
        $("grant-lane").required = !hasName;
        $("grant-run-id").required = !hasName;
        syncGrantTtlState();
      }}

      grantNameInput.addEventListener("input", syncGrantNameDefaults);
      grantPersistentBox.addEventListener("change", () => {{
        userTouchedPersistent = true;
      }});
      grantNoExpiryBox.addEventListener("change", () => {{
        userTouchedNoExpiry = true;
        syncGrantTtlState();
      }});

      function resetDialogError() {{
        formError.textContent = "";
        formError.hidden = true;
      }}

      function populateGrantProvidersDialog() {{
        const listEl = $("grant-providers-list");
        const hintEl = $("grant-providers-hint");
        if (!listEl) return;
        const regNames = registeredProviderNames();
        const frag = document.createDocumentFragment();

        const allCheckbox = el("input", {{
          id: "grant-provider-all",
          type: "checkbox",
          name: "allowed_providers_all",
          value: "*",
          checked: true,
        }});
        allCheckbox.checked = true;
        allCheckbox.addEventListener("change", () => {{
          if (allCheckbox.checked) {{
            for (const box of listEl.querySelectorAll('input[name="allowed_provider"]')) {{
              box.checked = false;
            }}
          }}
        }});
        frag.appendChild(
          el("label", {{ className: "check-opt" }},
            allCheckbox,
            el("span", {{ text: "All providers (*)" }})
          )
        );

        for (const pname of regNames) {{
          const box = el("input", {{
            type: "checkbox",
            name: "allowed_provider",
            value: pname,
          }});
          box.addEventListener("change", () => {{
            if (box.checked) {{
              allCheckbox.checked = false;
            }}
          }});
          frag.appendChild(
            el("label", {{ className: "check-opt" }},
              box,
              el("span", {{ text: pname }})
            )
          );
        }}

        listEl.replaceChildren(frag);
        if (hintEl) {{
          hintEl.textContent = regNames.length > 0
            ? 'Keep "All providers (*)" checked, or uncheck it to pick specific providers.'
            : "No providers registered yet — grant will apply to all providers (*).";
        }}
      }}

      $("btn-new-grant").addEventListener("click", () => {{
        resetDialogError();
        grantNameInput.value = "";
        grantPersistentBox.checked = false;
        grantNoExpiryBox.checked = false;
        userTouchedPersistent = false;
        userTouchedNoExpiry = false;
        grantTtlInput.value = "3600";
        $("grant-owner").value = "local";
        $("grant-workflow").value = "interactive";
        $("grant-lane").value = "proxy";
        $("grant-run-id").value = "ui-" + Math.floor(Date.now() / 1000);
        syncGrantNameDefaults();
        populateGrantProvidersDialog();
        dialog.showModal();
      }});
      $("btn-dialog-close").addEventListener("click", () => dialog.close());
      $("btn-dialog-cancel").addEventListener("click", () => dialog.close());

      dialog.addEventListener("close", () => {{
        dialog.returnValue = "";
        resetDialogError();
      }});

      form.addEventListener("submit", async (e) => {{
        e.preventDefault();
        resetDialogError();
        const fd = new FormData(form);
        const grantName = grantNameInput.value.trim();
        const persistent = Boolean(grantPersistentBox.checked);
        const noExpiry = Boolean(grantNoExpiryBox.checked);
        const owner = String(fd.get("owner") || "").trim();
        const workflow = String(fd.get("workflow") || "").trim();
        const lane = String(fd.get("lane") || "").trim();
        const runId = String(fd.get("run_id") || "").trim();
        const mode = String(fd.get("mode") || "shadow");
        const ttlRaw = grantTtlInput.value.trim();
        const toolsRaw = String(fd.get("allowed_tools") || "");
        const allowedTools = toolsRaw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);

        if (grantName && !GRANT_NAME_RE.test(grantName)) {{
          formError.textContent = "Grant name must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}.";
          formError.hidden = false;
          grantNameInput.focus();
          return;
        }}

        let ttlSeconds = null;
        if (!noExpiry) {{
          const parsedTtl = Number(ttlRaw);
          if (!Number.isFinite(parsedTtl) || parsedTtl <= 0) {{
            formError.textContent = "TTL must be a positive number of seconds (or check No expiry).";
            formError.hidden = false;
            grantTtlInput.focus();
            return;
          }}
          ttlSeconds = parsedTtl;
        }}

        if (allowedTools.length === 0) {{
          formError.textContent = "Enter at least one allowed tool pattern (e.g. *, linear__list_*, *__get_*).";
          formError.hidden = false;
          $("grant-tools").focus();
          return;
        }}

        const allBox = $("grant-provider-all");
        const checkedProviders = Array.from(
          $("grant-providers-list").querySelectorAll('input[name="allowed_provider"]:checked')
        ).map((b) => b.value);
        let allowedProviders;
        if (allBox && allBox.checked) {{
          allowedProviders = ["*"];
        }} else if (checkedProviders.length > 0) {{
          allowedProviders = checkedProviders;
        }} else {{
          formError.textContent = 'Select "All providers (*)" or at least one specific provider.';
          formError.hidden = false;
          if (allBox) allBox.focus();
          return;
        }}

        const payload = {{
          owner,
          workflow,
          lane,
          run_id: runId,
          mode,
          persistent,
          ttl_seconds: ttlSeconds,
          allowed_tools: allowedTools,
          allowed_providers: allowedProviders,
        }};
        if (grantName) {{
          payload.name = grantName;
        }}

        const submitBtn = $("btn-dialog-submit");
        submitBtn.disabled = true;
        try {{
          const created = await apiFetch("/admin/grants", {{
            method: "POST",
            body: JSON.stringify(payload),
          }});
          const fullUrl = window.location.origin + "/mcp/" + created.token;
          dialog.close();
          showMintedUrl(grantDisplayName(created), fullUrl, "created");
          await refreshNow(true);
        }} catch (err) {{
          if (err && err.status === 401) {{
            dialog.close();
          }} else {{
            formError.textContent = "Could not create grant: " + err.message;
            formError.hidden = false;
          }}
        }} finally {{
          submitBtn.disabled = false;
        }}
      }});

      // Add Provider <dialog> wiring
      const providerDialog = $("add-provider-dialog");
      const providerForm = $("add-provider-form");
      const providerFormError = $("provider-form-error");
      const PROVIDER_NAME_RE = /^[a-z0-9][a-z0-9_-]{{0,63}}$/;

      function setPasswordVisible(inputId, btnId, visible) {{
        const inp = $(inputId);
        const btn = $(btnId);
        if (!inp || !btn) return;
        inp.type = visible ? "text" : "password";
        btn.setAttribute("aria-pressed", visible ? "true" : "false");
        btn.textContent = visible ? "Hide" : "Show";
      }}

      function clearProviderSecretInputs() {{
        const secretInp = $("provider-client-secret");
        const tokenInp = $("provider-token");
        if (secretInp) secretInp.value = "";
        if (tokenInp) tokenInp.value = "";
        setPasswordVisible("provider-client-secret", "btn-toggle-client-secret", false);
        setPasswordVisible("provider-token", "btn-toggle-provider-token", false);
      }}

      function resetProviderFormError() {{
        providerFormError.textContent = "";
        providerFormError.hidden = true;
        for (const id of ["provider-name", "provider-url", "provider-client-id", "provider-token"]) {{
          const field = $(id);
          if (field) field.removeAttribute("aria-invalid");
        }}
      }}

      function showProviderFormError(msg, focusFieldId) {{
        providerFormError.textContent = msg;
        providerFormError.hidden = false;
        if (focusFieldId) {{
          const field = $(focusFieldId);
          if (field) {{
            field.setAttribute("aria-invalid", "true");
            field.focus();
          }}
        }}
      }}

      function currentProviderModalMode() {{
        const checked = providerForm.querySelector('input[name="provider_mode"]:checked');
        return checked ? checked.value : "oauth_auto";
      }}

      function syncProviderModalMode() {{
        const mode = currentProviderModalMode();
        const isOAuthApp = mode === "oauth_app";
        const isStatic = mode === "static";
        const isOAuth = !isStatic;

        $("provider-oauth-app-fields").hidden = !isOAuthApp;
        $("provider-oauth-common-fields").hidden = !isOAuth;
        $("provider-static-fields").hidden = !isStatic;

        $("provider-client-id").required = isOAuthApp;
        $("provider-token").required = isStatic;

        const saveOnly = $("provider-save-only").checked;
        const submitBtn = $("btn-provider-dialog-submit");
        if (isStatic) {{
          submitBtn.textContent = "Save Static Provider";
        }} else if (saveOnly) {{
          submitBtn.textContent = "Save Provider";
        }} else {{
          submitBtn.textContent = "Save & Connect with OAuth";
        }}
      }}

      function wirePasswordToggle(inputId, btnId) {{
        const btn = $(btnId);
        if (!btn) return;
        btn.addEventListener("click", () => {{
          const next = btn.getAttribute("aria-pressed") !== "true";
          setPasswordVisible(inputId, btnId, next);
        }});
      }}

      wirePasswordToggle("provider-client-secret", "btn-toggle-client-secret");
      wirePasswordToggle("provider-token", "btn-toggle-provider-token");

      for (const radio of providerForm.querySelectorAll('input[name="provider_mode"]')) {{
        radio.addEventListener("change", () => {{
          resetProviderFormError();
          syncProviderModalMode();
        }});
      }}
      $("provider-save-only").addEventListener("change", syncProviderModalMode);

      for (const id of ["provider-name", "provider-url", "provider-client-id", "provider-token"]) {{
        const field = $(id);
        if (field) {{
          field.addEventListener("input", () => {{
            field.removeAttribute("aria-invalid");
          }});
        }}
      }}

      $("add-provider-btn").addEventListener("click", () => {{
        providerForm.reset();
        clearProviderSecretInputs();
        resetProviderFormError();
        $("provider-auth-header").value = "Authorization";
        $("provider-auth-scheme").value = "Bearer";
        syncProviderModalMode();
        providerDialog.showModal();
      }});
      $("btn-provider-dialog-close").addEventListener("click", () => providerDialog.close());
      $("btn-provider-dialog-cancel").addEventListener("click", () => providerDialog.close());

      providerDialog.addEventListener("close", () => {{
        providerDialog.returnValue = "";
        clearProviderSecretInputs();
        resetProviderFormError();
      }});

      providerForm.addEventListener("submit", async (e) => {{
        e.preventDefault();
        resetProviderFormError();

        const mode = currentProviderModalMode();
        const name = $("provider-name").value.trim();
        const url = $("provider-url").value.trim();
        const scope = $("provider-scope").value.trim();
        const saveOnly = $("provider-save-only").checked;
        const clientId = $("provider-client-id").value.trim();
        const clientSecret = $("provider-client-secret").value.trim();
        const staticToken = $("provider-token").value.trim();
        const authHeader = $("provider-auth-header").value.trim() || "Authorization";
        const authScheme = $("provider-auth-scheme").value.trim();

        if (!PROVIDER_NAME_RE.test(name)) {{
          showProviderFormError(
            "Provider name must start with a lowercase letter or digit and use only [a-z0-9_-].",
            "provider-name"
          );
          return;
        }}
        if (!url) {{
          showProviderFormError("Enter the upstream MCP server URL.", "provider-url");
          return;
        }}
        if (mode === "oauth_app" && !clientId) {{
          showProviderFormError("Client ID is required for OAuth App Credentials mode.", "provider-client-id");
          return;
        }}
        if (mode === "static" && !staticToken) {{
          showProviderFormError("Token / API Key is required for Static Token mode.", "provider-token");
          return;
        }}

        // Immediately clear write-only secret inputs from the DOM before network I/O.
        clearProviderSecretInputs();

        const submitBtn = $("btn-provider-dialog-submit");
        submitBtn.disabled = true;
        try {{
          let body;
          if (mode === "static") {{
            body = {{
              name,
              url,
              auth: "static",
              token: staticToken,
              auth_header: authHeader,
              auth_scheme: authScheme,
            }};
          }} else {{
            body = {{
              name,
              url,
              auth: "oauth",
            }};
            if (scope) body.scope = scope;
            if (mode === "oauth_app") {{
              body.client_id = clientId;
              if (clientSecret) body.client_secret = clientSecret;
            }}
          }}

          await apiFetch("/admin/providers", {{
            method: "POST",
            body: JSON.stringify(body),
          }});

          if (mode === "static" || saveOnly) {{
            providerDialog.close();
            announce("Saved provider " + name + ".");
            await refreshNow(true);
            return;
          }}

          try {{
            const oauthRes = await apiFetch(
              "/admin/providers/" + encodeURIComponent(name) + "/oauth/start",
              {{
                method: "POST",
                body: JSON.stringify({{}}),
              }}
            );
            if (!oauthRes || typeof oauthRes.authorize_url !== "string" || !oauthRes.authorize_url) {{
              throw new Error("Server did not return an OAuth authorize_url.");
            }}
            announce("Redirecting to OAuth authorization for " + name + "…");
            window.location.assign(oauthRes.authorize_url);
          }} catch (oauthErr) {{
            if (oauthErr && oauthErr.status === 401) {{
              providerDialog.close();
            }} else {{
              await refreshNow(true);
              showProviderFormError("Provider saved, but OAuth discovery failed: " + oauthErr.message);
            }}
          }}
        }} catch (err) {{
          if (err && err.status === 401) {{
            providerDialog.close();
          }} else {{
            showProviderFormError("Could not save provider: " + err.message);
          }}
        }} finally {{
          submitBtn.disabled = false;
        }}
      }});

      const themeButtons = Array.from(document.querySelectorAll("[data-theme-choice]"));

      function applyTheme(choice, persist) {{
        const normalized = choice === "light" || choice === "dark" ? choice : "system";
        if (normalized === "system") {{
          document.documentElement.removeAttribute("data-theme");
        }} else {{
          document.documentElement.setAttribute("data-theme", normalized);
        }}
        for (const btn of themeButtons) {{
          btn.setAttribute("aria-pressed", btn.dataset.themeChoice === normalized ? "true" : "false");
        }}
        if (persist) {{
          try {{
            if (normalized === "system") {{
              localStorage.removeItem("bouncer-theme");
            }} else {{
              localStorage.setItem("bouncer-theme", normalized);
            }}
          }} catch (_e) {{}}
        }}
      }}

      for (const btn of themeButtons) {{
        btn.addEventListener("click", () => {{
          const choice = btn.dataset.themeChoice || "system";
          applyTheme(choice, true);
          announce("Theme set to " + choice + ".");
        }});
      }}

      let initialTheme = "system";
      try {{
        const storedTheme = localStorage.getItem("bouncer-theme");
        if (storedTheme === "light" || storedTheme === "dark") initialTheme = storedTheme;
      }} catch (_e) {{}}
      applyTheme(initialTheme, false);

      const pendingFlashId = extractOAuthFlashId();
      syncAutoRefreshTimer();
      refreshNow().then(() => handleOAuthFlash(pendingFlashId));
    }})();
  </script>
</body>
</html>
"""


__all__ = [
    "FAVICON_ICO_BYTES",
    "FAVICON_PNG_BYTES",
    "FAVICON_SVG",
    "render_dashboard_html",
    "render_login_required_html",
]
