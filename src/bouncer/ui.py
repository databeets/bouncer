"""Zero-dependency single-page Web UI for bouncer — MCP Capability Gateway.

Served on GET / when BouncerServer(..., enable_ui=True). Uses pure HTML/CSS/JS
with native <dialog>, Light/Dark/System theme switching, accessible semantic
markup, nonce-protected inline script/style, sessionStorage Bearer token
authentication (zero cookies, zero embedded secrets), and DOM-only textContent
rendering (zero innerHTML, zero external CDNs or fonts).
"""

from __future__ import annotations

import base64
import html
import json
import re
import struct

from . import __version__  # the footer follows the package version (U23)

_UNSAFE_DISPLAY_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    r"\u2028-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]+"
)


def _sanitize_display_text(value: str, max_len: int = 200) -> str:
    """Strip ASCII/C1 controls, BiDi controls, and zero-width chars and cap length."""
    cleaned = _UNSAFE_DISPLAY_RE.sub("", value)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned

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

    [hidden] {
      display: none !important;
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

_AUTH_GATE_CSS = """    .login-page {
      min-block-size: 100dvh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }

    .login-card {
      inline-size: min(520px, 100%);
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.9rem;
      padding: 1.5rem 1.6rem;
      box-shadow: var(--shadow);
    }

    .login-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding-block-end: 1rem;
      margin-block-end: 1.15rem;
      border-block-end: 1px solid var(--border-subtle);
    }

    .login-brand {
      display: flex;
      align-items: center;
      gap: 0.65rem;
    }

    .brand-title {
      font-size: 1.1rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }

    .login-card h1 {
      margin: 0.5rem 0 0.55rem;
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }

    .login-copy {
      margin: 0 0 1rem;
      font-size: 0.92rem;
      color: var(--text-muted);
    }

    .login-alert {
      margin-block-end: 1rem;
      padding: 0.7rem 0.85rem;
      border-radius: 0.55rem;
      border: 1px solid var(--bad-border);
      background: var(--bad-bg);
      color: var(--bad);
      font-size: 0.85rem;
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .cmd-row {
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
    }

    .cmd-row code {
      font-family: var(--mono);
      font-size: 0.95rem;
      font-weight: 700;
      color: var(--text);
    }

    .login-meta {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.45rem 1rem;
      padding-block-start: 0.95rem;
      border-block-start: 1px solid var(--border-subtle);
      font-size: 0.78rem;
      color: var(--text-muted);
    }

    .login-meta code {
      font-family: var(--mono);
      color: var(--text);
    }"""

_LOGIN_GATE_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <link rel="icon" type="image/png" sizes="64x64" href="/favicon.png?v=2">
  <link rel="shortcut icon" href="/favicon.ico?v=2">
  <link rel="icon" href="/favicon.svg?v=2" type="image/svg+xml">
  <link rel="apple-touch-icon" sizes="64x64" href="/favicon.png?v=2">
  <title>bouncer · MCP Gateway</title>
  <script nonce="__CSP_NONCE__">
    __THEME_INIT_JS__
  </script>
  <style nonce="__CSP_NONCE__">
__THEME_PALETTE_CSS__

__AUTH_GATE_CSS__

    .badge {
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
    }

    .badge.info {
      color: var(--info);
      background: var(--info-bg);
      border-color: var(--info-border);
    }

    .badge.bad {
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }

    @media (forced-colors: active) {
      .login-card, .badge, .login-alert, .cmd-row {
        border: 1px solid CanvasText;
      }
    }
  </style>
</head>
<body>
  <div class="login-page">
    <main class="login-card">
      <div class="login-header">
        <div class="login-brand">
          __BRAND_DOOR_SVG__
          <span class="brand-title">bouncer &middot; MCP Gateway</span>
        </div>
        <div class="theme-switch" role="group" aria-label="Color theme">
          <button type="button" data-theme-choice="system" aria-pressed="true">System</button>
          <button type="button" data-theme-choice="light" aria-pressed="false">Light</button>
          <button type="button" data-theme-choice="dark" aria-pressed="false">Dark</button>
        </div>
      </div>

      <span class="badge __BADGE_CLS__">__BADGE_LABEL__</span>
      <h1>__HEADING_HTML__</h1>
__ERROR_BLOCK__      <p class="login-copy">This admin dashboard uses an in-tab Bearer session token. Run this command in your terminal to open an authenticated session:</p>

      <div class="cmd-row">
        <code id="login-cmd">bouncer ui</code>
        <button id="btn-copy-cmd" type="button" class="primary">Copy command</button>
      </div>

      <div id="login-announcer" class="visually-hidden" role="status" aria-live="polite" aria-atomic="true"></div>

      <div class="login-meta">
        <span>Gateway: <code>__HOST_LABEL_HTML__</code></span>
        <span>sessionStorage Bearer &middot; Zero embedded secrets</span>
      </div>
    </main>
  </div>

  <script nonce="__CSP_NONCE__">
    (function () {
      "use strict";

      const announcer = document.getElementById("login-announcer");
      function announce(msg) {
        if (!announcer) return;
        announcer.textContent = "";
        window.setTimeout(() => {
          announcer.textContent = msg;
        }, 25);
      }

      const themeButtons = Array.from(document.querySelectorAll("[data-theme-choice]"));
      function applyTheme(choice, persist) {
        const normalized = choice === "light" || choice === "dark" ? choice : "system";
        if (normalized === "system") {
          document.documentElement.removeAttribute("data-theme");
        } else {
          document.documentElement.setAttribute("data-theme", normalized);
        }
        for (const btn of themeButtons) {
          btn.setAttribute("aria-pressed", btn.dataset.themeChoice === normalized ? "true" : "false");
        }
        if (persist) {
          try {
            if (normalized === "system") {
              localStorage.removeItem("bouncer-theme");
            } else {
              localStorage.setItem("bouncer-theme", normalized);
            }
          } catch (_e) {}
        }
      }

      for (const btn of themeButtons) {
        btn.addEventListener("click", () => {
          const choice = btn.dataset.themeChoice || "system";
          applyTheme(choice, true);
          announce("Theme set to " + choice + ".");
        });
      }

      let initialTheme = "system";
      try {
        const storedTheme = localStorage.getItem("bouncer-theme");
        if (storedTheme === "light" || storedTheme === "dark") initialTheme = storedTheme;
      } catch (_e) {}
      applyTheme(initialTheme, false);

      const copyBtn = document.getElementById("btn-copy-cmd");
      const cmdNode = document.getElementById("login-cmd");
      if (copyBtn && cmdNode) {
        copyBtn.addEventListener("click", async () => {
          const cmdText = cmdNode.textContent || "bouncer ui";
          try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              await navigator.clipboard.writeText(cmdText);
              copyBtn.textContent = "Copied";
              announce("Copied bouncer ui command.");
              window.setTimeout(() => {
                copyBtn.textContent = "Copy command";
              }, 2000);
              return;
            }
          } catch (_err) {}
          announce("Run bouncer ui in your terminal.");
        });
      }
    })();
  </script>
</body>
</html>
"""


def render_login_required_html(
    *,
    display_host_port: str,
    csp_nonce: str,
    error_message: str | None = None,
) -> str:
    """Render the static, zero-secret sign-in gate page for invalid /login links."""
    nonce_escaped = html.escape(csp_nonce, quote=True)
    host_label_html = html.escape(_sanitize_display_text(display_host_port, 120), quote=True)
    heading_text = "Sign-in link invalid or expired" if error_message else "Sign in to bouncer"
    heading_html = html.escape(heading_text, quote=True)
    badge_cls = "bad" if error_message else "info"
    badge_label = "Link expired" if error_message else "Session required"
    error_block = ""
    if error_message:
        err_html = html.escape(_sanitize_display_text(error_message, 320), quote=True)
        error_block = (
            '      <div class="login-alert" role="alert">\n'
            f"        {err_html}\n"
            "      </div>\n"
        )

    return (
        _LOGIN_GATE_TEMPLATE.replace("__CSP_NONCE__", nonce_escaped)
        .replace("__THEME_INIT_JS__", _THEME_INIT_JS)
        .replace("__THEME_PALETTE_CSS__", _THEME_PALETTE_CSS)
        .replace("__AUTH_GATE_CSS__", _AUTH_GATE_CSS)
        .replace("__BRAND_DOOR_SVG__", _BRAND_DOOR_SVG)
        .replace("__BADGE_CLS__", badge_cls)
        .replace("__BADGE_LABEL__", badge_label)
        .replace("__HEADING_HTML__", heading_html)
        .replace("__ERROR_BLOCK__", error_block)
        .replace("__HOST_LABEL_HTML__", host_label_html)
    )


_DASHBOARD_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <link rel="icon" type="image/png" sizes="64x64" href="/favicon.png?v=2">
  <link rel="shortcut icon" href="/favicon.ico?v=2">
  <link rel="icon" href="/favicon.svg?v=2" type="image/svg+xml">
  <link rel="apple-touch-icon" sizes="64x64" href="/favicon.png?v=2">
  <title>bouncer · MCP Gateway</title>
  <script nonce="__CSP_NONCE__">
    __THEME_INIT_JS__
  </script>
  <style nonce="__CSP_NONCE__">
__THEME_PALETTE_CSS__

__AUTH_GATE_CSS__

    .skip-link:focus {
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
    }

    .shell {
      max-inline-size: 1320px;
      margin-inline: auto;
      padding: 1.15rem 1.25rem;
    }

    /* Header */
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.85rem;
      padding-block-end: 1rem;
      border-block-end: 1px solid var(--border-subtle);
    }

    .brand {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.7rem;
    }

    .brand h1 {
      margin: 0;
      font-size: 1.3rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }

    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.22rem 0.62rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.76rem;
      font-weight: 600;
      background: var(--ok-bg);
      color: var(--ok);
      border: 1px solid var(--ok-border);
    }

    .status-pill[data-state="error"] {
      background: var(--bad-bg);
      color: var(--bad);
      border-color: var(--bad-border);
    }

    .status-pill[data-state="warning"] {
      background: var(--warn-bg);
      color: var(--warn);
      border-color: var(--warn-border);
    }

    .dot {
      inline-size: 0.5rem;
      block-size: 0.5rem;
      border-radius: 50%;
      background: currentColor;
      flex-shrink: 0;
    }

    .controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }

    .meta-updated {
      font-size: 0.76rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
      margin-inline-end: 0.25rem;
    }

    button.danger {
      color: var(--bad);
      border-color: var(--bad-border);
      background: var(--surface);
    }

    button.danger:hover:not(:disabled),
    button.danger[data-armed="true"] {
      background: var(--bad-bg);
      color: var(--bad);
      border-color: var(--bad);
    }

    button.warn-action {
      color: var(--text);
      border-color: var(--border);
      background: var(--surface);
    }

    button.warn-action:hover:not(:disabled) {
      background: var(--surface-inset);
    }

    button.warn-action[data-armed="true"] {
      background: var(--warn-bg);
      color: var(--warn);
      border-color: var(--warn);
    }

    button.toggle-btn[aria-pressed="true"] {
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
    }

    button.btn-sm {
      min-block-size: 28px;
      min-inline-size: 28px;
      padding: 0.24rem 0.58rem;
      font-size: 0.76rem;
    }

    button.btn-xs {
      min-block-size: 26px;
      min-inline-size: 26px;
      padding: 0.2rem 0.5rem;
      font-size: 0.74rem;
      border-radius: 0.42rem;
    }

    button.btn-danger-ghost {
      color: var(--text-muted);
      border-color: transparent;
      background: transparent;
    }

    button.btn-danger-ghost:hover:not(:disabled) {
      color: var(--bad);
      border-color: var(--bad-border);
      background: var(--bad-bg);
    }

    button.btn-danger-ghost[data-armed="true"] {
      color: var(--bad);
      border-color: var(--bad);
      background: var(--bad-bg);
    }

    /* Banners */
    .banner {
      margin-block-start: 0.85rem;
      padding: 0.8rem 0.95rem;
      border-radius: 0.65rem;
      border: 1px solid var(--info-border);
      background: var(--info-bg);
      color: var(--text);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.65rem;
    }

    .banner.ok {
      border-color: var(--ok-border);
      background: var(--ok-bg);
    }

    .banner.warn {
      border-color: var(--warn-border);
      background: var(--warn-bg);
    }

    .banner.error {
      border-color: var(--bad-border);
      background: var(--bad-bg);
    }

    .banner-main {
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      min-inline-size: 0;
      flex: 1 1 320px;
    }

    .banner-title-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }

    .banner-title {
      font-weight: 700;
      font-size: 0.88rem;
    }

    .minted-countdown {
      font-family: var(--mono);
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--warn);
      background: var(--warn-bg);
      border: 1px solid var(--warn-border);
      padding: 0.1rem 0.48rem;
      border-radius: 999px;
      font-variant-numeric: tabular-nums;
    }

    .banner-url {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }

    .banner-url input {
      flex: 1 1 260px;
      min-inline-size: 0;
      font-family: var(--mono);
      font-size: 0.8rem;
      padding: 0.42rem 0.58rem;
      border-radius: 0.4rem;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
    }

    .banner-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.4rem;
      align-items: center;
    }

    /* Summary stat grid */
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 0.65rem;
      margin-block-start: 1rem;
    }

    .stat-card {
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.7rem;
      padding: 0.75rem 0.9rem;
      box-shadow: var(--shadow);
      display: flex;
      flex-direction: column;
      gap: 0.18rem;
    }

    .stat-label {
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .stat-value {
      font-size: 1.5rem;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      line-height: 1.15;
    }

    .stat-card[data-kind="allowed"] .stat-value { color: var(--ok); }
    .stat-card[data-kind="shadowed"] .stat-value { color: var(--warn); }
    .stat-card[data-kind="denied"] .stat-value { color: var(--bad); }
    .stat-card[data-kind="needs_auth"] .stat-value { color: var(--info); }

    /* Sections */
    .section {
      margin-block-start: 1.45rem;
    }

    .section-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.65rem;
      margin-block-end: 0.65rem;
    }

    .section-head h2 {
      margin: 0;
      font-size: 1.02rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }

    .section-head-main {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem 0.7rem;
      min-inline-size: 0;
    }

    .section-head-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }

    .config-badge {
      display: inline-flex;
      align-items: center;
      padding: 0.14rem 0.52rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.72rem;
      color: var(--text-muted);
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      max-inline-size: 100%;
      overflow-wrap: anywhere;
    }

    .count-note {
      font-size: 0.8rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }

    /* Compact 1-per-row Providers list */
    .providers-grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 0.6rem;
    }

    .grants-list {
      display: flex;
      flex-direction: column;
      gap: 0.6rem;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.7rem;
      padding: 0.8rem 0.95rem;
      box-shadow: var(--shadow);
    }

    .card.inactive {
      opacity: 0.72;
      background: var(--surface-2);
    }

    .provider-row {
      padding: 0.62rem 0.85rem;
    }

    .provider-row-main {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem 0.75rem;
    }

    .provider-left {
      display: flex;
      align-items: center;
      gap: 0.48rem;
      min-inline-size: 0;
      flex: 1 1 250px;
    }

    .provider-dot {
      inline-size: 0.55rem;
      block-size: 0.55rem;
      border-radius: 50%;
      flex-shrink: 0;
      background: var(--text-muted);
    }

    .provider-dot[data-kind="ok"] { background: var(--ok); }
    .provider-dot[data-kind="warn"] { background: var(--warn); }
    .provider-dot[data-kind="bad"] { background: var(--bad); }
    .provider-dot[data-kind="info"] { background: var(--info); }

    .provider-name {
      margin: 0;
      font-size: 0.92rem;
      font-weight: 700;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .provider-url {
      font-family: var(--mono);
      font-size: 0.74rem;
      color: var(--text-muted);
      min-inline-size: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .provider-mid {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem;
    }

    .meta-chip {
      display: inline-flex;
      align-items: center;
      gap: 0.25rem;
      padding: 0.14rem 0.48rem;
      border-radius: 0.38rem;
      font-size: 0.73rem;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
      color: var(--text-muted);
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      white-space: nowrap;
    }

    .provider-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.32rem;
      margin-inline-start: auto;
    }

    .provider-secondary {
      margin-block-start: 0.48rem;
      padding-block-start: 0.45rem;
      border-block-start: 1px solid var(--border-subtle);
      display: flex;
      flex-direction: column;
      gap: 0.4rem;
    }

    .provider-drawers {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      gap: 0.4rem 0.9rem;
    }

    .scope-inline {
      font-size: 0.75rem;
      color: var(--text-muted);
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      line-height: 1.4;
    }

    .scope-inline code {
      font-family: var(--mono);
      font-size: 0.72rem;
      color: var(--text);
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      padding: 0.08rem 0.4rem;
      border-radius: 0.32rem;
    }

    details.scopes-details,
    details.tools-details {
      font-size: 0.77rem;
    }

    details.scopes-details summary,
    details.tools-details summary {
      cursor: pointer;
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--info);
      list-style-position: inside;
      user-select: none;
    }

    details.scopes-details[open],
    details.tools-details[open] {
      flex: 1 1 100%;
    }

    .scopes-list {
      list-style: none;
      margin: 0.4rem 0 0;
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: 0.28rem;
    }

    .tools-detail-list {
      list-style: none;
      margin: 0.42rem 0 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 0.28rem;
      max-block-size: 220px;
      overflow: auto;
    }

    .tool-detail-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.3rem 0.55rem;
      padding: 0.28rem 0.5rem;
      border-radius: 0.38rem;
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      font-size: 0.74rem;
    }

    .tool-detail-main {
      display: flex;
      align-items: center;
      gap: 0.42rem;
      min-inline-size: 0;
      flex: 1 1 160px;
    }

    .tool-detail-name {
      font-family: var(--mono);
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--text);
      overflow-wrap: anywhere;
    }

    .tool-detail-reason {
      font-family: var(--mono);
      font-size: 0.7rem;
      color: var(--text-muted);
      overflow-wrap: anywhere;
    }

    .provider-notice {
      padding: 0.36rem 0.58rem;
      border-radius: 0.42rem;
      font-size: 0.75rem;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      color: var(--text-muted);
      overflow-wrap: anywhere;
    }

    .provider-notice.ok {
      color: var(--ok);
      background: var(--ok-bg);
      border-color: var(--ok-border);
    }

    .paused-strip {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      margin: 0 0 0.6rem;
      padding: 0.4rem 0.7rem;
      border-radius: 0.5rem;
      border: 1px solid var(--warn-border);
      background: var(--warn-bg);
      color: var(--warn);
      font-size: 0.78rem;
      font-weight: 600;
    }

    .provider-notice.warn {
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }

    .provider-notice.error {
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }

    /* Badges */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 0.26rem;
      padding: 0.14rem 0.5rem;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      line-height: 1.3;
      white-space: nowrap;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      color: var(--text);
    }

    .badge.ok {
      color: var(--ok);
      background: var(--ok-bg);
      border-color: var(--ok-border);
    }

    .badge.warn {
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }

    .badge.bad {
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }

    .badge.info {
      color: var(--info);
      background: var(--info-bg);
      border-color: var(--info-border);
    }

    .badge.live {
      color: var(--live);
      background: var(--live-bg);
      border-color: var(--live-border);
    }

    .badge.live-elevated {
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad);
      box-shadow: inset 0 0 0 1px var(--bad-border);
    }

    .live-confirm-bar {
      margin-block-start: 0.48rem;
      padding: 0.5rem 0.68rem;
      border-radius: 0.48rem;
      border: 1px solid var(--bad);
      background: var(--bad-bg);
      color: var(--text);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.45rem 0.7rem;
      font-size: 0.78rem;
    }

    .live-confirm-text {
      color: var(--bad);
      font-weight: 700;
    }

    .live-confirm-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.38rem;
    }

    button.confirm-live-btn {
      background: var(--bad);
      color: #ffffff;
      border-color: var(--bad);
    }

    button.confirm-live-btn:hover:not(:disabled) {
      filter: brightness(1.08);
      background: var(--bad);
    }

    .grant-warnings {
      margin-block-start: 0.48rem;
      padding: 0.44rem 0.62rem;
      border-radius: 0.45rem;
      border: 1px solid var(--warn-border);
      background: var(--warn-bg);
      color: var(--warn);
      font-size: 0.74rem;
      line-height: 1.4;
      overflow-wrap: anywhere;
    }

    .grant-warnings-title {
      font-weight: 700;
      margin-block-end: 0.18rem;
    }

    .grant-warnings-list {
      margin: 0;
      padding-inline-start: 1.05rem;
      display: flex;
      flex-direction: column;
      gap: 0.14rem;
    }

    /* Compact Grant row layout */
    .grant-card {
      padding: 0.72rem 0.9rem;
    }

    .grant-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.55rem;
    }

    .grant-identity {
      display: flex;
      flex-direction: column;
      gap: 0.14rem;
      min-inline-size: 0;
    }

    .grant-title {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.42rem;
      margin: 0;
      font-size: 0.93rem;
      font-weight: 700;
    }

    .grant-sub {
      font-size: 0.76rem;
      color: var(--text-muted);
      font-family: var(--mono);
      overflow-wrap: anywhere;
    }

    .grant-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
    }

    /* Segmented mode control */
    .segmented {
      display: inline-flex;
      border-radius: 0.5rem;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      padding: 0.15rem;
      gap: 0.12rem;
    }

    .segmented button {
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-muted);
      border-radius: 0.36rem;
      min-block-size: 26px;
      min-inline-size: 26px;
      padding: 0.22rem 0.55rem;
      font-size: 0.74rem;
      font-weight: 700;
    }

    .segmented button:hover:not(:disabled):not([aria-pressed="true"]) {
      color: var(--text);
      background: var(--surface);
    }

    .segmented button[data-mode="readonly"][aria-pressed="true"] {
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
    }

    .segmented button[data-mode="shadow"][aria-pressed="true"] {
      background: var(--warn-bg);
      color: var(--warn);
      border-color: var(--warn-border);
    }

    .segmented button[data-mode="live"][aria-pressed="true"] {
      background: var(--live-bg);
      color: var(--live);
      border-color: var(--live-border);
    }

    .grant-scope-row,
    .grant-tools-row,
    .grant-rules-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem 0.55rem;
      margin-block-start: 0.45rem;
    }

    .grant-tools-row {
      justify-content: space-between;
    }

    .grant-tools-left {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem 0.5rem;
      min-inline-size: 0;
    }

    .grant-scope-label {
      font-size: 0.7rem;
      font-weight: 700;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }

    .tags {
      display: flex;
      flex-wrap: wrap;
      gap: 0.3rem;
      margin: 0;
      padding: 0;
      list-style: none;
    }

    .tag {
      font-family: var(--mono);
      font-size: 0.72rem;
      padding: 0.12rem 0.44rem;
      border-radius: 0.32rem;
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      color: var(--text);
    }

    .rule-pill {
      font-family: var(--mono);
      font-size: 0.72rem;
      font-weight: 600;
      padding: 0.12rem 0.48rem;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface-inset);
      color: var(--text);
    }

    .rule-pill.info {
      color: var(--info);
      background: var(--info-bg);
      border-color: var(--info-border);
    }

    .rule-pill.warn {
      color: var(--warn);
      background: var(--warn-bg);
      border-color: var(--warn-border);
    }

    .rule-pill.live {
      color: var(--live);
      background: var(--live-bg);
      border-color: var(--live-border);
    }

    .rule-pill.bad {
      color: var(--bad);
      background: var(--bad-bg);
      border-color: var(--bad-border);
    }

    .allowlist-editor {
      margin-block-start: 0.55rem;
      padding: 0.6rem 0.7rem;
      border-radius: 0.48rem;
      background: var(--surface-inset);
      border: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }

    .allowlist-editor-label {
      font-size: 0.74rem;
      font-weight: 600;
      color: var(--text-muted);
    }

    .allowlist-editor-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
    }

    .allowlist-editor input[type="text"],
    .allowlist-editor textarea {
      flex: 1 1 240px;
      inline-size: 100%;
      min-inline-size: 0;
      font-family: var(--mono);
      font-size: 0.78rem;
      padding: 0.38rem 0.56rem;
      border-radius: 0.38rem;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
    }

    .allowlist-editor input[type="text"] {
      min-block-size: 32px;
    }

    .allowlist-editor-error {
      font-size: 0.75rem;
      font-weight: 600;
      color: var(--bad);
    }

    .provider-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.28rem;
    }

    .provider-pills button {
      min-block-size: 24px;
      min-inline-size: 26px;
      padding: 0.12rem 0.48rem;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--text-muted);
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
    }

    .provider-pills button:hover:not(:disabled):not([aria-pressed="true"]) {
      color: var(--text);
      background: var(--surface);
      border-color: var(--border);
    }

    .provider-pills button[aria-pressed="true"] {
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
      font-weight: 700;
    }

    .grant-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 0.45rem 1.1rem;
      margin-block-start: 0.45rem;
      font-size: 0.76rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }

    .grant-meta code {
      font-family: var(--mono);
      color: var(--text);
      font-size: 0.74rem;
    }

    /* Audit controls: Decision pills + A5 Grant/Provider/Tool filters */
    .audit-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: flex-end;
      gap: 0.45rem 0.65rem;
    }

    .audit-text-filters {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem;
    }

    .audit-filter-input {
      font-family: var(--mono);
      font-size: 0.76rem;
      padding: 0.28rem 0.52rem;
      min-block-size: 30px;
      inline-size: 132px;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
    }

    .audit-filter-input::placeholder {
      color: var(--text-muted);
    }

    .filter-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.3rem;
    }

    .filter-pills button {
      min-block-size: 30px;
      padding: 0.25rem 0.62rem;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--text-muted);
      background: var(--surface);
      border-color: var(--border);
    }

    .filter-pills button[aria-pressed="true"] {
      background: var(--accent);
      color: var(--accent-text);
      border-color: var(--accent);
    }

    /* Responsive Audit Table */
    .table-card {
      background: var(--surface);
      border: 1px solid var(--border-subtle);
      border-radius: 0.7rem;
      box-shadow: var(--shadow);
      overflow: hidden;
    }

    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(560px, 72vh);
      container-type: inline-size;
    }

    table {
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.8rem;
    }

    thead {
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--surface-2);
    }

    th, td {
      text-align: start;
      padding: 0.52rem 0.68rem;
      border-block-end: 1px solid var(--border-subtle);
      vertical-align: top;
    }

    thead th {
      font-size: 0.71rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      white-space: nowrap;
      border-block-end: 1px solid var(--border);
    }

    tbody th {
      font-weight: 600;
      font-family: var(--mono);
      font-size: 0.75rem;
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
      position: sticky;
      inset-inline-start: 0;
      background: var(--surface);
      z-index: 1;
    }

    tbody tr:hover td,
    tbody tr:hover th {
      background: var(--surface-2);
    }

    tbody tr:last-child th,
    tbody tr:last-child td {
      border-block-end: 0;
    }

    .mono-cell {
      font-family: var(--mono);
      font-size: 0.75rem;
      overflow-wrap: anywhere;
    }

    .num-cell {
      font-family: var(--mono);
      font-size: 0.75rem;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      text-align: end;
    }

    .reason-cell {
      max-inline-size: 300px;
      overflow-wrap: anywhere;
      color: var(--text-muted);
    }

    details.args-box summary {
      cursor: pointer;
      color: var(--info);
      font-weight: 600;
      font-size: 0.74rem;
      white-space: nowrap;
      list-style-position: inside;
    }

    details.args-box pre {
      margin: 0.35rem 0 0;
      padding: 0.5rem;
      border-radius: 0.42rem;
      background: var(--surface-inset);
      border: 1px solid var(--border-subtle);
      font-family: var(--mono);
      font-size: 0.71rem;
      line-height: 1.4;
      max-inline-size: 320px;
      max-block-size: 190px;
      overflow: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      color: var(--text);
    }

    .empty-state {
      padding: 1.35rem 1rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.86rem;
    }

    @container (width < 760px) {
      table, thead, tbody, tr, th, td {
        display: block;
      }
      thead {
        display: none;
      }
      tbody tr {
        margin: 0.6rem;
        border: 1px solid var(--border);
        border-radius: 0.58rem;
        overflow: hidden;
        background: var(--surface);
      }
      tbody th {
        position: sticky;
        inset-block-start: 0;
        background: var(--surface-2);
        border-block-end: 1px solid var(--border-subtle);
      }
      tbody td {
        border-block-end: 1px solid var(--border-subtle);
        display: flex;
        flex-wrap: wrap;
        gap: 0.35rem;
        align-items: baseline;
      }
      tbody td::before {
        font-size: 0.7rem;
        font-weight: 700;
        text-transform: uppercase;
        color: var(--text-muted);
        min-inline-size: 5.5rem;
      }
      tbody td:nth-child(2)::before { content: "Decision: "; }
      tbody td:nth-child(3)::before { content: "Mode: "; }
      tbody td:nth-child(4)::before { content: "Grant: "; }
      tbody td:nth-child(5)::before { content: "Provider: "; }
      tbody td:nth-child(6)::before { content: "Tool: "; }
      tbody td:nth-child(7)::before { content: "Latency: "; }
      tbody td:nth-child(8)::before { content: "Reason: "; }
      tbody td:nth-child(9)::before { content: "Args: "; }
      .num-cell { text-align: start; }
      .reason-cell { max-inline-size: none; }
    }

    /* Native Modal Dialog */
    dialog:modal {
      overscroll-behavior: contain;
      inline-size: min(620px, calc(100vw - 2rem));
      max-block-size: calc(100dvh - 2rem);
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 0.85rem;
      background: var(--surface);
      color: var(--text);
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }

    dialog::backdrop {
      overflow: hidden;
      overscroll-behavior: contain;
      background: var(--backdrop);
      backdrop-filter: blur(2px);
    }

    .dialog-inner {
      padding: 1.2rem;
    }

    .dialog-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-block-end: 0.9rem;
    }

    .dialog-head h1 {
      margin: 0;
      font-size: 1.12rem;
      font-weight: 700;
    }

    .field {
      display: flex;
      flex-direction: column;
      gap: 0.22rem;
      margin-block-end: 0.85rem;
    }

    .field label {
      font-size: 0.82rem;
      font-weight: 600;
    }

    .field .hint {
      font-size: 0.75rem;
      color: var(--text-muted);
    }

    .field input[type="text"],
    .field input[type="url"],
    .field textarea {
      font: inherit;
      font-size: max(0.92rem, 1em);
      padding: 0.46rem 0.62rem;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      min-block-size: 38px;
      inline-size: 100%;
    }

    .field input:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .field input[type="text"].mono,
    .field input[type="url"].mono,
    .field textarea.mono {
      font-family: var(--mono);
      font-size: 0.82rem;
    }

    .field input:user-invalid,
    .field textarea:user-invalid,
    .field input[aria-invalid="true"],
    .field textarea[aria-invalid="true"] {
      border-color: var(--bad);
    }

    .duplicate-warning {
      margin-block-start: 0.25rem;
      padding: 0.42rem 0.6rem;
      border-radius: 0.42rem;
      border: 1px solid var(--warn-border);
      background: var(--warn-bg);
      color: var(--warn);
      font-size: 0.77rem;
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .duplicate-warning.blocking {
      border-color: var(--bad-border);
      background: var(--bad-bg);
      color: var(--bad);
    }

    .cli-builder {
      margin-block-start: 0.25rem;
      padding: 0.72rem 0.82rem;
      border-radius: 0.55rem;
      border: 1px solid var(--info-border);
      background: var(--info-bg);
      display: flex;
      flex-direction: column;
      gap: 0.55rem;
    }

    .cli-hint {
      margin: 0;
      font-size: 0.79rem;
      color: var(--text);
      line-height: 1.42;
    }

    .cli-snippet {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }

    .cli-snippet-label {
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: var(--text-muted);
    }

    .cli-snippet-box {
      display: flex;
      flex-wrap: wrap;
      align-items: stretch;
      gap: 0.42rem;
      padding: 0.45rem 0.55rem;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: var(--surface);
    }

    .cli-cmd-code {
      flex: 1 1 260px;
      min-inline-size: 0;
      font-family: var(--mono);
      font-size: 0.78rem;
      line-height: 1.45;
      color: var(--text);
      overflow-wrap: anywhere;
      word-break: break-word;
      user-select: all;
      align-self: center;
    }

    .cli-snippet-box button {
      flex-shrink: 0;
      min-block-size: 30px;
      padding: 0.26rem 0.62rem;
      font-size: 0.76rem;
    }

    .mode-tabs {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
      gap: 0.35rem;
    }

    .mode-tab {
      position: relative;
      display: flex;
      cursor: pointer;
    }

    .mode-tab span {
      inline-size: 100%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      text-align: center;
      min-block-size: 36px;
      padding: 0.38rem 0.52rem;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text-muted);
      font-size: 0.79rem;
      font-weight: 600;
      line-height: 1.25;
      transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
    }

    .mode-tab:hover span {
      color: var(--text);
      background: var(--surface-inset);
    }

    .mode-tab input:checked + span {
      background: var(--info-bg);
      color: var(--info);
      border-color: var(--info-border);
      font-weight: 700;
    }

    .mode-tab input:focus-visible + span {
      outline: 3px solid var(--focus);
      outline-offset: 2px;
    }

    .checkbox-group {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem 1.2rem;
      margin-block-end: 0.85rem;
    }

    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 0.48rem;
      margin-block-end: 0.85rem;
      font-size: 0.82rem;
      cursor: pointer;
    }

    .checkbox-group .checkbox-row {
      margin-block-end: 0;
    }

    .checkbox-row input[type="checkbox"] {
      inline-size: 1rem;
      block-size: 1rem;
      margin: 0;
      flex-shrink: 0;
    }

    .field-row {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 0.7rem;
    }

    fieldset.mode-set {
      border: 1px solid var(--border-subtle);
      border-radius: 0.5rem;
      padding: 0.6rem 0.72rem;
      margin: 0 0 0.85rem;
    }

    fieldset.mode-set legend {
      font-size: 0.82rem;
      font-weight: 600;
      padding-inline: 0.25rem;
    }

    .radio-row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.8rem;
    }

    .radio-opt {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      font-size: 0.84rem;
      cursor: pointer;
    }

    .provider-checks {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem 0.85rem;
      margin-block-end: 0.32rem;
    }

    .check-opt {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      font-size: 0.82rem;
      cursor: pointer;
    }

    .check-opt input[type="checkbox"] {
      inline-size: 1rem;
      block-size: 1rem;
      margin: 0;
      flex-shrink: 0;
    }

    fieldset.mode-set .hint {
      display: block;
      font-size: 0.75rem;
      color: var(--text-muted);
    }

    .form-error {
      margin-block-end: 0.8rem;
      padding: 0.52rem 0.72rem;
      border-radius: 0.45rem;
      border: 1px solid var(--bad-border);
      background: var(--bad-bg);
      color: var(--bad);
      font-size: 0.8rem;
      font-weight: 600;
    }

    .dialog-actions {
      display: flex;
      justify-content: flex-end;
      gap: 0.5rem;
      margin-block-start: 0.9rem;
      padding-block-start: 0.8rem;
      border-block-start: 1px solid var(--border-subtle);
    }

    footer {
      margin-block-start: 1.75rem;
      padding-block-start: 0.9rem;
      border-block-start: 1px solid var(--border-subtle);
      font-size: 0.76rem;
      color: var(--text-muted);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.5rem;
    }

    @media (forced-colors: active) {
      .login-card, .login-alert, .cmd-row, .badge, .meta-chip, .rule-pill, .config-badge, .banner, .stat-card, .card, .provider-notice, .tool-detail-row, .allowlist-editor, .cli-builder, .cli-snippet-box, .duplicate-warning, .live-confirm-bar, .grant-warnings, .segmented button[aria-pressed="true"], .filter-pills button[aria-pressed="true"], .provider-pills button[aria-pressed="true"], .mode-tab input:checked + span, button.btn-danger-ghost[data-armed="true"], button.warn-action[data-armed="true"] {
        border: 1px solid CanvasText;
      }
      .segmented button[aria-pressed="true"], .filter-pills button[aria-pressed="true"], .provider-pills button[aria-pressed="true"], .mode-tab input:checked + span {
        outline: 2px solid Highlight;
      }
    }
  </style>
</head>
<body>
  <div id="live-announcer" class="visually-hidden" role="status" aria-live="polite" aria-atomic="true"></div>

  <div id="auth-gate" class="login-page">
    <main class="login-card">
      <div class="login-header">
        <div class="login-brand">
          __BRAND_DOOR_SVG__
          <span class="brand-title">bouncer &middot; MCP Gateway</span>
        </div>
        <div class="theme-switch" role="group" aria-label="Color theme">
          <button type="button" data-theme-choice="system" aria-pressed="true">System</button>
          <button type="button" data-theme-choice="light" aria-pressed="false">Light</button>
          <button type="button" data-theme-choice="dark" aria-pressed="false">Dark</button>
        </div>
      </div>

      <span id="auth-gate-badge" class="badge info">Session required</span>
      <h1 id="auth-gate-heading">Sign in to bouncer</h1>
      <div id="auth-gate-error" class="login-alert" role="alert" hidden></div>
      <p id="auth-gate-copy" class="login-copy">This admin dashboard uses an in-tab Bearer session token. Run this command in your terminal to open an authenticated session:</p>

      <div class="cmd-row">
        <code id="auth-gate-cmd">bouncer ui</code>
        <button id="btn-auth-copy-cmd" type="button" class="primary">Copy command</button>
      </div>

      <div class="login-meta">
        <span>Gateway: <code>__HOST_LABEL_HTML__</code></span>
        <span>sessionStorage Bearer &middot; Zero embedded secrets</span>
      </div>
    </main>
  </div>

  <div id="dashboard-content" class="shell" hidden>
    <a href="#main-content" class="skip-link visually-hidden">Skip to main content</a>
    <header class="topbar">
      <div class="brand">
        __BRAND_DOOR_SVG__
        <h1>bouncer &middot; MCP Gateway</h1>
        <span id="gateway-status" class="status-pill" data-state="ok">
          <span class="dot" aria-hidden="true"></span>
          <span id="gateway-status-text">__HOST_LABEL_HTML__</span>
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
        <button id="btn-logout-all" type="button">Sign out everywhere</button>
      </div>
    </header>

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
        <div class="banner-title-row">
          <span class="banner-title" id="minted-title">New grant created — copy this URL now (shown once)</span>
          <span id="minted-countdown" class="minted-countdown"></span>
        </div>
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
            <button id="btn-reload-config" type="button" class="btn-sm">Reload config</button>
            <button id="add-provider-btn" type="button" class="primary">+ Add Provider</button>
          </div>
        </div>
        <div id="providers-container" class="providers-grid">
          <div class="card empty-state">Loading providers…</div>
        </div>
      </section>

      <section class="section" aria-labelledby="grants-heading">
        <div class="section-head">
          <div class="section-head-main">
            <h2 id="grants-heading">Active Grants</h2>
            <span id="grants-count" class="count-note"></span>
          </div>
        </div>
        <div id="grants-container" class="grants-list">
          <div class="card empty-state">Loading grants…</div>
        </div>
      </section>

      <section class="section" aria-labelledby="audit-heading">
        <div class="section-head">
          <div class="section-head-main">
            <h2 id="audit-heading">Live Audit Log</h2>
            <span id="audit-count" class="count-note"></span>
          </div>
          <div class="audit-controls">
            <div class="audit-text-filters" role="search" aria-label="Filter audit log by grant, provider, or tool">
              <label for="audit-filter-grant" class="visually-hidden">Filter by grant</label>
              <input id="audit-filter-grant" class="audit-filter-input" type="search" list="audit-grant-options" placeholder="Grant" autocomplete="off" spellcheck="false">
              <datalist id="audit-grant-options"></datalist>

              <label for="audit-filter-provider" class="visually-hidden">Filter by provider</label>
              <input id="audit-filter-provider" class="audit-filter-input" type="search" list="audit-provider-options" placeholder="Provider" autocomplete="off" spellcheck="false">
              <datalist id="audit-provider-options"></datalist>

              <label for="audit-filter-tool" class="visually-hidden">Filter by tool or glob</label>
              <input id="audit-filter-tool" class="audit-filter-input" type="search" placeholder="Tool / glob" autocomplete="off" spellcheck="false">

              <button id="btn-clear-audit-filters" type="button" class="btn-xs" hidden>Clear</button>
            </div>
            <div role="group" aria-label="Filter audit log by decision" class="filter-pills" id="audit-filters">
              <button type="button" data-filter="all" aria-pressed="true">All</button>
              <button type="button" data-filter="allowed" aria-pressed="false">Allowed</button>
              <button type="button" data-filter="shadowed" aria-pressed="false">Shadowed</button>
              <button type="button" data-filter="denied" aria-pressed="false">Denied</button>
              <button type="button" data-filter="needs_auth" aria-pressed="false">Needs Auth</button>
            </div>
          </div>
        </div>
        <div class="table-card">
          <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper">
            <table>
              <caption class="visually-hidden">Latest audit events, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Grant</th>
                  <th scope="col">Provider</th>
                  <th scope="col">Tool</th>
                  <th scope="col">Latency</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Args</th>
                </tr>
              </thead>
              <tbody id="audit-tbody">
                <tr><td colspan="9" class="empty-state">Loading audit events…</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </main>

    <footer>
      <span><span id="gateway-version">bouncer v__GATEWAY_VERSION__</span> &middot; Loopback-only control plane &middot; Zero external dependencies</span>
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
          <input id="grant-name" name="name" type="text" class="mono" placeholder="opencode, claude-code" pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}" autofocus aria-describedby="grant-name-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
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

        <div class="field">
          <label for="grant-policy-rules">Policy rules (optional)</label>
          <span id="grant-policy-rules-hint" class="hint">One override per line as <code>glob=mode</code> (<code>readonly</code>, <code>shadow</code>, <code>live</code>, or <code>deny</code>). First match wins.</span>
          <textarea id="grant-policy-rules" name="policy_rules" rows="2" class="mono" placeholder="linear__*=live&#10;slack__*=readonly" aria-describedby="grant-policy-rules-hint" autocorrect="off" autocapitalize="none" spellcheck="false"></textarea>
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
      <form id="add-provider-form" method="post" action="/admin/providers" autocomplete="off" aria-labelledby="add-provider-title">
        <div id="provider-form-error" class="form-error" role="alert" hidden></div>

        <fieldset class="mode-set">
          <legend>Provider type</legend>
          <div class="mode-tabs">
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="oauth_auto" class="visually-hidden" checked>
              <span>OAuth (Auto / DCR)</span>
            </label>
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="oauth_public" class="visually-hidden">
              <span>OAuth (Public Client ID)</span>
            </label>
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="static_cli" class="visually-hidden">
              <span>API Key / Static Token (CLI)</span>
            </label>
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="oauth_secret_cli" class="visually-hidden">
              <span>OAuth App Secret (CLI)</span>
            </label>
            <label class="mode-tab">
              <input type="radio" name="provider_mode" value="stdio_cli" class="visually-hidden">
              <span>Local Stdio MCP (CLI)</span>
            </label>
          </div>
        </fieldset>

        <div class="field">
          <label for="provider-name">Provider Name <span aria-hidden="true">*</span></label>
          <input id="provider-name" name="name" type="text" class="mono" required maxlength="64" pattern="[a-z0-9]+(-[a-z0-9]+)*" placeholder="linear" autofocus aria-describedby="provider-name-hint provider-duplicate-warning" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          <span id="provider-name-hint" class="hint">Lowercase letters, digits, and single hyphens only — no underscores (<code>^[a-z0-9]+(-[a-z0-9]+)*$</code>).</span>
          <div id="provider-duplicate-warning" class="duplicate-warning" role="alert" hidden></div>
        </div>

        <div id="provider-url-field" class="field">
          <label for="provider-url">HTTPS MCP URL <span aria-hidden="true">*</span></label>
          <input id="provider-url" name="url" type="url" class="mono" required placeholder="https://mcp.linear.app/mcp" aria-describedby="provider-url-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          <span id="provider-url-hint" class="hint">Use <code>https://</code> for remote servers (or <code>http://127.0.0.1:...</code> for local).</span>
        </div>

        <div id="provider-client-id-field" class="field" hidden>
          <label for="provider-client-id">Client ID <span aria-hidden="true">*</span></label>
          <input id="provider-client-id" name="client_id" type="text" class="mono" placeholder="oauth-client-id" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
        </div>

        <div id="provider-oauth-common-fields" class="mode-section">
          <div class="field">
            <label for="provider-scope">Scopes (optional)</label>
            <input id="provider-scope" name="scope" type="text" class="mono" placeholder="read write" aria-describedby="provider-scope-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
            <span id="provider-scope-hint" class="hint">Leave blank to use server-advertised default scopes. Zero secrets are entered in the browser.</span>
          </div>
          <label class="checkbox-row">
            <input id="provider-save-only" name="save_only" type="checkbox">
            <span>Save only (skip immediate OAuth redirect)</span>
          </label>
        </div>

        <div id="provider-static-cli-section" class="mode-section" hidden>
          <div class="cli-builder">
            <p class="cli-hint">Copy your API key / PAT to your clipboard first, then run in Terminal (secrets never touch the browser or shell history):</p>
            <div class="cli-snippet">
              <span class="cli-snippet-label">Add new provider</span>
              <div class="cli-snippet-box">
                <code id="cli-cmd-static-add" class="cli-cmd-code"></code>
                <button id="btn-copy-static-add" type="button" class="primary">Copy command</button>
              </div>
            </div>
            <div class="cli-snippet">
              <span class="cli-snippet-label">Update existing provider token</span>
              <div class="cli-snippet-box">
                <code id="cli-cmd-static-update" class="cli-cmd-code"></code>
                <button id="btn-copy-static-update" type="button">Copy command</button>
              </div>
            </div>
          </div>
        </div>

        <div id="provider-oauth-secret-cli-section" class="mode-section" hidden>
          <div class="cli-builder">
            <p class="cli-hint">Copy your OAuth client secret to your clipboard first, then run in Terminal:</p>
            <div class="cli-snippet">
              <span class="cli-snippet-label">Add provider with OAuth secret</span>
              <div class="cli-snippet-box">
                <code id="cli-cmd-oauth-secret" class="cli-cmd-code"></code>
                <button id="btn-copy-oauth-secret" type="button" class="primary">Copy command</button>
              </div>
            </div>
          </div>
        </div>

        <div id="provider-stdio-cli-section" class="mode-section" hidden>
          <div class="field">
            <label for="provider-stdio-command">Command <span aria-hidden="true">*</span></label>
            <input id="provider-stdio-command" name="stdio_command" type="text" class="mono" placeholder="npx" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
          </div>
          <div class="field">
            <label for="provider-stdio-args">Args (optional)</label>
            <input id="provider-stdio-args" name="stdio_args" type="text" class="mono" placeholder="-y @modelcontextprotocol/server-everything" aria-describedby="provider-stdio-args-hint" autocorrect="off" autocapitalize="none" spellcheck="false" autocomplete="off">
            <span id="provider-stdio-args-hint" class="hint">Space-separated arguments (quotes supported). Each value is shell-quoted below.</span>
          </div>
          <div class="cli-builder">
            <p class="cli-hint">Local stdio providers are never started from the browser. Run this command in Terminal over the local Unix socket:</p>
            <div class="cli-snippet">
              <span class="cli-snippet-label">Add local stdio provider</span>
              <div class="cli-snippet-box">
                <code id="cli-cmd-stdio" class="cli-cmd-code"></code>
                <button id="btn-copy-stdio" type="button" class="primary">Copy command</button>
              </div>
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

  <script nonce="__CSP_NONCE__">
    (function () {
      "use strict";

      const HOST_LABEL = __HOST_LABEL_JS__;
      const SESSION_STORAGE_KEY = "bouncer-session";
      const REFRESH_INTERVAL_MS = 2000;
      const MINTED_URL_TTL_SECONDS = 60;
      const GRANT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
      const PROVIDER_NAME_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
      const VALID_POLICY_RULE_MODES = new Set(["readonly", "shadow", "live", "deny"]);
      /* BOUNCER-PURE-BEGIN: helpers without DOM access; tests/test_r4_ui.py extracts and runs this block under node. */
      const CONFIRM_GUARD_MS = 400;
      const TOOLS_PAGE_SIZE = 100;
      // Characters that are invisible or look like spaces. They are shown as a visible marker, never dropped.
      // Includes every Unicode default-ignorable code point, listed explicitly so that unassigned ones
      // (U+2065, U+FFF0-U+FFF8, most of U+E0000-U+E0FFF) are marked whatever the browser's Unicode version.
      const INVISIBLE_CHAR_RE = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000\u2800\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/gu;
      const INVISIBLE_MARKER_RE = /‹U\+[0-9A-F]{4,6}›/;

      function invisibleMarker(ch) {
        const hex = ch.codePointAt(0).toString(16).toUpperCase();
        return "‹U+" + (hex.length < 4 ? ("0000" + hex).slice(-4) : hex) + "›";
      }

      // Replace each invisible character by its marker; keep \t \n \r as a plain space unless multiline.
      // The cap is applied to the marked text and never cuts a marker in half.
      function markText(value, maxLen, multiline) {
        const limit = (typeof maxLen === "number" && maxLen > 0) ? maxLen : (multiline ? 4096 : 160);
        if (value === null || value === undefined) return "";
        const marked = String(value).replace(INVISIBLE_CHAR_RE, (ch) => {
          if (ch === "\t" || ch === "\n" || ch === "\r") return multiline ? ch : " ";
          return invisibleMarker(ch);
        });
        if (marked.length <= limit) return marked;
        let end = Math.max(1, limit - 1);
        const open = marked.lastIndexOf("‹", end - 1);
        if (open >= 0 && marked.indexOf("›", open) >= end) end = open;
        // Never cut a character above U+FFFF in half (that would leave a lone surrogate).
        const last = marked.charCodeAt(end - 1);
        if (end > 1 && last >= 0xD800 && last <= 0xDBFF) end -= 1;
        return marked.slice(0, Math.max(1, end)) + "…";
      }

      function hasInvisibleChars(value) {
        INVISIBLE_CHAR_RE.lastIndex = 0;
        const found = INVISIBLE_CHAR_RE.test(String(value === null || value === undefined ? "" : value));
        INVISIBLE_CHAR_RE.lastIndex = 0;
        return found;
      }

      // Text typed or edited by the owner: refuse invisible characters and leftover markers.
      function draftProblem(value) {
        const s = String(value === null || value === undefined ? "" : value).replace(/[\t\n\r]/g, " ");
        if (INVISIBLE_MARKER_RE.test(s)) {
          return "The text still contains a marker for an invisible character (like \u2039U+200B\u203A). Delete the marker before saving.";
        }
        const found = [];
        s.replace(INVISIBLE_CHAR_RE, (ch) => {
          if (found.length < 5) found.push(invisibleMarker(ch));
          return ch;
        });
        if (found.length > 0) {
          return "The text contains invisible characters (" + found.join(" ") + "). Delete them before saving.";
        }
        return null;
      }

      // Double-activation guard for two-step confirmations.
      // armedKey/key: what is armed and what was pressed; armedAt/now in ms.
      function confirmClickDecision(armedKey, key, armedAt, now, guardMs) {
        if (armedKey === null || armedKey === undefined || armedKey !== key) return "arm";
        const guard = (typeof guardMs === "number") ? guardMs : CONFIRM_GUARD_MS;
        if (!Number.isFinite(armedAt) || now - armedAt < guard) return "ignore";
        return "confirm";
      }

      // Is a section frozen so a re-render would not steal the owner's focus or selection?
      // info: { activeInside, activeTag, activeEditable, selectionText, selectionAnchorInside, selectionFocusInside }
      function sectionFreezeDecision(info) {
        if (!info) return false;
        if (info.activeInside) {
          const tag = String(info.activeTag || "").toLowerCase();
          if (info.activeEditable || tag === "input" || tag === "textarea" || tag === "select" || tag === "button") {
            return true;
          }
        }
        // A selection freezes the section only when it starts and ends inside it.
        // Select All, or a selection that merely reaches into the section, does not.
        if (info.selectionText && info.selectionAnchorInside && info.selectionFocusInside) return true;
        return false;
      }

      // What to do with a poll result. sameSnapshot: nothing changed in the rows.
      function renderDecision(opts) {
        if (opts.force) return "render";
        if (opts.sameSnapshot) return "countdowns";
        if (opts.frozen) return "defer";
        return "render";
      }

      // Number of rows that differ between what is shown and what the server reported.
      // Both arguments: arrays of [key, signature].
      function pendingChangeCount(shownRows, nextRows) {
        const shown = new Map();
        for (const r of (shownRows || [])) shown.set(String(r[0]), String(r[1]));
        const next = new Map();
        for (const r of (nextRows || [])) next.set(String(r[0]), String(r[1]));
        let n = 0;
        for (const [k, sig] of next) {
          if (!shown.has(k) || shown.get(k) !== sig) n += 1;
        }
        for (const k of shown.keys()) {
          if (!next.has(k)) n += 1;
        }
        return n;
      }

      function pausedStripText(count) {
        const n = Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
        if (n === 0) return "Paused: updates held while you are editing here.";
        return "Paused: " + n + (n === 1 ? " change" : " changes") + " pending. This list is not up to date.";
      }

      // Live-capable: the mode is live, or any rule has mode live, even one an earlier rule shadows.
      // Deliberately broad: no reasoning about which globs reach which tools.
      function grantIsLiveCapable(mode, rules) {
        if (String(mode || "").trim().toLowerCase() === "live") return true;
        return (Array.isArray(rules) ? rules : []).some((r) => r && String(r.mode || "").trim().toLowerCase() === "live");
      }

      // The grant fields the server uses to decide what a call may do, in a stable form for comparison.
      const GRANT_DECISION_FIELDS = ["mode", "allowed_tools", "allowed_providers", "policy_rules"];
      function grantDecisionView(g) {
        const src = (g && typeof g === "object") ? g : {};
        const list = (v) => (Array.isArray(v) ? v.map((x) => String(x)) : []);
        const providers = list(src.allowed_providers);
        return {
          mode: String(src.mode || "").trim().toLowerCase(),
          allowed_tools: list(src.allowed_tools),
          allowed_providers: providers.length > 0 ? providers : ["*"],
          policy_rules: (Array.isArray(src.policy_rules) ? src.policy_rules : []).map((r) => ({
            match: String(r && r.match !== undefined && r.match !== null ? r.match : ""),
            mode: String(r && r.mode ? r.mode : "").trim().toLowerCase(),
          })),
        };
      }

      // Does this change (a PATCH body applied to the stored grant) need the Live confirmation?
      // Yes when the result is live-capable and any decision field differs from what is stored
      // (rule order counts). A stored grant the page does not know counts as changed.
      function liveSaveNeedsConfirm(stored, patch) {
        if (!stored || typeof stored !== "object") return true;
        const p = (patch && typeof patch === "object") ? patch : {};
        const before = grantDecisionView(stored);
        const merged = Object.assign({}, stored);
        for (const k of GRANT_DECISION_FIELDS) {
          if (Object.prototype.hasOwnProperty.call(p, k)) merged[k] = p[k];
        }
        const after = grantDecisionView(merged);
        if (!grantIsLiveCapable(after.mode, after.policy_rules)) return false;
        return GRANT_DECISION_FIELDS.some((k) => JSON.stringify(before[k]) !== JSON.stringify(after[k]));
      }

      const RULES_LIVE_WARNING = "After this save the grant can run tools in LIVE mode: writes will hit real tools. Press Confirm Live save to apply it.";
      const CREATE_LIVE_NOTICE = "This grant can run tools in LIVE mode: writes will hit real tools. Press Confirm Live grant to create it.";

      // Text of the confirmation bar in a grant row (mode buttons, provider pills).
      function rowChangeConfirmLabel(patch) {
        return (patch && patch.mode === "live") ? "Confirm Live" : "Confirm change";
      }

      function rowChangeConfirmText(patch) {
        const p = patch || {};
        if (p.mode === "live") return "Switch to LIVE? Writes will hit real tools.";
        if (Object.prototype.hasOwnProperty.call(p, "mode")) {
          const label = p.mode === "readonly" ? "Read-only" : (p.mode === "shadow" ? "Shadow" : markText(p.mode, 32, false));
          return "Switch to " + label + "? Policy rules still let this grant run tools LIVE: writes will hit real tools.";
        }
        if (Object.prototype.hasOwnProperty.call(p, "allowed_providers")) {
          const list = Array.isArray(p.allowed_providers) ? p.allowed_providers : [];
          const scope = list.includes("*") ? "all providers" : list.map((x) => markText(x, 80, false)).join(", ");
          return "Change providers to " + scope + "? This grant can run tools LIVE: writes will hit real tools.";
        }
        return "Apply this change? This grant can run tools LIVE: writes will hit real tools.";
      }

      // Creating a grant: nothing is stored yet, so any live-capable grant asks.
      function newGrantNeedsLiveConfirm(mode, rules) {
        return grantIsLiveCapable(mode, rules);
      }

      // Sign-out reply: only clear the local token when the server no longer honours it.
      function signOutOutcome(status, networkError) {
        if (networkError) return "keep";
        if (typeof status === "number" && ((status >= 200 && status < 300) || status === 401)) return "clear";
        return "keep";
      }

      function pageSlice(total, shown, pageSize) {
        const size = pageSize > 0 ? pageSize : TOOLS_PAGE_SIZE;
        const count = Math.max(size, Number.isFinite(shown) ? shown : 0);
        const visible = Math.min(total, count);
        return { visible, remaining: total - visible, nextShown: Math.min(total, visible + size) };
      }

      function discoveryPrefix(toolTotal, needsSignIn) {
        if (toolTotal > 0) return "Tool discovery degraded (serving cached tools): ";
        if (needsSignIn) return "Tool discovery unavailable (needs sign-in): ";
        return "Tool discovery unavailable (no cached tools): ";
      }

      // Audit lines that summarise many calls ("decision": "summary"). Every field is untrusted.
      const SUMMARY_REASON_LABELS = {
        rate_limited: "rate limited",
        day_share_exceeded: "daily share exceeded",
        merged: "merged",
      };
      function formatSummaryEntry(e) {
        if (!e || typeof e !== "object" || e.decision !== "summary") return null;
        const rawCount = Number(e.count);
        const count = (Number.isFinite(rawCount) && rawCount >= 0) ? Math.min(Math.floor(rawCount), 1e12) : null;
        const kind = markText(e.summary_of === undefined || e.summary_of === null ? "" : e.summary_of, 40, false)
          .trim();
        const callWord = count === 1 ? "call" : "calls";
        const noun = kind ? (kind + " " + callWord) : callWord;
        const title = (count === null ? "Some" : String(count)) + " " + noun + " summarised";
        const reasonRaw = typeof e.reason === "string" ? e.reason : "";
        const reason = Object.prototype.hasOwnProperty.call(SUMMARY_REASON_LABELS, reasonRaw)
          ? SUMMARY_REASON_LABELS[reasonRaw]
          : markText(reasonRaw, 80, false);
        let tools = "";
        const rawTools = e.tools;
        let names = [];
        if (Array.isArray(rawTools)) names = rawTools.map((t) => (t && typeof t === "object" ? (t.name || t.tool || "") : t));
        else if (rawTools && typeof rawTools === "object") names = Object.keys(rawTools);
        else if (typeof rawTools === "string") names = [rawTools];
        names = names.map((n) => markText(n, 80, false)).filter(Boolean);
        if (names.length > 0) {
          tools = names.slice(0, 5).join(", ") + (names.length > 5 ? (" and " + (names.length - 5) + " more") : "");
        }
        const first = Number.isFinite(Number(e.first_ts)) && e.first_ts !== null ? Number(e.first_ts) : null;
        const last = Number.isFinite(Number(e.last_ts)) && e.last_ts !== null ? Number(e.last_ts) : null;
        return { title, reason, tools, firstTs: first, lastTs: last, count };
      }
      /* BOUNCER-PURE-END */
      const LIVE_CONFIRM_TTL_MS = 6000;

      const state = {
        sessionToken: null,
        signedIn: false,
        autoRefresh: false,
        sessionExpired: false,
        timer: null,
        inFlight: false,
        queuedRefresh: false,
        auditFilter: "all",
        auditGrantFilter: "",
        auditProviderFilter: "",
        auditToolFilter: "",
        auditFilteredEntries: null,
        auditFetchTimer: null,
        auditFetchSeq: 0,
        lastOverview: null,
        lastProvidersJson: null,
        lastGrantsJson: null,
        lastAuditJson: null,
        lastGrantDatalistJson: null,
        lastProviderDatalistJson: null,
        dirtyProviders: false,
        dirtyGrants: false,
        dirtyAudit: false,
        serverOffsetMs: 0,
        allowDynamicProviders: true,
        configPath: null,
        tokenStoreBackend: "memory",
        expandedAuditKeys: new Set(),
        expandedToolProviders: new Set(),
        expandedScopeProviders: new Set(),
        providerToolsCache: new Map(),
        providerToolsReqSeq: 0,
        armedRevokeId: null,
        armedRevokeTimer: null,
        armedRotateId: null,
        armedRotateTimer: null,
        armedLiveId: null,
        armedLivePatch: null,
        armedLiveBody: null,
        armedLiveTimer: null,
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
        editingPolicyRulesDraft: "",
        editingAllowlistError: null,
        mintedExpiresAtMs: 0,
        mintedCountdownTimer: null,
        shownGrantRows: [],
        shownProviderRows: [],
        shownAuditRows: [],
        armedRevokeAt: 0,
        armedRotateAt: 0,
        armedLiveAt: 0,
        armedRemoveAt: 0,
        armedRulesLiveKey: null,
        armedRulesLiveAt: 0,
        armedRulesLiveTimer: null,
        armedCreateLiveKey: null,
        armedCreateLiveAt: 0,
        armedCreateLiveTimer: null,
        toolsShown: new Map(),
        signOutWarning: null,
      };

      const $ = (id) => document.getElementById(id);

      function cleanText(value, maxLen) {
        return markText(value, (typeof maxLen === "number" && maxLen > 0) ? maxLen : 160, false);
      }

      function cleanMultilineText(value, maxLen) {
        return markText(value, (typeof maxLen === "number" && maxLen > 0) ? maxLen : 4096, true);
      }

      function shellQuote(value) {
        const cleaned = cleanText(value, 512);
        if (!cleaned) return "''";
        return "'" + cleaned.replace(/'/g, "'\\''") + "'";
      }

      function splitCliArgs(raw) {
        const s = cleanText(raw, 512);
        const tokens = [];
        let cur = "";
        let inToken = false;
        let quote = null;
        for (let i = 0; i < s.length; i += 1) {
          const ch = s[i];
          if (quote) {
            if (ch === quote) {
              quote = null;
            } else if (quote === '"' && ch === "\\" && i + 1 < s.length) {
              i += 1;
              cur += s[i];
            } else {
              cur += ch;
            }
            inToken = true;
          } else if (ch === "'" || ch === '"') {
            quote = ch;
            inToken = true;
          } else if (ch === "\\" && i + 1 < s.length) {
            i += 1;
            cur += s[i];
            inToken = true;
          } else if (/\s/.test(ch)) {
            if (inToken) {
              tokens.push(cur);
              cur = "";
              inToken = false;
            }
          } else {
            cur += ch;
            inToken = true;
          }
        }
        if (inToken) tokens.push(cur);
        return tokens;
      }

      async function copyTextToClipboard(text) {
        try {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            await navigator.clipboard.writeText(String(text));
            return true;
          }
        } catch (_err) {}
        return false;
      }

      function sectionHasFocusOrSelection(container) {
        if (!container) return false;
        const info = {
          activeInside: false,
          activeTag: "",
          activeEditable: false,
          selectionText: false,
          selectionAnchorInside: false,
          selectionFocusInside: false,
        };
        const active = document.activeElement;
        if (active && active !== document.body && active !== document.documentElement && container.contains(active)) {
          info.activeInside = true;
          info.activeTag = active.tagName || "";
          info.activeEditable = Boolean(active.isContentEditable);
        }
        try {
          const sel = window.getSelection ? window.getSelection() : null;
          if (sel && !sel.isCollapsed && sel.toString().length > 0) {
            info.selectionText = true;
            info.selectionAnchorInside = Boolean(sel.anchorNode && container.contains(sel.anchorNode));
            info.selectionFocusInside = Boolean(sel.focusNode && container.contains(sel.focusNode));
          }
        } catch (_err) {}
        return sectionFreezeDecision(info);
      }

      // A render that was held back because the owner is typing or selecting inside a section must say so.
      function setPausedStrip(kind, anchorNode, pendingCount) {
        const id = "paused-strip-" + kind;
        let strip = document.getElementById(id);
        if (pendingCount === null || pendingCount === undefined) {
          if (strip) strip.remove();
          return;
        }
        if (!anchorNode || !anchorNode.parentNode) return;
        if (!strip) {
          strip = el("div", { id, className: "paused-strip", role: "status" },
            el("span", { className: "paused-strip-text" }),
            el("button", {
              type: "button",
              className: "btn-xs",
              text: "Apply now",
              onclick: () => {
                try {
                  const sel = window.getSelection ? window.getSelection() : null;
                  if (sel && !sel.isCollapsed) sel.removeAllRanges();
                } catch (_err) {}
                refreshNow(true);
              },
            })
          );
          anchorNode.parentNode.insertBefore(strip, anchorNode);
        }
        const textNode = strip.querySelector(".paused-strip-text");
        const next = pausedStripText(pendingCount);
        if (textNode && textNode.textContent !== next) textNode.textContent = next;
      }

      function flushDeferredRenders() {
        if (!state.signedIn || state.sessionExpired) return;
        if (state.dirtyProviders || state.dirtyGrants || state.dirtyAudit) refreshNow(false);
      }

      function el(tag, attrs, ...children) {
        const node = document.createElement(tag);
        if (attrs) {
          for (const [k, v] of Object.entries(attrs)) {
            if (v === null || v === undefined || v === false) continue;
            if (k === "className") {
              node.className = String(v);
            } else if (k === "text") {
              node.textContent = String(v);
            } else if (k === "dataset" && typeof v === "object") {
              for (const [dk, dv] of Object.entries(v)) {
                node.dataset[dk] = String(dv);
              }
            } else if (k.startsWith("on") && typeof v === "function") {
              node.addEventListener(k.slice(2), v);
            } else {
              node.setAttribute(k, v === true ? "" : String(v));
            }
          }
        }
        for (const child of children) {
          if (child === null || child === undefined || child === false) continue;
          if (typeof child === "string" || typeof child === "number") {
            node.appendChild(document.createTextNode(String(child)));
          } else {
            node.appendChild(child);
          }
        }
        return node;
      }

      function announce(msg) {
        const node = $("live-announcer");
        if (!node) return;
        const safeMsg = cleanText(msg, 320);
        node.textContent = "";
        window.setTimeout(() => {
          node.textContent = safeMsg;
        }, 25);
      }

      function readStoredSessionToken() {
        try {
          const val = sessionStorage.getItem(SESSION_STORAGE_KEY);
          return (typeof val === "string" && val.trim()) ? val.trim() : null;
        } catch (_err) {
          return null;
        }
      }

      function saveSessionToken(token) {
        state.sessionToken = token;
        try {
          sessionStorage.setItem(SESSION_STORAGE_KEY, token);
        } catch (_err) {}
      }

      function clearSessionToken() {
        state.sessionToken = null;
        try {
          sessionStorage.removeItem(SESSION_STORAGE_KEY);
        } catch (_err) {}
      }

      function clearMintedBanner(reason) {
        if (state.mintedCountdownTimer) {
          window.clearInterval(state.mintedCountdownTimer);
          state.mintedCountdownTimer = null;
        }
        state.mintedExpiresAtMs = 0;
        const inp = $("minted-url-input");
        if (inp) inp.value = "";
        const cd = $("minted-countdown");
        if (cd) cd.textContent = "";
        const banner = $("minted-banner");
        if (banner) banner.hidden = true;
        if (reason === "expired") {
          announce("One-time grant URL cleared after 60 seconds.");
        }
      }

      function showMintedUrl(label, fullUrl, actionVerb) {
        clearMintedBanner();
        const safeLabel = cleanText(label, 80);
        const verb = actionVerb || "created";
        $("minted-title").textContent = "Grant " + safeLabel + " " + verb + " — copy this URL now (shown once)";
        $("minted-url-input").value = fullUrl;
        $("btn-copy-minted").textContent = "Copy URL";
        state.mintedExpiresAtMs = Date.now() + MINTED_URL_TTL_SECONDS * 1000;
        $("minted-countdown").textContent = "Auto-clears in " + MINTED_URL_TTL_SECONDS + "s";
        $("minted-banner").hidden = false;
        state.mintedCountdownTimer = window.setInterval(() => {
          const remSec = Math.ceil((state.mintedExpiresAtMs - Date.now()) / 1000);
          if (remSec <= 0) {
            clearMintedBanner("expired");
            return;
          }
          const cd = $("minted-countdown");
          if (cd) cd.textContent = "Auto-clears in " + remSec + "s";
        }, 1000);
        announce("Grant " + safeLabel + " " + verb + ". URL will auto-clear in 60 seconds.");
      }

      function tokenStoreLabel(backend) {
        const b = backend !== undefined ? backend : state.tokenStoreBackend;
        if (b === "keychain") return "macOS Keychain";
        if (b === "file") return "0600 file store";
        return "in-memory store";
      }

      function showAuthGate(opts) {
        const cfg = opts || {};
        clearSessionToken();
        state.signedIn = false;
        state.signOutWarning = null;
        state.sessionExpired = Boolean(cfg.expired);
        state.autoRefresh = false;
        syncAutoRefreshTimer();
        clearMintedBanner();
        if (state.auditFetchTimer) {
          window.clearTimeout(state.auditFetchTimer);
          state.auditFetchTimer = null;
        }
        if (state.armedLiveTimer) {
          window.clearTimeout(state.armedLiveTimer);
          state.armedLiveTimer = null;
        }
        state.armedLiveId = null;
        state.lastProvidersJson = null;
        state.lastGrantsJson = null;
        state.lastAuditJson = null;
        state.lastGrantDatalistJson = null;
        state.lastProviderDatalistJson = null;
        state.dirtyProviders = false;
        state.dirtyGrants = false;
        state.dirtyAudit = false;
        for (const kind of ["grants", "providers", "audit"]) setPausedStrip(kind, null, null);
        state.providerToolsCache.clear();
        const newGrantDlg = $("new-grant-dialog");
        if (newGrantDlg && newGrantDlg.open) newGrantDlg.close();
        const addProvDlg = $("add-provider-dialog");
        if (addProvDlg && addProvDlg.open) addProvDlg.close();

        $("dashboard-content").hidden = true;
        $("auth-gate").hidden = false;
        $("conn-error").hidden = true;

        const badge = $("auth-gate-badge");
        badge.className = "badge " + (cfg.badgeCls || (cfg.errorMessage ? "bad" : "info"));
        badge.textContent = cleanText(cfg.badgeLabel || "Session required", 60);

        $("auth-gate-heading").textContent = cleanText(cfg.heading || "Sign in to bouncer", 100);
        $("auth-gate-copy").textContent = cleanText(
          cfg.copy
            || "This admin dashboard uses an in-tab Bearer session token. Run this command in your terminal to open an authenticated session:",
          240
        );

        const errEl = $("auth-gate-error");
        if (cfg.errorMessage) {
          errEl.textContent = cleanText(cfg.errorMessage, 320);
          errEl.hidden = false;
        } else {
          errEl.textContent = "";
          errEl.hidden = true;
        }
      }

      function handleSessionExpired(why) {
        const evicted = why === "evicted";
        const msg = evicted
          ? "This session was replaced because more than 32 browser sessions were opened. Run 'bouncer ui' in your terminal to sign in again."
          : "Session expired — run 'bouncer ui' in your terminal to sign in again.";
        showAuthGate({
          expired: true,
          badgeCls: "bad",
          badgeLabel: evicted ? "Session replaced" : "Session expired",
          heading: evicted ? "Session replaced" : "Session expired",
          errorMessage: msg,
        });
        announce(msg);
      }

      async function apiFetch(path, options) {
        const token = state.sessionToken || readStoredSessionToken();
        if (!token) {
          handleSessionExpired();
          const errNoTok = new Error("Session expired — run 'bouncer ui' in your terminal to sign in again.");
          errNoTok.status = 401;
          errNoTok.sessionExpired = true;
          throw errNoTok;
        }
        state.sessionToken = token;
        const opts = Object.assign({}, options || {});
        const headers = new Headers(opts.headers || {});
        headers.set("Accept", "application/json");
        headers.set("Authorization", "Bearer " + token);
        if (opts.body !== undefined && !headers.has("Content-Type")) {
          headers.set("Content-Type", "application/json");
        }
        opts.headers = headers;
        opts.credentials = "omit";
        opts.cache = "no-store";
        const resp = await fetch(path, opts);
        let data = null;
        try {
          data = await resp.json();
        } catch (_err) {
          data = null;
        }
        if (resp.status === 401) {
          if (data && data.needs_auth === true) {
            const upErr = new Error(
              cleanText((data && data.error) ? data.error : "Upstream provider requires re-authentication.", 280)
            );
            upErr.status = 401;
            upErr.needsAuth = true;
            throw upErr;
          }
          if (data && data.reason === "session_evicted") {
            handleSessionExpired("evicted");
          } else {
            handleSessionExpired();
          }
          const err401 = new Error("Session expired — run 'bouncer ui' in your terminal to sign in again.");
          err401.status = 401;
          err401.sessionExpired = true;
          throw err401;
        }
        if (!resp.ok) {
          const rawMsg = (data && data.error) ? cleanText(data.error, 320) : ("HTTP " + resp.status);
          const msg = resp.status === 409 ? ("Conflict (409): " + rawMsg) : rawMsg;
          const err = new Error(msg);
          err.status = resp.status;
          throw err;
        }
        return data;
      }

      function formatDuration(seconds) {
        if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) {
          return "No expiry";
        }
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
      }

      function formatRelativeAgo(tsSeconds) {
        if (typeof tsSeconds !== "number" || !Number.isFinite(tsSeconds)) return "";
        const nowServer = (Date.now() + state.serverOffsetMs) / 1000;
        const diff = Math.max(0, Math.floor(nowServer - tsSeconds));
        if (diff < 5) return "just now";
        if (diff < 60) return diff + "s ago";
        if (diff < 3600) return Math.floor(diff / 60) + "m ago";
        if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
        return Math.floor(diff / 86400) + "d ago";
      }

      function formatClock(tsSeconds) {
        if (!Number.isFinite(tsSeconds)) return "—";
        const d = new Date(tsSeconds * 1000);
        return d.toLocaleTimeString([], {
          hour12: false,
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        });
      }

      function providerBadgeInfo(p) {
        const status = p && p.status ? p.status : "missing";
        switch (status) {
          case "healthy":
            return { cls: "ok", sym: "●", label: "Healthy" };
          case "expiring_soon":
            return { cls: "warn", sym: "▲", label: "Expiring soon" };
          case "expired":
            return { cls: "bad", sym: "✕", label: p.needs_auth ? "Needs sign-in" : "Expired" };
          case "revoked":
            return { cls: "bad", sym: "✕", label: "Revoked" };
          case "static":
            return { cls: "info", sym: "◆", label: "Static" };
          case "error":
            return { cls: "bad", sym: "!", label: "Error" };
          case "missing":
          default:
            return { cls: "bad", sym: "!", label: "Needs sign-in" };
        }
      }

      function decisionBadgeInfo(decision) {
        switch (decision) {
          case "allowed":
            return { cls: "ok", sym: "✓", label: "Allowed" };
          case "shadowed":
            return { cls: "warn", sym: "◈", label: "Shadowed" };
          case "denied":
            return { cls: "bad", sym: "✕", label: "Denied" };
          case "needs_auth":
            return { cls: "info", sym: "!", label: "Needs Auth" };
          case "error":
            return { cls: "bad", sym: "!", label: "Error" };
          case "summary":
            return { cls: "info", sym: "Σ", label: "Summary" };
          default:
            return { cls: "", sym: "•", label: String(decision || "unknown") };
        }
      }

      function modeLabel(mode) {
        if (mode === "readonly") return "Read-only";
        if (mode === "shadow") return "Shadow";
        if (mode === "live") return "Live";
        if (mode === "deny") return "Deny";
        return markText(String(mode || "—"), 32, false);
      }

      function modeBadgeClass(mode) {
        if (mode === "readonly") return "info";
        if (mode === "shadow") return "warn";
        if (mode === "live") return "live";
        if (mode === "deny") return "bad";
        return "";
      }

      function parsePolicyRulesText(rawText) {
        const lines = String(rawText || "").split(/\r?\n/);
        const rules = [];
        for (let i = 0; i < lines.length; i += 1) {
          const line = lines[i].trim();
          if (!line) continue;
          const eqIdx = line.lastIndexOf("=");
          if (eqIdx <= 0 || eqIdx === line.length - 1) {
            return {
              rules: null,
              error: "Line " + (i + 1) + ': expected "glob=mode" (e.g. linear__*=live).',
            };
          }
          const match = line.slice(0, eqIdx).trim();
          const mode = line.slice(eqIdx + 1).trim().toLowerCase();
          if (!match) {
            return {
              rules: null,
              error: "Line " + (i + 1) + ": pattern before '=' must not be empty.",
            };
          }
          if (!VALID_POLICY_RULE_MODES.has(mode)) {
            return {
              rules: null,
              error: "Line " + (i + 1) + ": mode must be readonly, shadow, live, or deny.",
            };
          }
          rules.push({ match, mode });
        }
        return { rules, error: null };
      }

      function formatPolicyRulesText(rules) {
        if (!Array.isArray(rules) || rules.length === 0) return "";
        return rules
          .filter((r) => r && r.match && r.mode)
          .map((r) => String(r.match) + "=" + String(r.mode))
          .join("\n");
      }

      function remainingSeconds(expiresAt, fallbackRemaining) {
        if (typeof expiresAt === "number" && Number.isFinite(expiresAt)) {
          const nowServer = (Date.now() + state.serverOffsetMs) / 1000;
          return Math.max(0, expiresAt - nowServer);
        }
        if (typeof fallbackRemaining === "number" && Number.isFinite(fallbackRemaining)) {
          return Math.max(0, fallbackRemaining);
        }
        return null;
      }

      function renderSummary(summary) {
        const s = summary || {};
        $("stat-allowed").textContent = String(s.allowed || 0);
        $("stat-shadowed").textContent = String(s.shadowed || 0);
        $("stat-denied").textContent = String(s.denied || 0);
        $("stat-needs-auth").textContent = String(s.needs_auth || 0);
      }

      function providerRefreshKey(p) {
        return String(p.provider || "") + "::" + String(p.owner || "");
      }

      function autoRefreshBadgeInfo(p) {
        if (p.transport === "stdio") {
          return { cls: "info", sym: "⌘", label: "Stdio" };
        }
        if (p.has_refresh_token && !p.needs_auth) {
          const countSuffix = (typeof p.refresh_count === "number" && p.refresh_count > 0)
            ? (" (" + p.refresh_count + "×)")
            : "";
          return { cls: "ok", sym: "↻", label: "Auto-refresh: ON" + countSuffix };
        }
        if (p.auth_mode === "static" || p.status === "static" || (p.expires_in_seconds == null && p.status === "healthy")) {
          return { cls: "info", sym: "◆", label: "Static" };
        }
        return { cls: p.needs_auth ? "bad" : "warn", sym: "!", label: "Manual re-login" };
      }

      function clearProviderFeedback(key) {
        const prev = state.providerFeedback.get(key);
        if (prev && prev.timer) {
          window.clearTimeout(prev.timer);
        }
        state.providerFeedback.delete(key);
      }

      function setProviderFeedback(key, kind, message, ttlMs) {
        clearProviderFeedback(key);
        const timer = window.setTimeout(() => {
          state.providerFeedback.delete(key);
          if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        }, ttlMs);
        state.providerFeedback.set(key, { kind, message: cleanText(message, 280), timer });
      }

      async function refreshProviderToken(p) {
        const key = providerRefreshKey(p);
        if (state.pendingRefreshProviders.has(key)) return;
        state.pendingRefreshProviders.add(key);
        clearProviderFeedback(key);
        if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        try {
          const payload = p.owner ? { owner: p.owner } : {};
          const res = await apiFetch(
            "/admin/providers/" + encodeURIComponent(p.provider) + "/refresh",
            {
              method: "POST",
              body: JSON.stringify(payload),
            }
          );
          const expText = formatDuration(res ? res.expires_in_seconds : null);
          const msg = "Refreshed " + cleanText(p.provider, 80) + " token — expires in " + expText;
          setProviderFeedback(key, "ok", msg, 8000);
          announce(msg);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            const msg = "Refresh failed: " + cleanText(err.message, 240);
            setProviderFeedback(key, "error", msg, 12000);
            announce("Failed to refresh " + cleanText(p.provider, 80) + " token: " + cleanText(err.message, 160));
          }
        } finally {
          state.pendingRefreshProviders.delete(key);
          if (state.signedIn && !state.sessionExpired) await refreshNow(true);
          if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        }
      }

      function formatConfigPath(rawPath) {
        if (!rawPath || typeof rawPath !== "string") return "";
        return cleanText(rawPath.replace(/^\/(?:Users|home)\/[^/]+\//, "~/"), 200);
      }

      function syncProviderHeaderMeta(data) {
        const allowDyn = !data || data.allow_dynamic_providers !== false;
        state.allowDynamicProviders = allowDyn;
        state.configPath = (data && typeof data.config_path === "string" && data.config_path.trim())
          ? data.config_path.trim()
          : null;
        if (data && typeof data.token_store_backend === "string" && data.token_store_backend.trim()) {
          state.tokenStoreBackend = data.token_store_backend.trim();
        }
        const verEl = $("gateway-version");
        if (verEl && data && typeof data.version === "string" && data.version.trim()) {
          verEl.textContent = "bouncer v" + cleanText(data.version.trim(), 32);
        }

        const addBtn = $("add-provider-btn");
        if (addBtn) addBtn.hidden = !allowDyn;

        const cfgBadge = $("config-path-badge");
        if (cfgBadge) {
          if (state.configPath) {
            const safeCfg = cleanText(state.configPath, 240);
            cfgBadge.textContent = formatConfigPath(state.configPath);
            cfgBadge.title = "Config file: " + safeCfg;
            cfgBadge.hidden = false;
          } else {
            cfgBadge.textContent = "";
            cfgBadge.removeAttribute("title");
            cfgBadge.hidden = true;
          }
        }
      }

      async function startProviderOAuth(p) {
        const key = providerRefreshKey(p);
        if (state.pendingOAuthProviders.has(key) || state.pendingRemoveProviders.has(p.provider)) return;
        state.pendingOAuthProviders.add(key);
        clearProviderFeedback(key);
        if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        try {
          const payload = p.owner ? { owner: p.owner } : {};
          const res = await apiFetch(
            "/admin/providers/" + encodeURIComponent(p.provider) + "/oauth/start",
            {
              method: "POST",
              body: JSON.stringify(payload),
            }
          );
          if (!res || typeof res.authorize_url !== "string" || !res.authorize_url) {
            throw new Error("Server did not return an OAuth authorize_url.");
          }
          announce("Redirecting to OAuth login for " + cleanText(p.provider, 80) + "…");
          window.location.assign(res.authorize_url);
        } catch (err) {
          state.pendingOAuthProviders.delete(key);
          if (!err || !err.sessionExpired) {
            const msg = "OAuth start failed: " + cleanText(err.message, 240);
            setProviderFeedback(key, "error", msg, 12000);
            announce("Failed to start OAuth for " + cleanText(p.provider, 80) + ": " + cleanText(err.message, 160));
          }
          if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        }
      }

      async function removeProvider(p) {
        const pname = String(p.provider || "");
        if (!pname || state.pendingRemoveProviders.has(pname)) return;
        const removeDecision = confirmClickDecision(state.armedRemoveProvider, pname, state.armedRemoveAt, Date.now(), CONFIRM_GUARD_MS);
        if (removeDecision === "ignore") return;
        if (removeDecision === "arm") {
          state.armedRemoveProvider = pname;
          state.armedRemoveAt = Date.now();
          if (state.armedRemoveTimer) window.clearTimeout(state.armedRemoveTimer);
          state.armedRemoveTimer = window.setTimeout(() => {
            state.armedRemoveProvider = null;
            if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
          }, 4000);
          if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
          focusArmedControl('button[data-action="remove-provider"]', "provider", pname);
          announce("Press Confirm remove again to remove provider " + cleanText(pname, 80) + ".");
          return;
        }
        if (state.armedRemoveTimer) {
          window.clearTimeout(state.armedRemoveTimer);
          state.armedRemoveTimer = null;
        }
        state.armedRemoveProvider = null;
        state.pendingRemoveProviders.add(pname);
        clearProviderFeedback(providerRefreshKey(p));
        if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        try {
          await apiFetch("/admin/providers/" + encodeURIComponent(pname), {
            method: "DELETE",
          });
          state.providerToolsCache.delete(providerRefreshKey(p));
          announce("Provider " + cleanText(pname, 80) + " removed.");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            const msg = "Remove failed: " + cleanText(err.message, 240);
            setProviderFeedback(providerRefreshKey(p), "error", msg, 12000);
            announce("Failed to remove provider " + cleanText(pname, 80) + ": " + cleanText(err.message, 160));
          }
        } finally {
          state.pendingRemoveProviders.delete(pname);
          if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
        }
      }

      function providerToolCounts(p) {
        const t = p && p.tools && typeof p.tools === "object" ? p.tools : {};
        const total = typeof p.tool_count === "number"
          ? p.tool_count
          : (typeof t.total === "number" ? t.total : 0);
        const readOnly = typeof p.read_count === "number"
          ? p.read_count
          : (typeof t.read_only === "number" ? t.read_only : 0);
        const write = typeof p.write_count === "number"
          ? p.write_count
          : (typeof t.write === "number" ? t.write : 0);
        return { total, read_only: readOnly, write };
      }

      function providerToolsSignature(p) {
        const counts = providerToolCounts(p);
        return [
          counts.total,
          p.status || "",
          p.discovery_error || "",
          p.last_refreshed_at || "",
        ].join("|");
      }

      function findToolsDrawerBody(key) {
        const nodes = document.querySelectorAll("[data-tools-key]");
        for (const node of nodes) {
          if (node.dataset.toolsKey === key) return node;
        }
        return null;
      }

      function buildToolsDrawerContent(p, sig) {
        const key = providerRefreshKey(p);
        const cached = state.providerToolsCache.get(key);
        const frag = document.createDocumentFragment();
        if (!cached || cached.signature !== sig) {
          frag.appendChild(el("div", { className: "count-note", text: "Loading tools…" }));
          return frag;
        }
        if (cached.loading) {
          frag.appendChild(el("div", { className: "count-note", text: "Loading tools…" }));
          return frag;
        }
        if (cached.error) {
          frag.appendChild(
            el("div", { className: "provider-notice error", role: "alert" },
              el("span", { text: "Failed to load tools: " + cleanText(cached.error, 200) + " " }),
              el("button", {
                type: "button",
                className: "btn-xs",
                text: "Retry",
                onclick: () => loadProviderTools(p, sig, true),
              })
            )
          );
          return frag;
        }
        const toolsList = Array.isArray(cached.tools) ? cached.tools : [];
        if (cached.discoveryError) {
          frag.appendChild(
            el("div", {
              className: "provider-notice warn",
              role: "alert",
              text: "Discovery note: " + cleanText(cached.discoveryError, 240),
            })
          );
        }
        if (toolsList.length === 0) {
          frag.appendChild(el("div", { className: "count-note", text: "No cached tools available." }));
          return frag;
        }
        const toolsPage = pageSlice(toolsList.length, state.toolsShown.get(key) || 0, TOOLS_PAGE_SIZE);
        const toolRows = toolsList.slice(0, toolsPage.visible).map((td) => {
          const isRead = Boolean(td && td.is_read_only);
          const clsReason = cleanText((td && (td.reason || td.classification_reason)) || "default:fail_closed", 160);
          const toolName = cleanText(td && td.name ? td.name : "", 160);
          return el("li", { className: "tool-detail-row" },
            el("div", { className: "tool-detail-main" },
              el("span", {
                className: "badge " + (isRead ? "ok" : "live"),
                text: isRead ? "read" : "write",
              }),
              el("code", { className: "tool-detail-name", text: toolName })
            ),
            el("span", { className: "tool-detail-reason", text: clsReason })
          );
        });
        frag.appendChild(el("ul", { className: "tools-detail-list", role: "list" }, ...toolRows));
        if (toolsPage.remaining > 0) {
          frag.appendChild(
            el("div", { className: "tools-more-row" },
              el("span", { className: "count-note", text: "Showing " + toolsPage.visible + " of " + toolsList.length + " tools. " }),
              el("button", {
                type: "button",
                className: "btn-xs",
                text: "Show " + Math.min(TOOLS_PAGE_SIZE, toolsPage.remaining) + " more",
                onclick: () => {
                  state.toolsShown.set(key, toolsPage.nextShown);
                  paintToolsDrawerBody(p, sig);
                },
              })
            )
          );
        }
        return frag;
      }

      function paintToolsDrawerBody(p, sig) {
        const key = providerRefreshKey(p);
        const bodyEl = findToolsDrawerBody(key);
        if (!bodyEl) return;
        const prevList = bodyEl.querySelector(".tools-detail-list");
        const prevScroll = prevList ? prevList.scrollTop : 0;
        bodyEl.replaceChildren(buildToolsDrawerContent(p, sig));
        if (prevScroll > 0) {
          const nextList = bodyEl.querySelector(".tools-detail-list");
          if (nextList) nextList.scrollTop = prevScroll;
        }
      }

      async function loadProviderTools(p, sig, forceFetch) {
        const key = providerRefreshKey(p);
        const existing = state.providerToolsCache.get(key);
        if (!forceFetch && existing && existing.signature === sig && (existing.loading || Array.isArray(existing.tools))) {
          paintToolsDrawerBody(p, sig);
          return;
        }
        const reqId = ++state.providerToolsReqSeq;
        state.providerToolsCache.set(key, {
          signature: sig,
          tools: null,
          toolCount: 0,
          discoveryError: null,
          loading: true,
          error: null,
          reqId,
        });
        paintToolsDrawerBody(p, sig);
        try {
          const ownerQs = (typeof p.owner === "string" && p.owner.trim())
            ? ("?owner=" + encodeURIComponent(p.owner.trim()))
            : "";
          const res = await apiFetch(
            "/admin/providers/" + encodeURIComponent(p.provider) + "/tools" + ownerQs
          );
          const cur = state.providerToolsCache.get(key);
          if (!cur || cur.reqId !== reqId) return;
          const tools = (res && Array.isArray(res.tools)) ? res.tools : [];
          state.providerToolsCache.set(key, {
            signature: sig,
            tools,
            toolCount: (res && typeof res.tool_count === "number") ? res.tool_count : tools.length,
            discoveryError: (res && res.discovery_error) ? String(res.discovery_error) : null,
            loading: false,
            error: null,
            reqId,
          });
          paintToolsDrawerBody(p, sig);
        } catch (err) {
          const cur = state.providerToolsCache.get(key);
          if (!cur || cur.reqId !== reqId) return;
          if (err && err.sessionExpired) return;
          state.providerToolsCache.set(key, {
            signature: sig,
            tools: null,
            toolCount: 0,
            discoveryError: null,
            loading: false,
            error: cleanText(err && err.message ? err.message : "Request failed", 200),
            reqId,
          });
          paintToolsDrawerBody(p, sig);
        }
      }

      function providersSnapshotJson(list) {
        return JSON.stringify({
          allowDyn: state.allowDynamicProviders,
          armedRemove: state.armedRemoveProvider,
          pendingRefresh: Array.from(state.pendingRefreshProviders).sort(),
          pendingOAuth: Array.from(state.pendingOAuthProviders).sort(),
          pendingRemove: Array.from(state.pendingRemoveProviders).sort(),
          feedback: Array.from(state.providerFeedback.entries())
            .sort((a, b) => a[0].localeCompare(b[0]))
            .map(([k, v]) => [k, v.kind, v.message]),
          providers: list.map(providerSnapshotRow),
        });
      }

      function providerSnapshotRow(p) {
        const counts = providerToolCounts(p);
        return {
          provider: p.provider || "",
          owner: p.owner || "",
          transport: p.transport || "http",
          mcp_url: p.mcp_url || "",
          command: p.command || "",
          auth_mode: p.auth_mode || "",
          configured_auth: p.configured_auth || "",
          status: p.status || "",
          needs_auth: Boolean(p.needs_auth),
          expires_at: p.expires_at === undefined ? null : p.expires_at,
          scope: p.scope || "",
          refresh_count: p.refresh_count || 0,
          has_refresh_token: Boolean(p.has_refresh_token),
          can_refresh: Boolean(p.can_refresh),
          last_refreshed_at: p.last_refreshed_at || null,
          reason: p.reason || "",
          save_pending: Boolean(p.save_pending),
          save_error: p.save_error || null,
          discovery_error: p.discovery_error || null,
          tool_count: counts.total,
          read_count: counts.read_only,
          write_count: counts.write,
        };
      }

      function providerRowSigs(list) {
        return list.map((p) => [providerRefreshKey(p), JSON.stringify(providerSnapshotRow(p))]);
      }

      function updateProviderCountdownsInPlace(list) {
        const nodes = document.querySelectorAll("[data-provider-expiry-key]");
        if (nodes.length === 0) return;
        const byKey = new Map();
        for (const p of list) {
          byKey.set(providerRefreshKey(p), p);
        }
        for (const node of nodes) {
          const p = byKey.get(node.dataset.providerExpiryKey);
          if (!p) continue;
          const rem = remainingSeconds(p.expires_at, p.expires_in_seconds);
          const next = rem === null ? "" : (rem > 0 ? (formatDuration(rem) + " left") : "Expired");
          if (next && node.textContent !== next && !sectionHasFocusOrSelection(node)) {
            node.textContent = next;
          }
        }
      }

      function renderProviders(providers, forceRender) {
        const container = $("providers-container");
        const list = Array.isArray(providers) ? providers : [];
        $("providers-count").textContent = list.length + (list.length === 1 ? " provider" : " providers");

        const snapshot = providersSnapshotJson(list);
        const sameProviders = snapshot === state.lastProvidersJson;
        const providersDecision = renderDecision({
          force: Boolean(forceRender),
          sameSnapshot: sameProviders,
          frozen: (!forceRender && !sameProviders) ? sectionHasFocusOrSelection(container) : false,
        });
        if (providersDecision === "countdowns") {
          updateProviderCountdownsInPlace(list);
          state.dirtyProviders = false;
          setPausedStrip("providers", container, null);
          return;
        }
        if (providersDecision === "defer") {
          state.dirtyProviders = true;
          setPausedStrip("providers", container, pendingChangeCount(state.shownProviderRows, providerRowSigs(list)));
          return;
        }

        // Preserve scrollTop of any currently open tools drawers before rebuilding
        const savedToolScrolls = new Map();
        for (const bodyNode of container.querySelectorAll("[data-tools-key]")) {
          const listEl = bodyNode.querySelector(".tools-detail-list");
          if (listEl && listEl.scrollTop > 0) {
            savedToolScrolls.set(bodyNode.dataset.toolsKey, listEl.scrollTop);
          }
        }

        state.lastProvidersJson = snapshot;
        state.shownProviderRows = providerRowSigs(list);
        state.dirtyProviders = false;
        setPausedStrip("providers", container, null);

        if (list.length === 0) {
          const emptyMsg = state.allowDynamicProviders
            ? "No upstream providers configured yet. Click + Add Provider to connect an MCP server."
            : "No upstream providers configured.";
          container.replaceChildren(el("div", { className: "card empty-state", text: emptyMsg }));
          return;
        }

        const ownerCountsByProvider = new Map();
        for (const item of list) {
          const pname = String(item.provider || "");
          ownerCountsByProvider.set(pname, (ownerCountsByProvider.get(pname) || 0) + 1);
        }

        const staleOpenDraws = [];
        const frag = document.createDocumentFragment();
        for (const p of list) {
          const info = providerBadgeInfo(p);
          const arInfo = autoRefreshBadgeInfo(p);
          const key = providerRefreshKey(p);
          const safeProvName = cleanText(p.provider || "", 80);
          const safeOwner = cleanText(p.owner || "", 80);
          const isRefreshing = state.pendingRefreshProviders.has(key);
          const isOAuthBusy = state.pendingOAuthProviders.has(key);
          const isRemoving = state.pendingRemoveProviders.has(p.provider);
          const isCardBusy = isRefreshing || isOAuthBusy || isRemoving;
          const isRemoveArmed = state.armedRemoveProvider === p.provider;
          const feedback = state.providerFeedback.get(key);
          const tools = providerToolCounts(p);
          const toolsChipText = tools.total > 0
            ? (tools.total + " tools · " + tools.read_only + "R / " + tools.write + "W")
            : "Pending discovery";

          const rem = remainingSeconds(p.expires_at, p.expires_in_seconds);
          let expiryChipText = null;
          if (p.transport !== "stdio" && p.status !== "missing" && p.status !== "revoked") {
            if (rem !== null) {
              expiryChipText = rem > 0 ? (formatDuration(rem) + " left") : "Expired";
            }
          }

          const multiOwner = (ownerCountsByProvider.get(String(p.provider || "")) || 0) > 1;
          const showOwner = Boolean(safeOwner && (multiOwner || safeOwner !== "local"));
          const headingText = showOwner ? (safeProvName + " (" + safeOwner + ")") : safeProvName;

          const isStdio = p.transport === "stdio";
          const endpointText = isStdio
            ? ("stdio: " + cleanText(p.command || "subprocess", 160))
            : cleanText(p.mcp_url || "—", 240);

          const arTitle = (typeof p.last_refreshed_at === "number" && Number.isFinite(p.last_refreshed_at))
            ? ("Last refreshed at " + formatClock(p.last_refreshed_at))
            : null;

          // Left cluster: status dot + provider name + optional stdio badge + truncated URL/command
          const leftChildren = [
            el("span", { className: "provider-dot", dataset: { kind: info.cls }, "aria-hidden": "true" }),
            el("h3", {
              className: "provider-name",
              title: safeOwner ? ("Owner: " + safeOwner) : null,
              text: headingText,
            }),
          ];
          if (isStdio) {
            leftChildren.push(el("span", { className: "badge info", text: "stdio" }));
          }
          leftChildren.push(
            el("span", { className: "provider-url", title: endpointText, text: endpointText })
          );

          // Middle cluster: status badge (+ save pending), expiry, auto-refresh/static/stdio, tool count
          const midChildren = [
            el("span", { className: "badge " + info.cls },
              el("span", { "aria-hidden": "true", text: info.sym }),
              info.label
            ),
          ];
          if (p.save_pending) {
            midChildren.push(
              el("span", { className: "badge warn" },
                el("span", { "aria-hidden": "true", text: "▲" }),
                "Save pending"
              )
            );
          }
          if (expiryChipText) {
            midChildren.push(
              el("span", {
                className: "meta-chip",
                dataset: { providerExpiryKey: key },
                text: expiryChipText,
              })
            );
          }
          midChildren.push(
            el("span", { className: "badge " + arInfo.cls, title: arTitle },
              el("span", { "aria-hidden": "true", text: arInfo.sym }),
              arInfo.label
            )
          );
          midChildren.push(el("span", { className: "meta-chip", text: toolsChipText }));

          // Right cluster: compact inline action buttons
          const actionButtons = [];
          if (!isStdio && (p.can_refresh || p.has_refresh_token)) {
            actionButtons.push(
              el("button", {
                type: "button",
                className: "btn-xs",
                disabled: isCardBusy || !p.can_refresh,
                "aria-label": "Refresh " + safeProvName + " token now",
                text: isRefreshing ? "Refreshing…" : "Refresh",
                onclick: () => refreshProviderToken(p),
              })
            );
          }

          const isOAuthProvider = !isStdio && (
            p.auth_mode === "oauth" || (p.auth_mode === "missing" && p.configured_auth === "oauth")
          );
          const isStaticTokenProvider = !isStdio && !isOAuthProvider && (
            p.auth_mode === "static"
            || p.configured_auth === "static"
            || p.configured_auth === "token"
            || p.status === "static"
          );

          if (isOAuthProvider) {
            const needsConnect = Boolean(p.needs_auth || p.status === "missing" || p.status === "revoked");
            actionButtons.push(
              el("button", {
                type: "button",
                className: needsConnect ? "btn-xs primary" : "btn-xs",
                disabled: isCardBusy,
                "aria-label": (needsConnect ? "Connect " : "Reconnect ") + safeProvName + " via OAuth",
                text: isOAuthBusy ? "Connecting…" : (needsConnect ? "Connect" : "Reconnect"),
                onclick: () => startProviderOAuth(p),
              })
            );
          }

          if (isStaticTokenProvider) {
            const setCmd = "bouncer auth set " + shellQuote(p.provider || "") + " --from-clipboard --clear-clipboard";
            const needsTok = Boolean(p.needs_auth || p.status === "missing" || p.status === "revoked" || p.status === "expired");
            actionButtons.push(
              el("button", {
                type: "button",
                className: needsTok ? "btn-xs primary" : "btn-xs",
                title: setCmd,
                "aria-label": "Copy CLI command to set token for " + safeProvName,
                text: "Copy CLI command",
                onclick: async () => {
                  const ok = await copyTextToClipboard(setCmd);
                  if (ok) {
                    setProviderFeedback(key, "ok", "Copied: " + setCmd, 6000);
                    announce("Copied CLI command to set token for " + safeProvName + ".");
                  } else {
                    setProviderFeedback(key, "info", "Run in Terminal: " + setCmd, 10000);
                    announce("Run in Terminal: " + setCmd);
                  }
                  if (state.lastOverview) renderProviders(state.lastOverview.providers, true);
                },
              })
            );
          }

          if (state.allowDynamicProviders) {
            actionButtons.push(
              el("button", {
                type: "button",
                className: "btn-xs btn-danger-ghost",
                disabled: isCardBusy,
                dataset: { armed: isRemoveArmed ? "true" : "false", action: "remove-provider", provider: String(p.provider || "") },
                "aria-label": isRemoveArmed
                  ? ("Confirm remove provider " + safeProvName)
                  : ("Remove provider " + safeProvName),
                text: isRemoving ? "Removing…" : (isRemoveArmed ? "Confirm?" : "Remove"),
                onclick: () => removeProvider(p),
              })
            );
          }

          const mainRow = el("div", { className: "provider-row-main" },
            el("div", { className: "provider-left" }, ...leftChildren),
            el("div", { className: "provider-mid" }, ...midChildren),
            actionButtons.length > 0 ? el("div", { className: "provider-actions" }, ...actionButtons) : null
          );

          // Secondary strip: collapsible scopes + lazy tools drawer + warnings (only when present)
          const secondaryChildren = [];
          const drawersChildren = [];

          const rawScope = p.scope ? cleanText(p.scope, 1024).trim() : "";
          const scopeTokens = rawScope ? rawScope.split(/[\s,]+/).filter(Boolean) : [];
          if (scopeTokens.length > 0) {
            if (scopeTokens.length <= 2 && rawScope.length <= 36) {
              drawersChildren.push(
                el("span", { className: "scope-inline" },
                  "Scope:",
                  el("code", { text: scopeTokens.join(" ") })
                )
              );
            } else {
              const scopeDet = el("details", { className: "scopes-details" },
                el("summary", { text: "Scopes (" + scopeTokens.length + ")" }),
                el("ul", { className: "scopes-list", role: "list" },
                  ...scopeTokens.map((sc) => el("li", { className: "tag", text: cleanText(sc, 120) }))
                )
              );
              if (state.expandedScopeProviders.has(key)) {
                scopeDet.open = true;
              }
              scopeDet.addEventListener("toggle", () => {
                if (scopeDet.open) state.expandedScopeProviders.add(key);
                else state.expandedScopeProviders.delete(key);
              });
              drawersChildren.push(scopeDet);
            }
          }

          if (tools.total > 0) {
            const sig = providerToolsSignature(p);
            const isOpen = state.expandedToolProviders.has(key);
            const drawerBody = el("div", { dataset: { toolsKey: key } });
            if (isOpen) {
              drawerBody.appendChild(buildToolsDrawerContent(p, sig));
              const cached = state.providerToolsCache.get(key);
              if (!cached || cached.signature !== sig) {
                staleOpenDraws.push({ p, sig });
              }
            } else {
              drawerBody.appendChild(el("div", { className: "count-note", text: "Open to load cached tools." }));
            }
            const toolsSummary = "Tools (" + tools.total + " · " + tools.read_only + "R / " + tools.write + "W)";
            const toolDet = el("details", { className: "tools-details" },
              el("summary", { text: toolsSummary }),
              drawerBody
            );
            if (isOpen) {
              toolDet.open = true;
            }
            toolDet.addEventListener("toggle", () => {
              if (toolDet.open) {
                state.expandedToolProviders.add(key);
                loadProviderTools(p, sig, false);
              } else {
                state.expandedToolProviders.delete(key);
              }
            });
            drawersChildren.push(toolDet);
          }

          if (drawersChildren.length > 0) {
            secondaryChildren.push(el("div", { className: "provider-drawers" }, ...drawersChildren));
          }

          if (p.save_pending) {
            const saveDetail = p.save_error ? (": " + cleanText(p.save_error, 240)) : "";
            secondaryChildren.push(
              el("div", {
                className: "provider-notice warn",
                role: "alert",
                text: "Tokens active in memory — pending save to store (" + tokenStoreLabel() + ")" + saveDetail,
              })
            );
          }
          if (p.discovery_error) {
            const discPrefix = discoveryPrefix(
              tools.total,
              Boolean(p.needs_auth || p.status === "missing" || p.status === "revoked")
            );
            secondaryChildren.push(
              el("div", {
                className: "provider-notice warn",
                role: "alert",
                text: discPrefix + cleanText(p.discovery_error, 280),
              })
            );
          }
          if (feedback) {
            secondaryChildren.push(
              el("div", {
                className: "provider-notice " + feedback.kind,
                role: feedback.kind === "error" ? "alert" : "status",
                text: cleanText(feedback.message, 280),
              })
            );
          }
          if (p.reason) {
            secondaryChildren.push(
              el("div", {
                className: "provider-notice" + (p.status === "error" || p.status === "revoked" ? " error" : ""),
                text: cleanText(p.reason, 280),
              })
            );
          }

          const cardChildren = [mainRow];
          if (secondaryChildren.length > 0) {
            cardChildren.push(el("div", { className: "provider-secondary" }, ...secondaryChildren));
          }

          frag.appendChild(el("article", { className: "card provider-row" }, ...cardChildren));
        }
        // A focused <summary> no longer freezes the section; put focus back on it after the rebuild.
        let summaryRow = -1;
        let summaryIdx = -1;
        const activeNode = document.activeElement;
        if (activeNode && activeNode.tagName === "SUMMARY" && container.contains(activeNode)) {
          const rowNode = activeNode.closest(".provider-row");
          if (rowNode) {
            summaryRow = Array.prototype.indexOf.call(container.children, rowNode);
            summaryIdx = Array.prototype.indexOf.call(rowNode.querySelectorAll("summary"), activeNode);
          }
        }
        container.replaceChildren(frag);
        if (summaryRow >= 0 && summaryIdx >= 0 && container.children[summaryRow]) {
          const sums = container.children[summaryRow].querySelectorAll("summary");
          if (sums[summaryIdx]) sums[summaryIdx].focus();
        }

        // Restore scroll positions of open tools drawers
        for (const [key, scrollTop] of savedToolScrolls.entries()) {
          const bodyNode = findToolsDrawerBody(key);
          const listEl = bodyNode ? bodyNode.querySelector(".tools-detail-list") : null;
          if (listEl) listEl.scrollTop = scrollTop;
        }
        // Trigger lazy fetch for any open drawers whose cached signature is stale/missing
        for (const item of staleOpenDraws) {
          loadProviderTools(item.p, item.sig, false);
        }
      }

      function registeredProviderNames() {
        const provs = (state.lastOverview && Array.isArray(state.lastOverview.providers))
          ? state.lastOverview.providers
          : [];
        const seen = new Set();
        const names = [];
        for (const p of provs) {
          const pname = p && typeof p.provider === "string" ? p.provider : "";
          if (pname && !seen.has(pname)) {
            seen.add(pname);
            names.push(pname);
          }
        }
        return names;
      }

      function grantDisplayName(g) {
        return cleanText((g && g.name) ? g.name : (g && g.grant_id ? g.grant_id : ""), 80);
      }

      // After arming, the confirmation control replaces the button that was pressed; keep keyboard focus on it.
      function focusArmedControl(selector, datasetKey, id) {
        for (const node of document.querySelectorAll(selector)) {
          if (node.dataset[datasetKey] === String(id)) {
            node.focus();
            return true;
          }
        }
        return false;
      }

      function clearArmedLive() {
        if (state.armedLiveTimer) {
          window.clearTimeout(state.armedLiveTimer);
          state.armedLiveTimer = null;
        }
        state.armedLiveId = null;
        state.armedLivePatch = null;
        state.armedLiveBody = null;
      }

      // The newest copy of a grant the page has (a frozen section may still show an older one).
      function latestGrant(g) {
        const id = g && g.grant_id;
        const list = (state.lastOverview && Array.isArray(state.lastOverview.grants)) ? state.lastOverview.grants : [];
        return list.find((x) => x && x.grant_id === id) || g;
      }

      // The armed row change, as "<grant id>|<exact PATCH body>": a Confirm button only confirms the body it shows.
      function armedRowKey() {
        return state.armedLiveId ? (state.armedLiveId + "|" + state.armedLiveBody) : null;
      }

      // Mode buttons and provider pills: one PATCH body, sent at once or only after Confirm.
      function requestGrantRowChange(g, patch) {
        if (liveSaveNeedsConfirm(latestGrant(g), patch)) {
          armLiveConfirmation(g, patch);
          return;
        }
        sendGrantRowChange(g.grant_id, patch);
      }

      function sendGrantRowChange(grantId, patch) {
        if (Object.prototype.hasOwnProperty.call(patch, "mode")) {
          switchGrantMode(grantId, patch.mode);
        } else if (Object.prototype.hasOwnProperty.call(patch, "allowed_providers")) {
          updateGrantProviders(grantId, patch.allowed_providers);
        }
      }

      function confirmArmedRowChange(grantId, shownBody) {
        const d = confirmClickDecision(armedRowKey(), grantId + "|" + shownBody, state.armedLiveAt, Date.now(), CONFIRM_GUARD_MS);
        if (d === "ignore") return;
        if (d === "arm") {
          // What is shown is not what is armed (it changed since this was drawn): show the armed change, send nothing.
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          return;
        }
        sendGrantRowChange(grantId, state.armedLivePatch);
      }

      function armLiveConfirmation(g, patch) {
        const grantId = g.grant_id;
        const armedPatch = (patch && typeof patch === "object") ? patch : { mode: "live" };
        clearArmedLive();
        state.armedLiveId = grantId;
        state.armedLivePatch = armedPatch;
        state.armedLiveBody = JSON.stringify(armedPatch);
        state.armedLiveAt = Date.now();
        state.armedLiveTimer = window.setTimeout(() => {
          state.armedLiveTimer = null;
          clearArmedLive();
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }, LIVE_CONFIRM_TTL_MS);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        focusArmedControl(".confirm-live-btn", "grantId", grantId);
        announce(rowChangeConfirmText(armedPatch) + " Grant " + grantDisplayName(g) + ". Press " + rowChangeConfirmLabel(armedPatch) + " or Cancel.");
      }

      async function switchGrantMode(grantId, newMode) {
        if (state.armedLiveId === grantId) {
          clearArmedLive();
        }
        state.pendingGrantIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {
            method: "PATCH",
            body: JSON.stringify({ mode: newMode }),
          });
          announce("Grant " + cleanText(grantId, 80) + " switched to " + modeLabel(newMode) + " mode.");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            announce("Failed to update grant mode: " + cleanText(err.message, 200));
            showConnectionError(err.message);
          }
        } finally {
          state.pendingGrantIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }
      }

      function providersPayload(nextProviders) {
        return Array.isArray(nextProviders) && nextProviders.length > 0 ? nextProviders.slice() : ["*"];
      }

      async function updateGrantProviders(grantId, nextProviders) {
        if (state.pendingGrantIds.has(grantId)) return;
        if (state.armedLiveId === grantId) clearArmedLive();
        const payloadProviders = providersPayload(nextProviders);
        state.pendingGrantIds.add(grantId);
        state.pendingGrantProviders.set(grantId, payloadProviders);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {
            method: "PATCH",
            body: JSON.stringify({ allowed_providers: payloadProviders }),
          });
          const scopeText = payloadProviders.includes("*")
            ? "all providers"
            : payloadProviders.join(", ");
          announce("Grant " + grantId + " scoped to " + scopeText + ".");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            announce("Failed to update grant providers: " + err.message);
            showConnectionError(err.message);
          }
        } finally {
          state.pendingGrantIds.delete(grantId);
          state.pendingGrantProviders.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }
      }

      // An edit after arming disarms: the button goes back to Save and the next click is a new first click.
      function disarmRulesLive(grantId) {
        if (!state.armedRulesLiveKey || !state.armedRulesLiveKey.startsWith(grantId + "|")) return false;
        if (state.armedRulesLiveTimer) {
          window.clearTimeout(state.armedRulesLiveTimer);
          state.armedRulesLiveTimer = null;
        }
        state.armedRulesLiveKey = null;
        if (state.editingAllowlistError === RULES_LIVE_WARNING) state.editingAllowlistError = null;
        return true;
      }

      async function saveGrantAllowlistAndRules(grantId, rawTools, rawPolicyRules) {
        if (state.pendingGrantIds.has(grantId)) return;
        const parsedTools = String(rawTools || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (parsedTools.length === 0) {
          state.editingAllowlistError = "Enter at least one tool pattern (e.g. *, linear__list_*, *__get_*).";
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          return;
        }
        const parsedRules = parsePolicyRulesText(rawPolicyRules);
        if (parsedRules.error) {
          state.editingAllowlistError = "Policy rules: " + parsedRules.error;
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          return;
        }
        const draftIssue = draftProblem(rawTools) || draftProblem(rawPolicyRules);
        if (draftIssue) {
          state.editingAllowlistError = draftIssue;
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          return;
        }
        const grantNow = (state.lastOverview && Array.isArray(state.lastOverview.grants))
          ? state.lastOverview.grants.find((x) => x && x.grant_id === grantId)
          : null;
        // The body is built once: the armed key is this exact body, so a confirming click sends what was armed.
        const patchBody = { allowed_tools: parsedTools, policy_rules: parsedRules.rules };
        const bodyText = JSON.stringify(patchBody);
        if (liveSaveNeedsConfirm(grantNow, patchBody)) {
          const liveKey = grantId + "|" + bodyText;
          const liveDecision = confirmClickDecision(state.armedRulesLiveKey, liveKey, state.armedRulesLiveAt, Date.now(), CONFIRM_GUARD_MS);
          if (liveDecision === "ignore") return;
          if (liveDecision === "arm") {
            state.armedRulesLiveKey = liveKey;
            state.armedRulesLiveAt = Date.now();
            if (state.armedRulesLiveTimer) window.clearTimeout(state.armedRulesLiveTimer);
            state.armedRulesLiveTimer = window.setTimeout(() => {
              state.armedRulesLiveKey = null;
              state.armedRulesLiveTimer = null;
              state.editingAllowlistError = null;
              if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
            }, LIVE_CONFIRM_TTL_MS);
            state.editingAllowlistError = RULES_LIVE_WARNING;
            if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
            focusArmedControl("button.confirm-live-save", "grantId", grantId);
            announce("These rules make grant " + grantDisplayName(grantNow) + " able to run LIVE. Press Confirm Live save to apply.");
            return;
          }
        }
        if (state.armedRulesLiveTimer) {
          window.clearTimeout(state.armedRulesLiveTimer);
          state.armedRulesLiveTimer = null;
        }
        state.armedRulesLiveKey = null;
        state.editingAllowlistError = null;
        state.pendingGrantIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {
            method: "PATCH",
            body: bodyText,
          });
          state.editingAllowlistId = null;
          state.editingAllowlistDraft = "";
          state.editingPolicyRulesDraft = "";
          state.editingAllowlistError = null;
          announce("Updated allowlist and policy rules for grant " + grantId + ".");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            state.editingAllowlistError = "Update failed: " + cleanText(err.message, 240);
            announce("Failed to update grant policy: " + cleanText(err.message, 200));
          }
        } finally {
          state.pendingGrantIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }
      }

      async function rotateGrant(g) {
        const grantId = g.grant_id;
        if (state.pendingGrantIds.has(grantId)) return;
        const rotateDecision = confirmClickDecision(state.armedRotateId, grantId, state.armedRotateAt, Date.now(), CONFIRM_GUARD_MS);
        if (rotateDecision === "ignore") return;
        if (rotateDecision === "arm") {
          state.armedRotateId = grantId;
          state.armedRotateAt = Date.now();
          if (state.armedRotateTimer) window.clearTimeout(state.armedRotateTimer);
          state.armedRotateTimer = window.setTimeout(() => {
            state.armedRotateId = null;
            if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          }, 4000);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          focusArmedControl('button[data-action="rotate"]', "grantId", grantId);
          announce("Press Confirm rotate again to rotate grant " + grantDisplayName(g) + ".");
          return;
        }
        if (state.armedRotateTimer) {
          window.clearTimeout(state.armedRotateTimer);
          state.armedRotateTimer = null;
        }
        state.armedRotateId = null;
        state.pendingGrantIds.add(grantId);
        state.pendingRotateIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {
          const rotated = await apiFetch("/admin/grants/" + encodeURIComponent(grantId) + "/rotate", {
            method: "POST",
            body: JSON.stringify({}),
          });
          const fullUrl = window.location.origin + "/mcp/" + rotated.token;
          showMintedUrl(grantDisplayName(rotated), fullUrl, "rotated");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            announce("Failed to rotate grant: " + err.message);
            showConnectionError(err.message);
          }
        } finally {
          state.pendingGrantIds.delete(grantId);
          state.pendingRotateIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }
      }

      async function revokeGrant(grantId) {
        const revokeDecision = confirmClickDecision(state.armedRevokeId, grantId, state.armedRevokeAt, Date.now(), CONFIRM_GUARD_MS);
        if (revokeDecision === "ignore") return;
        if (revokeDecision === "arm") {
          state.armedRevokeId = grantId;
          state.armedRevokeAt = Date.now();
          if (state.armedRevokeTimer) window.clearTimeout(state.armedRevokeTimer);
          state.armedRevokeTimer = window.setTimeout(() => {
            state.armedRevokeId = null;
            if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          }, 4000);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
          focusArmedControl('button[data-action="revoke"]', "grantId", grantId);
          announce("Press Confirm revoke again to revoke grant " + grantId + ".");
          return;
        }
        if (state.armedRevokeTimer) {
          window.clearTimeout(state.armedRevokeTimer);
          state.armedRevokeTimer = null;
        }
        state.armedRevokeId = null;
        state.pendingGrantIds.add(grantId);
        if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        try {
          await apiFetch("/admin/grants/" + encodeURIComponent(grantId), {
            method: "DELETE",
          });
          if (state.editingAllowlistId === grantId) {
            state.editingAllowlistId = null;
            state.editingAllowlistDraft = "";
            state.editingPolicyRulesDraft = "";
            state.editingAllowlistError = null;
          }
          announce("Grant " + grantId + " revoked.");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            announce("Failed to revoke grant: " + err.message);
            showConnectionError(err.message);
          }
        } finally {
          state.pendingGrantIds.delete(grantId);
          if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
        }
      }

      function grantsSnapshotJson(list) {
        return JSON.stringify({
          regProviders: registeredProviderNames(),
          armedRevokeId: state.armedRevokeId,
          armedRotateId: state.armedRotateId,
          armedLiveId: state.armedLiveId,
          armedLiveBody: state.armedLiveBody,
          armedRulesLive: state.armedRulesLiveKey,
          editingAllowlistId: state.editingAllowlistId,
          editingAllowlistError: state.editingAllowlistError,
          pendingGrantIds: Array.from(state.pendingGrantIds).sort(),
          pendingRotateIds: Array.from(state.pendingRotateIds).sort(),
          pendingGrantProviders: Array.from(state.pendingGrantProviders.entries()).sort((a, b) => a[0].localeCompare(b[0])),
          grants: list.map(grantSnapshotRow),
        });
      }

      function grantSnapshotRow(g) {
        return {
          grant_id: g.grant_id || "",
          name: g.name || null,
          persistent: Boolean(g.persistent),
          owner: g.owner || "",
          workflow: g.workflow || "",
          lane: g.lane || "",
          run_id: g.run_id || "",
          mode: g.mode || "",
          effective_mode: g.effective_mode || g.mode || "",
          policy_warnings: Array.isArray(g.policy_warnings) ? g.policy_warnings : [],
          allowed_tools: Array.isArray(g.allowed_tools) ? g.allowed_tools : [],
          allowed_providers: Array.isArray(g.allowed_providers) ? g.allowed_providers : [],
          policy_rules: Array.isArray(g.policy_rules) ? g.policy_rules : [],
          expires_at: g.expires_at === undefined ? null : g.expires_at,
          revoked: Boolean(g.revoked),
          last_seen_at: g.last_seen_at || null,
          last_seen_client: g.last_seen_client || null,
          mcp_url_masked: g.mcp_url_masked || "",
        };
      }

      function grantRowSigs(list) {
        return list.map((g) => [String(g.grant_id || ""), JSON.stringify(grantSnapshotRow(g))]);
      }

      function updateGrantCountdownsInPlace(list) {
        const nodes = document.querySelectorAll("[data-grant-expiry-id]");
        if (nodes.length === 0) return;
        const byId = new Map();
        for (const g of list) {
          byId.set(String(g.grant_id || ""), g);
        }
        for (const node of nodes) {
          const g = byId.get(node.dataset.grantExpiryId);
          if (!g) continue;
          const hasNoExpiry = g.expires_at === null || g.expires_at === undefined;
          const next = g.revoked
            ? "Revoked"
            : (hasNoExpiry ? "Never" : formatDuration(remainingSeconds(g.expires_at, g.expires_in_seconds)));
          if (node.textContent !== next && !sectionHasFocusOrSelection(node)) {
            node.textContent = next;
          }
        }
      }

      function renderGrants(grants, forceRender) {
        const container = $("grants-container");
        const list = Array.isArray(grants) ? grants : [];
        const activeCount = list.filter((g) => {
          if (g.revoked) return false;
          const r = remainingSeconds(g.expires_at, g.expires_in_seconds);
          return r === null || r > 0;
        }).length;
        $("grants-count").textContent = activeCount + " active · " + list.length + " total";

        const snapshot = grantsSnapshotJson(list);
        const sameGrants = snapshot === state.lastGrantsJson;
        const grantsDecision = renderDecision({
          force: Boolean(forceRender),
          sameSnapshot: sameGrants,
          frozen: (!forceRender && !sameGrants) ? sectionHasFocusOrSelection(container) : false,
        });
        if (grantsDecision === "countdowns") {
          updateGrantCountdownsInPlace(list);
          state.dirtyGrants = false;
          setPausedStrip("grants", container, null);
          return;
        }
        if (grantsDecision === "defer") {
          state.dirtyGrants = true;
          setPausedStrip("grants", container, pendingChangeCount(state.shownGrantRows, grantRowSigs(list)));
          return;
        }

        state.lastGrantsJson = snapshot;
        state.shownGrantRows = grantRowSigs(list);
        state.dirtyGrants = false;
        setPausedStrip("grants", container, null);

        if (list.length === 0) {
          container.replaceChildren(el("div", { className: "card empty-state", text: "No grants minted yet. Use + New Grant to issue one." }));
          return;
        }

        const frag = document.createDocumentFragment();
        for (const g of list) {
          const hasNoExpiry = g.expires_at === null || g.expires_at === undefined;
          const rem = hasNoExpiry ? null : remainingSeconds(g.expires_at, g.expires_in_seconds);
          const expired = !hasNoExpiry && rem !== null && rem <= 0;
          const inactive = Boolean(g.revoked) || expired;
          const busy = state.pendingGrantIds.has(g.grant_id);
          const armed = state.armedRevokeId === g.grant_id;
          const rotateArmed = state.armedRotateId === g.grant_id;
          const liveArmed = state.armedLiveId === g.grant_id && !inactive && Boolean(state.armedLivePatch);
          const isRotating = state.pendingRotateIds.has(g.grant_id);
          const isEditingAllowlist = state.editingAllowlistId === g.grant_id;
          const safeGrantDisplay = grantDisplayName(g);
          const safeGrantId = cleanText(g.grant_id || "", 80);
          const safeWorkflow = cleanText(g.workflow || "", 80);
          const safeLane = cleanText(g.lane || "", 80);
          const safeOwner = cleanText(g.owner || "", 80);
          const safeRunId = cleanText(g.run_id || "", 80);

          let statusBadge = null;
          if (g.revoked) {
            statusBadge = el("span", { className: "badge bad" }, el("span", { "aria-hidden": "true", text: "✕" }), "Revoked");
          } else if (expired) {
            statusBadge = el("span", { className: "badge bad" }, el("span", { "aria-hidden": "true", text: "✕" }), "Expired");
          } else {
            statusBadge = el("span", { className: "badge " + modeBadgeClass(g.mode), text: modeLabel(g.mode) });
          }

          const titleChildren = [
            el("span", { text: g.name ? cleanText(g.name, 80) : (safeWorkflow + " / " + safeLane) }),
          ];
          if (g.persistent) {
            titleChildren.push(el("span", { className: "badge info", text: "Persistent" }));
          }
          titleChildren.push(statusBadge);

          // T20: Display effective_mode whenever policy_rules alter the grant's base mode
          const effModeRaw = (typeof g.effective_mode === "string" && g.effective_mode.trim())
            ? g.effective_mode.trim()
            : String(g.mode || "");
          const safeEffMode = cleanText(effModeRaw, 80);
          if (!inactive && safeEffMode && safeEffMode !== g.mode) {
            const elevatesToLive = /\blive\b/i.test(safeEffMode) && g.mode !== "live";
            const effBadgeCls = elevatesToLive ? "badge live-elevated" : "badge warn";
            titleChildren.push(
              el("span", {
                className: effBadgeCls,
                title: "Effective mode after evaluating policy rules",
                "aria-label": "Effective mode: " + safeEffMode,
              },
                elevatesToLive ? el("span", { "aria-hidden": "true", text: "!" }) : null,
                "Effective: " + safeEffMode
              )
            );
          }

          const subText = g.name
            ? (safeGrantId + " · " + safeWorkflow + " / " + safeLane + " · owner=" + safeOwner + " · run=" + safeRunId)
            : (safeGrantId + " · owner=" + safeOwner + " · run=" + safeRunId);

          const modeGroup = el("div", {
            className: "segmented",
            role: "group",
            "aria-label": "Mode for grant " + safeGrantDisplay,
          },
            ...["readonly", "shadow", "live"].map((m) =>
              el("button", {
                type: "button",
                dataset: { mode: m },
                "aria-pressed": g.mode === m ? "true" : "false",
                disabled: inactive || busy,
                text: modeLabel(m),
                onclick: () => {
                  if (g.mode === m) return;
                  requestGrantRowChange(g, { mode: m });
                },
              })
            )
          );

          const rotateBtn = el("button", {
            type: "button",
            className: "btn-sm warn-action",
            disabled: inactive || busy,
            dataset: { armed: rotateArmed ? "true" : "false", action: "rotate", grantId: g.grant_id },
            "aria-label": rotateArmed
              ? ("Confirm rotate grant " + safeGrantDisplay)
              : ("Rotate grant " + safeGrantDisplay),
            text: isRotating ? "Rotating…" : (rotateArmed ? "Confirm rotate?" : "Rotate"),
            onclick: () => rotateGrant(g),
          });

          const revokeBtn = el("button", {
            type: "button",
            className: "btn-sm danger",
            disabled: g.revoked || busy,
            dataset: { armed: armed ? "true" : "false", action: "revoke", grantId: g.grant_id },
            "aria-label": armed
              ? ("Confirm revoke grant " + safeGrantDisplay)
              : ("Revoke grant " + safeGrantDisplay),
            text: g.revoked ? "Revoked" : (armed ? "Confirm revoke" : "Revoke"),
            onclick: () => revokeGrant(g.grant_id),
          });

          let liveConfirmBar = null;
          if (liveArmed) {
            const shownPatch = state.armedLivePatch;
            const shownBody = state.armedLiveBody;
            liveConfirmBar = el("div", { className: "live-confirm-bar", role: "alert" },
              el("span", { className: "live-confirm-text", text: rowChangeConfirmText(shownPatch) }),
              el("div", { className: "live-confirm-actions" },
                el("button", {
                  type: "button",
                  className: "btn-xs confirm-live-btn",
                  disabled: busy,
                  text: rowChangeConfirmLabel(shownPatch),
                  dataset: { grantId: g.grant_id },
                  onclick: () => confirmArmedRowChange(g.grant_id, shownBody),
                }),
                el("button", {
                  type: "button",
                  className: "btn-xs",
                  disabled: busy,
                  text: "Cancel",
                  onclick: () => {
                    clearArmedLive();
                    if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
                  },
                })
              )
            );
          }

          const tagList = el("ul", { className: "tags", role: "list", "aria-label": "Allowed tools" },
            ...(Array.isArray(g.allowed_tools) ? g.allowed_tools : []).map((pat) =>
              el("li", { className: "tag", text: cleanText(pat, 160) })
            )
          );

          const toolsRowChildren = [
            el("div", { className: "grant-tools-left" },
              el("span", { className: "grant-scope-label", text: "Tools:" }),
              tagList
            ),
          ];
          if (!inactive && !isEditingAllowlist) {
            toolsRowChildren.push(
              el("button", {
                type: "button",
                className: "btn-xs",
                disabled: busy,
                "aria-label": "Edit allowlist and policy rules for grant " + safeGrantDisplay,
                text: "Edit rules",
                onclick: () => {
                  state.editingAllowlistId = g.grant_id;
                  // Invisible characters in stored values are shown as markers so the owner can see and remove them.
                  state.editingAllowlistDraft = markText((Array.isArray(g.allowed_tools) ? g.allowed_tools : []).join(", "), 100000, false);
                  state.editingPolicyRulesDraft = markText(formatPolicyRulesText(g.policy_rules), 100000, true);
                  state.armedRulesLiveKey = null;
                  state.editingAllowlistError = null;
                  if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
                  const inp = $("allowlist-input-" + g.grant_id);
                  if (inp) {
                    inp.focus();
                    inp.select();
                  }
                },
              })
            );
          }
          const toolsRow = el("div", { className: "grant-tools-row" }, ...toolsRowChildren);

          // A4: Display configured policy_rules as compact pills
          const policyRules = Array.isArray(g.policy_rules) ? g.policy_rules : [];
          let policyRulesRow = null;
          if (policyRules.length > 0) {
            const ruleList = el("ul", { className: "tags", role: "list", "aria-label": "Policy rules" },
              ...policyRules.map((r) => {
                const rMatch = cleanText(r && r.match ? r.match : "", 160);
                const rMode = cleanText(r && r.mode ? r.mode : "", 24);
                return el("li", {
                  className: "rule-pill " + modeBadgeClass(rMode),
                  text: rMatch + " → " + rMode,
                });
              })
            );
            policyRulesRow = el("div", { className: "grant-rules-row" },
              el("span", { className: "grant-scope-label", text: "Policy rules:" }),
              ruleList
            );
          }

          // T20: Render policy_warnings as compact amber warning notice
          const policyWarnings = Array.isArray(g.policy_warnings)
            ? g.policy_warnings.map((w) => cleanText(w, 240)).filter(Boolean)
            : [];
          let policyWarningsNotice = null;
          if (policyWarnings.length > 0) {
            policyWarningsNotice = el("div", { className: "grant-warnings", role: "status" },
              el("div", {
                className: "grant-warnings-title",
                text: "▲ Policy warning" + (policyWarnings.length === 1 ? "" : "s") + " (" + policyWarnings.length + ")",
              }),
              el("ul", { className: "grant-warnings-list" },
                ...policyWarnings.map((w) => el("li", { text: w }))
              )
            );
          }

          let allowlistEditor = null;
          if (isEditingAllowlist && !inactive) {
            const inputId = "allowlist-input-" + g.grant_id;
            const rulesId = "policy-rules-input-" + g.grant_id;
            const editInput = el("input", {
              id: inputId,
              type: "text",
              value: state.editingAllowlistDraft,
              placeholder: "*, linear__list_*, *__get_*",
              disabled: busy,
              autocorrect: "off",
              autocapitalize: "none",
              spellcheck: "false",
              autocomplete: "off",
              oninput: (ev) => {
                state.editingAllowlistDraft = ev.target.value;
                showRulesDisarmed();
              },
            });
            const rulesInput = el("textarea", {
              id: rulesId,
              rows: "2",
              placeholder: "linear__*=live\nslack__*=readonly",
              disabled: busy,
              autocorrect: "off",
              autocapitalize: "none",
              spellcheck: "false",
              oninput: (ev) => {
                state.editingPolicyRulesDraft = ev.target.value;
                showRulesDisarmed();
              },
            });
            rulesInput.value = state.editingPolicyRulesDraft;
            const rulesArmed = Boolean(state.armedRulesLiveKey && state.armedRulesLiveKey.startsWith(g.grant_id + "|"));
            const saveBtn = el("button", {
              type: "submit",
              className: "btn-sm primary" + (rulesArmed ? " confirm-live-save" : ""),
              disabled: busy,
              dataset: { grantId: g.grant_id },
              text: busy ? "Saving…" : (rulesArmed ? "Confirm Live save" : "Save"),
            });
            // Updated in place, so typing keeps its focus and caret.
            const showRulesDisarmed = () => {
              if (!disarmRulesLive(g.grant_id)) return;
              saveBtn.className = "btn-sm primary";
              if (!busy) saveBtn.textContent = "Save";
              const warn = allowlistEditor ? allowlistEditor.querySelector(".allowlist-editor-error") : null;
              if (warn && !state.editingAllowlistError) warn.remove();
            };

            const editorChildren = [
              el("label", {
                className: "allowlist-editor-label",
                for: inputId,
                text: "Allowed tools (comma-separated <provider>__<tool> globs)",
              }),
              editInput,
              el("label", {
                className: "allowlist-editor-label",
                for: rulesId,
                text: "Policy rules (optional, one per line: glob=mode — readonly, shadow, live, deny)",
              }),
              rulesInput,
              el("div", { className: "allowlist-editor-row" },
                saveBtn,
                el("button", {
                  type: "button",
                  className: "btn-sm",
                  disabled: busy,
                  text: "Cancel",
                  onclick: () => {
                    state.editingAllowlistId = null;
                    state.editingAllowlistDraft = "";
                    state.editingPolicyRulesDraft = "";
                    state.editingAllowlistError = null;
                    state.armedRulesLiveKey = null;
                    if (state.lastOverview) renderGrants(state.lastOverview.grants, true);
                  },
                })
              ),
            ];
            if (state.editingAllowlistError) {
              editorChildren.push(
                el("div", {
                  className: "allowlist-editor-error",
                  role: "alert",
                  text: cleanText(state.editingAllowlistError, 260),
                })
              );
            }
            allowlistEditor = el("form", {
              className: "allowlist-editor",
              onsubmit: (ev) => {
                ev.preventDefault();
                saveGrantAllowlistAndRules(g.grant_id, editInput.value, rulesInput.value);
              },
            }, ...editorChildren);
          }

          const regNames = registeredProviderNames();
          const effectiveProviders = state.pendingGrantProviders.get(g.grant_id)
            || (Array.isArray(g.allowed_providers) && g.allowed_providers.length > 0
              ? g.allowed_providers
              : ["*"]);
          const isAllProviders = effectiveProviders.includes("*");
          const selectedProviderSet = new Set(isAllProviders ? [] : effectiveProviders);
          const pillNames = regNames.slice();
          for (const pname of effectiveProviders) {
            if (pname !== "*" && !pillNames.includes(pname)) {
              pillNames.push(pname);
            }
          }

          let providerScopeRow;
          if (pillNames.length === 0) {
            providerScopeRow = el("div", { className: "grant-scope-row" },
              el("span", { className: "grant-scope-label", text: "Providers:" }),
              el("span", { className: "tag", text: "All providers" })
            );
          } else {
            const pillButtons = [
              el("button", {
                type: "button",
                dataset: { providerPill: "*" },
                "aria-pressed": isAllProviders ? "true" : "false",
                disabled: inactive || busy,
                text: "All",
                onclick: () => {
                  if (!isAllProviders) requestGrantRowChange(g, { allowed_providers: providersPayload(["*"]) });
                },
              }),
              ...pillNames.map((pname) => {
                const active = !isAllProviders && selectedProviderSet.has(pname);
                return el("button", {
                  type: "button",
                  dataset: { providerPill: pname },
                  "aria-pressed": active ? "true" : "false",
                  disabled: inactive || busy,
                  text: cleanText(pname, 80),
                  onclick: () => {
                    let next;
                    if (isAllProviders) {
                      next = [pname];
                    } else if (active) {
                      next = effectiveProviders.filter((x) => x !== pname);
                      if (next.length === 0) next = ["*"];
                    } else {
                      next = effectiveProviders.concat([pname]);
                    }
                    requestGrantRowChange(g, { allowed_providers: providersPayload(next) });
                  },
                });
              }),
            ];
            providerScopeRow = el("div", { className: "grant-scope-row" },
              el("span", { className: "grant-scope-label", text: "Providers:" }),
              el("div", {
                className: "provider-pills",
                role: "group",
                "aria-label": "Allowed providers for grant " + safeGrantDisplay,
              }, ...pillButtons)
            );
          }

          let expiresValue;
          if (g.revoked) expiresValue = "Revoked";
          else if (hasNoExpiry) expiresValue = "Never";
          else expiresValue = formatDuration(rem);

          const metaChildren = [
            el("span", null, "Expires: ", el("strong", {
              dataset: { grantExpiryId: String(g.grant_id || "") },
              text: expiresValue,
            })),
          ];
          if (g.last_seen_client) {
            const ago = (typeof g.last_seen_at === "number" && Number.isFinite(g.last_seen_at))
              ? (" · " + formatRelativeAgo(g.last_seen_at))
              : "";
            metaChildren.push(
              el("span", null, "Last client: ", el("strong", { text: cleanText(g.last_seen_client, 120) + ago }))
            );
          }
          metaChildren.push(
            el("span", null, "URL: ", el("code", { text: cleanText(g.mcp_url_masked || "—", 160) }))
          );

          const card = el("article", { className: "card grant-card" + (inactive ? " inactive" : "") },
            el("div", { className: "grant-head" },
              el("div", { className: "grant-identity" },
                el("h3", { className: "grant-title" }, ...titleChildren),
                el("div", { className: "grant-sub", text: subText })
              ),
              el("div", { className: "grant-controls" }, modeGroup, rotateBtn, revokeBtn)
            ),
            liveConfirmBar,
            providerScopeRow,
            toolsRow,
            policyRulesRow,
            policyWarningsNotice,
            allowlistEditor,
            el("div", { className: "grant-meta" }, ...metaChildren)
          );
          frag.appendChild(card);
        }
        container.replaceChildren(frag);
      }

      function hasActiveAuditFilters() {
        return state.auditFilter !== "all"
          || Boolean(state.auditGrantFilter || state.auditProviderFilter || state.auditToolFilter);
      }

      function syncClearAuditButton() {
        const btn = $("btn-clear-audit-filters");
        if (btn) btn.hidden = !hasActiveAuditFilters();
      }

      function populateAuditDatalists(data) {
        const grantList = $("audit-grant-options");
        if (grantList && data && Array.isArray(data.grants)) {
          const seen = new Set();
          const vals = [];
          for (const g of data.grants) {
            for (const candidate of [g.name, g.grant_id]) {
              const val = typeof candidate === "string" ? cleanText(candidate.trim(), 120) : "";
              if (val && !seen.has(val)) {
                seen.add(val);
                vals.push(val);
              }
            }
          }
          const gJson = JSON.stringify(vals);
          if (gJson !== state.lastGrantDatalistJson) {
            state.lastGrantDatalistJson = gJson;
            const frag = document.createDocumentFragment();
            for (const v of vals) frag.appendChild(el("option", { value: v }));
            grantList.replaceChildren(frag);
          }
        }

        const provList = $("audit-provider-options");
        if (provList && data && Array.isArray(data.providers)) {
          const seen = new Set();
          const vals = [];
          for (const p of data.providers) {
            const val = p && typeof p.provider === "string" ? cleanText(p.provider.trim(), 120) : "";
            if (val && !seen.has(val)) {
              seen.add(val);
              vals.push(val);
            }
          }
          const pJson = JSON.stringify(vals);
          if (pJson !== state.lastProviderDatalistJson) {
            state.lastProviderDatalistJson = pJson;
            const frag = document.createDocumentFragment();
            for (const v of vals) frag.appendChild(el("option", { value: v }));
            provList.replaceChildren(frag);
          }
        }
      }

      function globToRegex(pattern) {
        const escaped = String(pattern).replace(/[.+^${}()|[\]\\]/g, "\\$&");
        const regexSrc = escaped.replace(/\*/g, ".*").replace(/\?/g, ".");
        return new RegExp("^" + regexSrc + "$", "i");
      }

      function matchesAuditEntryClientSide(e) {
        if (state.auditFilter !== "all" && e.decision !== state.auditFilter) {
          return false;
        }
        if (state.auditGrantFilter) {
          const needle = state.auditGrantFilter.toLowerCase();
          const gName = String(e.grant_name || "").toLowerCase();
          const gId = String(e.grant_id || "").toLowerCase();
          if (!gName.includes(needle) && !gId.includes(needle)) return false;
        }
        if (state.auditProviderFilter) {
          const needle = state.auditProviderFilter.toLowerCase();
          const prov = String(e.provider || "").toLowerCase();
          if (!prov.includes(needle)) return false;
        }
        if (state.auditToolFilter) {
          const raw = state.auditToolFilter;
          const toolStr = String(e.tool || e.method || "");
          if (raw.includes("*") || raw.includes("?")) {
            if (!globToRegex(raw).test(toolStr)) return false;
          } else if (!toolStr.toLowerCase().includes(raw.toLowerCase())) {
            return false;
          }
        }
        return true;
      }

      async function fetchFilteredAudit() {
        syncClearAuditButton();
        if (!state.signedIn || state.sessionExpired) return;
        if (!hasActiveAuditFilters()) {
          state.auditFilteredEntries = null;
          if (state.lastOverview) renderAudit(state.lastOverview.audit, false);
          return;
        }
        const params = new URLSearchParams();
        params.set("limit", "200");
        if (state.auditFilter !== "all") {
          params.set("decision", state.auditFilter);
        }
        if (state.auditGrantFilter) {
          params.set("grant", state.auditGrantFilter);
        }
        if (state.auditProviderFilter) {
          params.set("provider", state.auditProviderFilter);
        }
        if (state.auditToolFilter) {
          const rawTool = state.auditToolFilter;
          const serverTool = (rawTool.includes("*") || rawTool.includes("?"))
            ? rawTool
            : ("*" + rawTool + "*");
          params.set("tool", serverTool);
        }

        const seq = ++state.auditFetchSeq;
        try {
          const res = await apiFetch("/admin/audit?" + params.toString());
          if (seq !== state.auditFetchSeq) return;
          let entries = (res && Array.isArray(res.entries)) ? res.entries.slice().reverse() : [];
          if (entries.length === 0 && (state.auditGrantFilter || state.auditProviderFilter) && state.lastOverview && Array.isArray(state.lastOverview.audit)) {
            const localMatches = state.lastOverview.audit.filter(matchesAuditEntryClientSide);
            if (localMatches.length > 0) {
              entries = localMatches;
            }
          }
          state.auditFilteredEntries = entries;
          renderAudit(entries, true, true);
        } catch (err) {
          if (err && err.sessionExpired) return;
          if (state.lastOverview && Array.isArray(state.lastOverview.audit)) {
            renderAudit(state.lastOverview.audit.filter(matchesAuditEntryClientSide), true, true);
          }
        }
      }

      function scheduleAuditFilterFetch() {
        syncClearAuditButton();
        if (state.lastOverview && Array.isArray(state.lastOverview.audit)) {
          renderAudit(state.lastOverview.audit.filter(matchesAuditEntryClientSide), hasActiveAuditFilters(), true);
        }
        if (state.auditFetchTimer) {
          window.clearTimeout(state.auditFetchTimer);
        }
        state.auditFetchTimer = window.setTimeout(() => {
          state.auditFetchTimer = null;
          fetchFilteredAudit();
        }, 180);
      }

      function auditRowKey(entry) {
        return String(entry.ts || "") + "|" + String(entry.grant_id || "") + "|" + String(entry.tool || entry.method || "") + "|" + String(entry.latency_ms || "");
      }

      function renderAudit(entries, isFilteredQuery, forceRender) {
        const tbody = $("audit-tbody");
        const wrapper = tbody ? tbody.closest(".table-wrapper") : null;
        const list = Array.isArray(entries) ? entries : [];
        const activeFilter = Boolean(isFilteredQuery || hasActiveAuditFilters());
        const filtered = isFilteredQuery ? list : list.filter(matchesAuditEntryClientSide);

        if (activeFilter) {
          $("audit-count").textContent = "Showing " + filtered.length + " matching event" + (filtered.length === 1 ? "" : "s");
        } else {
          $("audit-count").textContent = "Showing " + filtered.length + " of " + list.length + " latest events";
        }

        const snapshot = JSON.stringify({ activeFilter, entries: filtered });
        const auditRows = () => filtered.map((e) => [auditRowKey(e), JSON.stringify(e)]);
        const sameAudit = snapshot === state.lastAuditJson;
        const auditDecision = renderDecision({
          force: Boolean(forceRender),
          sameSnapshot: sameAudit,
          frozen: (!forceRender && !sameAudit && wrapper) ? sectionHasFocusOrSelection(wrapper) : false,
        });
        if (auditDecision === "countdowns") {
          state.dirtyAudit = false;
          setPausedStrip("audit", wrapper, null);
          return;
        }
        if (auditDecision === "defer") {
          state.dirtyAudit = true;
          setPausedStrip("audit", wrapper, pendingChangeCount(state.shownAuditRows, auditRows()));
          return;
        }
        state.shownAuditRows = auditRows();
        setPausedStrip("audit", wrapper, null);

        const prevScrollTop = wrapper ? wrapper.scrollTop : 0;
        const prevScrollLeft = wrapper ? wrapper.scrollLeft : 0;
        state.lastAuditJson = snapshot;
        state.dirtyAudit = false;

        if (filtered.length === 0) {
          tbody.replaceChildren(
            el("tr", null,
              el("td", {
                colspan: "9",
                className: "empty-state",
                text: activeFilter
                  ? "No audit events match the active filters."
                  : "No audit events recorded yet.",
              })
            )
          );
          return;
        }

        const frag = document.createDocumentFragment();
        for (const e of filtered) {
          const key = auditRowKey(e);
          const badge = decisionBadgeInfo(e.decision);
          let argsNode = el("span", { className: "count-note", text: "—" });
          if (e.arguments && typeof e.arguments === "object" && Object.keys(e.arguments).length > 0) {
            let prettyArgs = "";
            try {
              prettyArgs = JSON.stringify(e.arguments, null, 2);
            } catch (_jsonErr) {
              prettyArgs = String(e.arguments);
            }
            const det = el("details", { className: "args-box" },
              el("summary", { text: "JSON" }),
              el("pre", { text: cleanMultilineText(prettyArgs, 4096) })
            );
            if (state.expandedAuditKeys.has(key)) {
              det.open = true;
            }
            det.addEventListener("toggle", () => {
              if (det.open) state.expandedAuditKeys.add(key);
              else state.expandedAuditKeys.delete(key);
            });
            argsNode = det;
          }

          const grantLabel = cleanText(e.grant_name || e.grant_id || "—", 100);
          const summaryInfo = formatSummaryEntry(e);
          if (summaryInfo) {
            const rangeText = (summaryInfo.firstTs !== null && summaryInfo.lastTs !== null)
              ? (formatClock(summaryInfo.firstTs) + "–" + formatClock(summaryInfo.lastTs))
              : "";
            const detailText = [summaryInfo.reason, rangeText, summaryInfo.tools ? ("tools: " + summaryInfo.tools) : ""]
              .filter(Boolean)
              .join(" · ");
            frag.appendChild(el("tr", { className: "audit-summary-row" },
              el("th", { scope: "row", text: formatClock(summaryInfo.lastTs !== null ? summaryInfo.lastTs : e.ts) }),
              el("td", null,
                el("span", { className: "badge " + badge.cls },
                  el("span", { "aria-hidden": "true", text: badge.sym }),
                  cleanText(badge.label, 40)
                )
              ),
              el("td", null, "—"),
              el("td", { className: "mono-cell", text: grantLabel }),
              el("td", { className: "mono-cell", text: cleanText(e.provider || "—", 100) }),
              el("td", { className: "mono-cell", text: summaryInfo.title }),
              el("td", { className: "num-cell", text: "—" }),
              el("td", { className: "reason-cell", text: cleanText(detailText || "—", 400) }),
              el("td", null, el("span", { className: "count-note", text: "—" }))
            ));
            continue;
          }
          const row = el("tr", null,
            el("th", { scope: "row", text: formatClock(e.ts) }),
            el("td", null,
              el("span", { className: "badge " + badge.cls },
                el("span", { "aria-hidden": "true", text: badge.sym }),
                cleanText(badge.label, 40)
              )
            ),
            el("td", null,
              e.mode
                ? el("span", { className: "badge " + modeBadgeClass(e.mode), text: cleanText(modeLabel(e.mode), 32) })
                : "—"
            ),
            el("td", { className: "mono-cell", text: grantLabel }),
            el("td", { className: "mono-cell", text: cleanText(e.provider || "—", 100) }),
            el("td", { className: "mono-cell", text: cleanText(e.tool || e.method || "—", 160) }),
            el("td", { className: "num-cell", text: (typeof e.latency_ms === "number" ? e.latency_ms.toFixed(1) + " ms" : "—") }),
            el("td", { className: "reason-cell", text: cleanText(e.reason || "—", 240) }),
            el("td", null, argsNode)
          );
          frag.appendChild(row);
        }
        tbody.replaceChildren(frag);
        if (wrapper) {
          wrapper.scrollTop = prevScrollTop;
          wrapper.scrollLeft = prevScrollLeft;
        }
      }

      function showConnectionError(msg) {
        if (!state.signedIn || state.sessionExpired) return;
        const banner = $("conn-error");
        $("conn-error-detail").textContent = cleanText(msg, 320);
        banner.hidden = false;
        const pill = $("gateway-status");
        pill.dataset.state = "error";
        $("gateway-status-text").textContent = cleanText(HOST_LABEL, 80) + " · offline";
      }

      function clearConnectionError(overallStatus) {
        state.sessionExpired = false;
        // A failed sign-out leaves a live session behind: keep its warning visible until the next attempt.
        if (!state.signOutWarning) $("conn-error").hidden = true;
        const pill = $("gateway-status");
        const safeHost = cleanText(HOST_LABEL, 80);
        if (overallStatus === "needs_auth") {
          pill.dataset.state = "error";
          $("gateway-status-text").textContent = safeHost + " · needs auth";
        } else if (overallStatus === "warning") {
          pill.dataset.state = "warning";
          $("gateway-status-text").textContent = safeHost + " · warning";
        } else {
          pill.dataset.state = "ok";
          $("gateway-status-text").textContent = safeHost + " · live";
        }
      }

      async function refreshNow(force) {
        if (!state.signedIn || state.sessionExpired) return;
        if (state.inFlight) {
          if (force) state.queuedRefresh = true;
          return;
        }
        state.inFlight = true;
        try {
          const data = await apiFetch("/admin/overview");
          state.lastOverview = data;
          if (typeof data.server_time === "number") {
            state.serverOffsetMs = data.server_time * 1000 - Date.now();
          }
          clearConnectionError(data.overall_status);
          syncProviderHeaderMeta(data);
          populateAuditDatalists(data);
          renderSummary(data.summary);
          renderProviders(data.providers, Boolean(force));
          renderGrants(data.grants, Boolean(force));
          if (hasActiveAuditFilters()) {
            await fetchFilteredAudit();
          } else {
            state.auditFilteredEntries = null;
            renderAudit(data.audit, false, Boolean(force));
          }
          $("last-updated").textContent = "Updated " + formatClock(Date.now() / 1000);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            showConnectionError(err.message);
          }
        } finally {
          state.inFlight = false;
          if (state.queuedRefresh) {
            state.queuedRefresh = false;
            if (state.signedIn && !state.sessionExpired) refreshNow(false);
          }
        }
      }

      function syncAutoRefreshTimer() {
        if (state.timer) {
          window.clearInterval(state.timer);
          state.timer = null;
        }
        const btn = $("btn-auto-refresh");
        if (btn) {
          btn.setAttribute("aria-pressed", state.autoRefresh ? "true" : "false");
          btn.textContent = state.autoRefresh ? "Pause (2s)" : "Resume (2s)";
        }
        if (state.autoRefresh && state.signedIn && !state.sessionExpired) {
          state.timer = window.setInterval(() => {
            if (!document.hidden && state.signedIn && !state.sessionExpired) refreshNow(false);
          }, REFRESH_INTERVAL_MS);
        }
      }

      // Auth gate copy button
      const authCopyBtn = $("btn-auth-copy-cmd");
      const authCmdNode = $("auth-gate-cmd");
      if (authCopyBtn && authCmdNode) {
        authCopyBtn.addEventListener("click", async () => {
          const cmdText = authCmdNode.textContent || "bouncer ui";
          try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              await navigator.clipboard.writeText(cmdText);
              authCopyBtn.textContent = "Copied";
              announce("Copied bouncer ui command.");
              window.setTimeout(() => {
                authCopyBtn.textContent = "Copy command";
              }, 2000);
              return;
            }
          } catch (_err) {}
          announce("Run bouncer ui in your terminal.");
        });
      }

      // Wire header controls
      $("btn-auto-refresh").addEventListener("click", () => {
        if (!state.signedIn || state.sessionExpired) return;
        state.autoRefresh = !state.autoRefresh;
        syncAutoRefreshTimer();
      });
      $("btn-refresh").addEventListener("click", () => {
        state.providerToolsCache.clear();
        refreshNow(true);
      });
      $("btn-retry").addEventListener("click", () => refreshNow(true));
      $("btn-reload-config").addEventListener("click", async () => {
        const btn = $("btn-reload-config");
        if (!state.signedIn || state.sessionExpired || btn.disabled) return;
        btn.disabled = true;
        try {
          await apiFetch("/admin/reload", {
            method: "POST",
            body: JSON.stringify({}),
          });
          state.providerToolsCache.clear();
          announce("Configuration reloaded.");
          await refreshNow(true);
        } catch (err) {
          if (!err || !err.sessionExpired) {
            const msg = "Config reload failed: " + cleanText(err.message, 300);
            showConnectionError(msg);
            announce(msg);
          }
        } finally {
          btn.disabled = false;
        }
      });

      async function performLogout(logoutAll) {
        const btn = $("btn-logout");
        const btnAll = $("btn-logout-all");
        if (btn) btn.disabled = true;
        if (btnAll) btnAll.disabled = true;
        const tok = state.sessionToken || readStoredSessionToken();
        const wasAutoRefresh = state.autoRefresh;
        state.signOutWarning = null;
        state.autoRefresh = false;
        syncAutoRefreshTimer();
        let serverFailed = false;
        let errDetail = "";
        let revokedCount = null;
        try {
          if (tok) {
            const url = logoutAll ? "/admin/logout?all=1" : "/admin/logout";
            const resp = await fetch(url, {
              method: "POST",
              headers: {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + tok,
              },
              body: JSON.stringify(logoutAll ? { all: true } : {}),
              credentials: "omit",
              cache: "no-store",
            });
            let data = null;
            try {
              data = await resp.json();
            } catch (_jsonErr) {
              data = null;
            }
            if (signOutOutcome(resp.status, false) === "keep") {
              serverFailed = true;
              errDetail = cleanText((data && data.error) ? data.error : ("HTTP " + resp.status), 100);
            } else if (logoutAll && data && typeof data.revoked_count === "number") {
              revokedCount = data.revoked_count;
            }
          }
        } catch (netErr) {
          serverFailed = true;
          errDetail = cleanText(netErr && netErr.message ? netErr.message : "network error", 100);
        } finally {
          if (btn) btn.disabled = false;
          if (btnAll) btnAll.disabled = false;
          if (serverFailed) {
            // The server may still honour this token for hours: keep the session so the owner can retry.
            const warnMsg = "Sign-out failed" + (errDetail ? (" (" + errDetail + ")") : "")
              + ". This session is still active on the server. Press Sign out to try again; if that keeps failing,"
              + " run 'bouncer ui' to sign in again and use Sign out everywhere.";
            state.autoRefresh = wasAutoRefresh;
            syncAutoRefreshTimer();
            state.signOutWarning = warnMsg;
            showConnectionError(warnMsg);
            announce(warnMsg);
          } else if (logoutAll) {
            clearMintedBanner();
            const copyMsg = "All browser sessions were revoked"
              + (revokedCount !== null ? (" (" + revokedCount + " revoked).") : ".")
              + " Run this command in your terminal to open a new authenticated session:";
            showAuthGate({
              expired: false,
              badgeCls: "info",
              badgeLabel: "Signed out everywhere",
              heading: "Signed out of all sessions",
              copy: copyMsg,
              errorMessage: null,
            });
            announce("All browser sessions were revoked.");
          } else {
            clearMintedBanner();
            showAuthGate({
              expired: false,
              badgeCls: "info",
              badgeLabel: "Signed out",
              heading: "Signed out of bouncer",
              errorMessage: null,
            });
            announce("Signed out of bouncer.");
          }
        }
      }

      $("btn-logout").addEventListener("click", () => performLogout(false));
      $("btn-logout-all").addEventListener("click", () => performLogout(true));

      // Apply held-back updates as soon as focus or selection leaves the section.
      let deferredFlushTimer = null;
      function scheduleDeferredFlush(delayMs) {
        if (deferredFlushTimer) window.clearTimeout(deferredFlushTimer);
        deferredFlushTimer = window.setTimeout(() => {
          deferredFlushTimer = null;
          flushDeferredRenders();
        }, delayMs);
      }
      document.addEventListener("focusout", () => scheduleDeferredFlush(0));
      document.addEventListener("selectionchange", () => scheduleDeferredFlush(250));

      document.addEventListener("visibilitychange", () => {
        if (!document.hidden && state.autoRefresh && state.signedIn && !state.sessionExpired) {
          refreshNow(false);
        }
      });

      // Audit decision filter pills + A5 text filters
      $("audit-filters").addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-filter]");
        if (!btn) return;
        const val = btn.dataset.filter;
        state.auditFilter = val;
        for (const b of $("audit-filters").querySelectorAll("button[data-filter]")) {
          b.setAttribute("aria-pressed", b.dataset.filter === val ? "true" : "false");
        }
        fetchFilteredAudit();
      });

      $("audit-filter-grant").addEventListener("input", (ev) => {
        state.auditGrantFilter = ev.target.value.trim();
        scheduleAuditFilterFetch();
      });
      $("audit-filter-provider").addEventListener("input", (ev) => {
        state.auditProviderFilter = ev.target.value.trim();
        scheduleAuditFilterFetch();
      });
      $("audit-filter-tool").addEventListener("input", (ev) => {
        state.auditToolFilter = ev.target.value.trim();
        scheduleAuditFilterFetch();
      });
      $("btn-clear-audit-filters").addEventListener("click", () => {
        state.auditFilter = "all";
        state.auditGrantFilter = "";
        state.auditProviderFilter = "";
        state.auditToolFilter = "";
        $("audit-filter-grant").value = "";
        $("audit-filter-provider").value = "";
        $("audit-filter-tool").value = "";
        for (const b of $("audit-filters").querySelectorAll("button[data-filter]")) {
          b.setAttribute("aria-pressed", b.dataset.filter === "all" ? "true" : "false");
        }
        syncClearAuditButton();
        fetchFilteredAudit();
      });

      // Minted URL banner
      $("btn-copy-minted").addEventListener("click", async () => {
        const input = $("minted-url-input");
        const val = input.value;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(val);
            $("btn-copy-minted").textContent = "Copied";
            announce("Grant URL copied to clipboard.");
            return;
          }
        } catch (_err) {
          // Fall back to selection below.
        }
        input.focus();
        input.select();
        announce("URL selected; copy with Command+C or Control+C.");
      });
      $("btn-dismiss-minted").addEventListener("click", () => {
        clearMintedBanner();
      });

      // Hash login code extraction (#code=...) — immediately strip hash from address bar/history
      function extractHashLoginCode() {
        const rawHash = (window.location.hash || "").replace(/^#/, "");
        if (!rawHash) return "";
        const params = new URLSearchParams(rawHash);
        const hasCode = params.has("code");
        const code = (params.get("code") || "").trim();
        if (hasCode && window.history && typeof window.history.replaceState === "function") {
          window.history.replaceState({}, "", window.location.pathname + window.location.search);
        }
        return code;
      }

      // Server-bound OAuth callback flash banner (?oauth_flash=<id>)
      function extractOAuthFlashId() {
        const params = new URLSearchParams(window.location.search);
        const flashId = (params.get("oauth_flash") || "").trim();
        if (flashId && window.history && typeof window.history.replaceState === "function") {
          params.delete("oauth_flash");
          const qs = params.toString();
          const nextUrl = window.location.pathname + (qs ? ("?" + qs) : "") + window.location.hash;
          window.history.replaceState({}, "", nextUrl);
        }
        return flashId;
      }

      async function handleOAuthFlash(flashId) {
        if (!flashId || !state.signedIn || state.sessionExpired) return;
        try {
          const flash = await apiFetch("/admin/oauth-flash/" + encodeURIComponent(flashId));
          if (!flash || typeof flash !== "object") return;
          const banner = $("oauth-banner");
          const titleEl = $("oauth-banner-title");
          const detailEl = $("oauth-banner-detail");
          const prov = typeof flash.provider === "string" ? cleanText(flash.provider.trim(), 80) : "";
          const msg = typeof flash.message === "string" ? cleanText(flash.message.trim(), 280) : "";
          const store = tokenStoreLabel();
          if (flash.ok) {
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
          } else {
            banner.className = "banner error";
            banner.setAttribute("role", "alert");
            const title = prov ? ("OAuth failed for " + prov) : "OAuth authorization failed";
            titleEl.textContent = title;
            detailEl.textContent = msg || "Authorization did not complete.";
            announce(title + (msg ? (": " + msg) : ""));
          }
          banner.hidden = false;
        } catch (_err) {
          // Expired/consumed flash (404) or session expired (401) already handled.
        }
      }

      $("btn-dismiss-oauth").addEventListener("click", () => {
        $("oauth-banner").hidden = true;
      });

      // Shared light-dismiss fallback for native <dialog closedby="any">
      if (!("closedBy" in HTMLDialogElement.prototype)) {
        const isOutsideDialog = (e, dlg) => {
          const r = dlg.getBoundingClientRect();
          return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        };
        for (const dlg of document.querySelectorAll('dialog[closedby="any"]')) {
          let pressedOutside = false;
          dlg.addEventListener("pointerdown", (e) => {
            pressedOutside = isOutsideDialog(e, dlg);
          });
          dlg.addEventListener("pointerup", (e) => {
            if (pressedOutside && isOutsideDialog(e, dlg)) dlg.close();
            pressedOutside = false;
          });
        }
      }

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

      function syncGrantTtlState() {
        const noExp = grantNoExpiryBox.checked;
        grantTtlInput.disabled = noExp;
        grantTtlInput.required = !noExp;
      }

      function syncGrantNameDefaults() {
        const hasName = grantNameInput.value.trim().length > 0;
        if (!userTouchedPersistent) {
          grantPersistentBox.checked = hasName;
        }
        if (!userTouchedNoExpiry) {
          grantNoExpiryBox.checked = hasName;
        }
        $("grant-workflow").required = !hasName;
        $("grant-lane").required = !hasName;
        $("grant-run-id").required = !hasName;
        syncGrantTtlState();
      }

      grantNameInput.addEventListener("input", syncGrantNameDefaults);
      grantPersistentBox.addEventListener("change", () => {
        userTouchedPersistent = true;
      });
      grantNoExpiryBox.addEventListener("change", () => {
        userTouchedNoExpiry = true;
        syncGrantTtlState();
      });

      function resetDialogError() {
        formError.textContent = "";
        formError.hidden = true;
      }

      function populateGrantProvidersDialog() {
        const listEl = $("grant-providers-list");
        const hintEl = $("grant-providers-hint");
        if (!listEl) return;
        const regNames = registeredProviderNames();
        const frag = document.createDocumentFragment();

        const allCheckbox = el("input", {
          id: "grant-provider-all",
          type: "checkbox",
          name: "allowed_providers_all",
          value: "*",
          checked: true,
        });
        allCheckbox.checked = true;
        allCheckbox.addEventListener("change", () => {
          if (allCheckbox.checked) {
            for (const box of listEl.querySelectorAll('input[name="allowed_provider"]')) {
              box.checked = false;
            }
          }
        });
        frag.appendChild(
          el("label", { className: "check-opt" },
            allCheckbox,
            el("span", { text: "All providers (*)" })
          )
        );

        for (const pname of regNames) {
          const box = el("input", {
            type: "checkbox",
            name: "allowed_provider",
            value: pname,
          });
          box.addEventListener("change", () => {
            if (box.checked) {
              allCheckbox.checked = false;
            }
          });
          frag.appendChild(
            el("label", { className: "check-opt" },
              box,
              el("span", { text: cleanText(pname, 80) })
            )
          );
        }

        listEl.replaceChildren(frag);
        if (hintEl) {
          hintEl.textContent = regNames.length > 0
            ? 'Keep "All providers (*)" checked, or uncheck it to pick specific providers.'
            : "No providers registered yet — grant will apply to all providers (*).";
        }
      }

      $("btn-new-grant").addEventListener("click", () => {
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
        $("grant-policy-rules").value = "";
        syncGrantNameDefaults();
        populateGrantProvidersDialog();
        dialog.showModal();
      });
      $("btn-dialog-close").addEventListener("click", () => dialog.close());
      $("btn-dialog-cancel").addEventListener("click", () => dialog.close());

      function disarmCreateLive() {
        if (state.armedCreateLiveTimer) {
          window.clearTimeout(state.armedCreateLiveTimer);
          state.armedCreateLiveTimer = null;
        }
        state.armedCreateLiveKey = null;
        $("btn-dialog-submit").textContent = "Create Grant";
      }

      dialog.addEventListener("close", () => {
        dialog.returnValue = "";
        resetDialogError();
        disarmCreateLive();
      });

      // An edit after arming disarms: the button goes back to Create Grant and the next click is a new first click.
      function disarmCreateLiveOnEdit() {
        if (state.armedCreateLiveKey === null || state.armedCreateLiveKey === undefined) return;
        disarmCreateLive();
        if (formError.textContent === CREATE_LIVE_NOTICE) {
          formError.textContent = "";
          formError.hidden = true;
        }
      }
      form.addEventListener("input", disarmCreateLiveOnEdit);
      form.addEventListener("change", disarmCreateLiveOnEdit);

      // A grant that can run Live needs the same second step as the Live button. Returns true when it may be created now.
      function gateNewGrantLive(payload, mode, rules) {
        if (!newGrantNeedsLiveConfirm(mode, rules)) return true;
        const createKey = JSON.stringify(payload);
        const createDecision = confirmClickDecision(state.armedCreateLiveKey, createKey, state.armedCreateLiveAt, Date.now(), CONFIRM_GUARD_MS);
        if (createDecision === "confirm") return true;
        if (createDecision === "ignore") return false;
        const submitButton = $("btn-dialog-submit");
        state.armedCreateLiveKey = createKey;
        state.armedCreateLiveAt = Date.now();
        if (state.armedCreateLiveTimer) window.clearTimeout(state.armedCreateLiveTimer);
        state.armedCreateLiveTimer = window.setTimeout(disarmCreateLive, LIVE_CONFIRM_TTL_MS * 2);
        formError.textContent = CREATE_LIVE_NOTICE;
        formError.hidden = false;
        submitButton.textContent = "Confirm Live grant";
        submitButton.focus();
        announce("This grant can run LIVE. Press Confirm Live grant to create it.");
        return false;
      }

      form.addEventListener("submit", async (e) => {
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
        const policyRulesRaw = String(fd.get("policy_rules") || "");
        const allowedTools = toolsRaw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);

        if (grantName && !GRANT_NAME_RE.test(grantName)) {
          formError.textContent = "Grant name must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}.";
          formError.hidden = false;
          grantNameInput.focus();
          return;
        }

        let ttlSeconds = null;
        if (!noExpiry) {
          const parsedTtl = Number(ttlRaw);
          if (!Number.isFinite(parsedTtl) || parsedTtl <= 0) {
            formError.textContent = "TTL must be a positive number of seconds (or check No expiry).";
            formError.hidden = false;
            grantTtlInput.focus();
            return;
          }
          ttlSeconds = parsedTtl;
        }

        if (allowedTools.length === 0) {
          formError.textContent = "Enter at least one allowed tool pattern (e.g. *, linear__list_*, *__get_*).";
          formError.hidden = false;
          $("grant-tools").focus();
          return;
        }

        const parsedRules = parsePolicyRulesText(policyRulesRaw);
        if (parsedRules.error) {
          formError.textContent = "Policy rules: " + parsedRules.error;
          formError.hidden = false;
          $("grant-policy-rules").focus();
          return;
        }
        const toolsDraftIssue = draftProblem(toolsRaw);
        const newDraftIssue = toolsDraftIssue || draftProblem(policyRulesRaw);
        if (newDraftIssue) {
          formError.textContent = newDraftIssue;
          formError.hidden = false;
          $(toolsDraftIssue ? "grant-tools" : "grant-policy-rules").focus();
          return;
        }

        const allBox = $("grant-provider-all");
        const checkedProviders = Array.from(
          $("grant-providers-list").querySelectorAll('input[name="allowed_provider"]:checked')
        ).map((b) => b.value);
        let allowedProviders;
        if (allBox && allBox.checked) {
          allowedProviders = ["*"];
        } else if (checkedProviders.length > 0) {
          allowedProviders = checkedProviders;
        } else {
          formError.textContent = 'Select "All providers (*)" or at least one specific provider.';
          formError.hidden = false;
          if (allBox) allBox.focus();
          return;
        }

        const payload = {
          owner,
          workflow,
          lane,
          run_id: runId,
          mode,
          persistent,
          ttl_seconds: ttlSeconds,
          allowed_tools: allowedTools,
          allowed_providers: allowedProviders,
        };
        if (parsedRules.rules && parsedRules.rules.length > 0) {
          payload.policy_rules = parsedRules.rules;
        }
        if (grantName) {
          payload.name = grantName;
        }

        const submitBtn = $("btn-dialog-submit");
        if (!gateNewGrantLive(payload, mode, parsedRules.rules)) return;
        disarmCreateLive();
        submitBtn.disabled = true;
        try {
          const created = await apiFetch("/admin/grants", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          const fullUrl = window.location.origin + "/mcp/" + created.token;
          dialog.close();
          showMintedUrl(grantDisplayName(created), fullUrl, "created");
          await refreshNow(true);
        } catch (err) {
          if (err && err.sessionExpired) {
            dialog.close();
          } else {
            formError.textContent = "Could not create grant: " + cleanText(err.message, 280);
            formError.hidden = false;
          }
        } finally {
          submitBtn.disabled = false;
        }
      });

      // Add Provider <dialog> wiring (zero-secrets-in-browser + clipboard CLI command builder)
      const providerDialog = $("add-provider-dialog");
      const providerForm = $("add-provider-form");
      const providerFormError = $("provider-form-error");
      const providerDuplicateWarning = $("provider-duplicate-warning");

      function isCliProviderMode(mode) {
        return mode === "static_cli" || mode === "oauth_secret_cli" || mode === "stdio_cli";
      }

      function isDuplicateProviderName(rawName) {
        const candidate = String(rawName || "").trim().toLowerCase();
        if (!candidate) return false;
        return registeredProviderNames().some((n) => String(n || "").toLowerCase() === candidate);
      }

      function resetProviderFormError() {
        providerFormError.textContent = "";
        providerFormError.hidden = true;
        for (const id of ["provider-name", "provider-url", "provider-client-id", "provider-stdio-command"]) {
          const field = $(id);
          if (field) field.removeAttribute("aria-invalid");
        }
      }

      function showProviderFormError(msg, focusFieldId) {
        providerFormError.textContent = cleanText(msg, 320);
        providerFormError.hidden = false;
        if (focusFieldId) {
          const field = $(focusFieldId);
          if (field) {
            field.setAttribute("aria-invalid", "true");
            field.focus();
          }
        }
      }

      function currentProviderModalMode() {
        const checked = providerForm.querySelector('input[name="provider_mode"]:checked');
        return checked ? checked.value : "oauth_auto";
      }

      function updateCliCommandPreviews() {
        const rawName = cleanText($("provider-name").value.trim(), 80);
        const rawUrl = cleanText($("provider-url").value.trim(), 260);
        const rawClientId = cleanText($("provider-client-id").value.trim(), 160);
        const rawCmd = cleanText($("provider-stdio-command").value.trim(), 200);
        const rawArgs = cleanText($("provider-stdio-args").value.trim(), 512);

        const qName = rawName ? shellQuote(rawName) : "<name>";
        const qUrl = rawUrl ? shellQuote(rawUrl) : "<url>";
        const qClientId = rawClientId ? shellQuote(rawClientId) : "<client_id>";
        const qCmd = rawCmd ? shellQuote(rawCmd) : "<cmd>";
        const parsedArgs = splitCliArgs(rawArgs);
        const argsSuffix = parsedArgs.length > 0
          ? (" -- " + parsedArgs.map((a) => shellQuote(a)).join(" "))
          : "";

        $("cli-cmd-static-add").textContent =
          "bouncer provider add " + qName + " --url " + qUrl + " --auth token --token-clipboard --clear-clipboard";
        $("cli-cmd-static-update").textContent =
          "bouncer auth set " + qName + " --from-clipboard --clear-clipboard";
        $("cli-cmd-oauth-secret").textContent =
          "bouncer provider add " + qName + " --url " + qUrl + " --auth oauth --client-id " + qClientId + " --client-secret-clipboard --clear-clipboard";
        $("cli-cmd-stdio").textContent =
          "bouncer provider add " + qName + " --transport stdio --command " + qCmd + argsSuffix;
      }

      function syncDuplicateProviderWarning() {
        const mode = currentProviderModalMode();
        const isCli = isCliProviderMode(mode);
        const rawName = $("provider-name").value.trim();
        const dup = isDuplicateProviderName(rawName);
        const submitBtn = $("btn-provider-dialog-submit");
        const nameInput = $("provider-name");

        if (dup) {
          if (isCli) {
            providerDuplicateWarning.textContent = mode === "static_cli"
              ? "Provider already exists — use the update command below (bouncer auth set) or remove it first before adding a new one."
              : "Provider already exists — remove it first before adding a new one.";
            providerDuplicateWarning.className = "duplicate-warning";
            nameInput.removeAttribute("aria-invalid");
          } else {
            providerDuplicateWarning.textContent = "Provider already exists — remove it first before adding a new one";
            providerDuplicateWarning.className = "duplicate-warning blocking";
            nameInput.setAttribute("aria-invalid", "true");
          }
          providerDuplicateWarning.hidden = false;
        } else {
          providerDuplicateWarning.textContent = "";
          providerDuplicateWarning.hidden = true;
          if (providerFormError.hidden) {
            nameInput.removeAttribute("aria-invalid");
          }
        }
        submitBtn.disabled = !isCli && dup;
      }

      function syncProviderModalMode() {
        const mode = currentProviderModalMode();
        const isOAuthAuto = mode === "oauth_auto";
        const isOAuthPublic = mode === "oauth_public";
        const isStaticCli = mode === "static_cli";
        const isOAuthSecretCli = mode === "oauth_secret_cli";
        const isStdioCli = mode === "stdio_cli";
        const isBrowserOAuth = isOAuthAuto || isOAuthPublic;
        const isCli = isCliProviderMode(mode);

        $("provider-url-field").hidden = isStdioCli;
        $("provider-url").required = isBrowserOAuth;

        $("provider-client-id-field").hidden = !(isOAuthPublic || isOAuthSecretCli);
        $("provider-client-id").required = isOAuthPublic;

        $("provider-oauth-common-fields").hidden = !isBrowserOAuth;
        $("provider-static-cli-section").hidden = !isStaticCli;
        $("provider-oauth-secret-cli-section").hidden = !isOAuthSecretCli;
        $("provider-stdio-cli-section").hidden = !isStdioCli;

        const saveOnly = $("provider-save-only").checked;
        const submitBtn = $("btn-provider-dialog-submit");
        const cancelBtn = $("btn-provider-dialog-cancel");
        submitBtn.hidden = isCli;
        cancelBtn.textContent = isCli ? "Done" : "Cancel";
        if (!isCli) {
          submitBtn.textContent = saveOnly ? "Save Provider" : "Save & Connect with OAuth";
        }

        updateCliCommandPreviews();
        syncDuplicateProviderWarning();
      }

      function wireCliCopyButton(btnId, codeId, label) {
        const btn = $(btnId);
        const codeEl = $(codeId);
        if (!btn || !codeEl) return;
        btn.addEventListener("click", async () => {
          const cmd = codeEl.textContent || "";
          const ok = await copyTextToClipboard(cmd);
          if (ok) {
            const orig = btn.textContent;
            btn.textContent = "Copied";
            announce("Copied " + label + " command.");
            window.setTimeout(() => {
              btn.textContent = orig || "Copy command";
            }, 2000);
          } else {
            announce("Could not access clipboard; select and copy the command manually.");
          }
        });
      }

      wireCliCopyButton("btn-copy-static-add", "cli-cmd-static-add", "add static token provider");
      wireCliCopyButton("btn-copy-static-update", "cli-cmd-static-update", "update token");
      wireCliCopyButton("btn-copy-oauth-secret", "cli-cmd-oauth-secret", "add OAuth secret provider");
      wireCliCopyButton("btn-copy-stdio", "cli-cmd-stdio", "add stdio provider");

      for (const radio of providerForm.querySelectorAll('input[name="provider_mode"]')) {
        radio.addEventListener("change", () => {
          resetProviderFormError();
          syncProviderModalMode();
        });
      }
      $("provider-save-only").addEventListener("change", syncProviderModalMode);

      for (const id of ["provider-name", "provider-url", "provider-client-id", "provider-stdio-command", "provider-stdio-args"]) {
        const field = $(id);
        if (field) {
          field.addEventListener("input", () => {
            field.removeAttribute("aria-invalid");
            updateCliCommandPreviews();
            if (id === "provider-name") syncDuplicateProviderWarning();
          });
        }
      }

      $("add-provider-btn").addEventListener("click", () => {
        providerForm.reset();
        resetProviderFormError();
        syncProviderModalMode();
        providerDialog.showModal();
      });
      $("btn-provider-dialog-close").addEventListener("click", () => providerDialog.close());
      $("btn-provider-dialog-cancel").addEventListener("click", () => providerDialog.close());

      providerDialog.addEventListener("close", () => {
        providerDialog.returnValue = "";
        resetProviderFormError();
        providerDuplicateWarning.hidden = true;
      });

      providerForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        resetProviderFormError();

        const mode = currentProviderModalMode();
        if (isCliProviderMode(mode)) {
          return;
        }

        const name = $("provider-name").value.trim();
        const url = $("provider-url").value.trim();
        const scope = $("provider-scope").value.trim();
        const saveOnly = $("provider-save-only").checked;
        const clientId = $("provider-client-id").value.trim();

        if (!PROVIDER_NAME_RE.test(name)) {
          showProviderFormError(
            "Provider name must match ^[a-z0-9]+(-[a-z0-9]+)*$ (lowercase letters, digits, single hyphens — no underscores).",
            "provider-name"
          );
          return;
        }
        if (isDuplicateProviderName(name)) {
          syncDuplicateProviderWarning();
          showProviderFormError(
            "Provider already exists — remove it first before adding a new one",
            "provider-name"
          );
          return;
        }
        if (!url) {
          showProviderFormError("Enter the upstream HTTPS MCP server URL.", "provider-url");
          return;
        }
        if (mode === "oauth_public" && !clientId) {
          showProviderFormError("Client ID is required for OAuth (Public Client ID) mode.", "provider-client-id");
          return;
        }

        const submitBtn = $("btn-provider-dialog-submit");
        submitBtn.disabled = true;
        try {
          const body = {
            name,
            url,
            auth: "oauth",
          };
          if (scope) body.scope = scope;
          if (mode === "oauth_public") {
            body.client_id = clientId;
          }

          await apiFetch("/admin/providers", {
            method: "POST",
            body: JSON.stringify(body),
          });

          if (saveOnly) {
            providerDialog.close();
            announce("Saved provider " + cleanText(name, 80) + ".");
            await refreshNow(true);
            return;
          }

          try {
            const oauthRes = await apiFetch(
              "/admin/providers/" + encodeURIComponent(name) + "/oauth/start",
              {
                method: "POST",
                body: JSON.stringify({}),
              }
            );
            if (!oauthRes || typeof oauthRes.authorize_url !== "string" || !oauthRes.authorize_url) {
              throw new Error("Server did not return an OAuth authorize_url.");
            }
            announce("Redirecting to OAuth authorization for " + cleanText(name, 80) + "…");
            window.location.assign(oauthRes.authorize_url);
          } catch (oauthErr) {
            if (oauthErr && oauthErr.sessionExpired) {
              providerDialog.close();
            } else {
              await refreshNow(true);
              showProviderFormError("Provider saved, but OAuth discovery failed: " + cleanText(oauthErr.message, 260));
            }
          }
        } catch (err) {
          if (err && err.sessionExpired) {
            providerDialog.close();
          } else {
            showProviderFormError("Could not save provider: " + cleanText(err.message, 300));
          }
        } finally {
          syncDuplicateProviderWarning();
        }
      });

      // Theme switcher (syncs both #auth-gate and #dashboard-content switchers)
      const themeButtons = Array.from(document.querySelectorAll("[data-theme-choice]"));

      function applyTheme(choice, persist) {
        const normalized = choice === "light" || choice === "dark" ? choice : "system";
        if (normalized === "system") {
          document.documentElement.removeAttribute("data-theme");
        } else {
          document.documentElement.setAttribute("data-theme", normalized);
        }
        for (const btn of themeButtons) {
          btn.setAttribute("aria-pressed", btn.dataset.themeChoice === normalized ? "true" : "false");
        }
        if (persist) {
          try {
            if (normalized === "system") {
              localStorage.removeItem("bouncer-theme");
            } else {
              localStorage.setItem("bouncer-theme", normalized);
            }
          } catch (_e) {}
        }
      }

      for (const btn of themeButtons) {
        btn.addEventListener("click", () => {
          const choice = btn.dataset.themeChoice || "system";
          applyTheme(choice, true);
          announce("Theme set to " + choice + ".");
        });
      }

      let initialTheme = "system";
      try {
        const storedTheme = localStorage.getItem("bouncer-theme");
        if (storedTheme === "light" || storedTheme === "dark") initialTheme = storedTheme;
      } catch (_e) {}
      applyTheme(initialTheme, false);

      // E1 Auth bootstrap: exchange #code=... via POST /admin/session/exchange or resume sessionStorage
      function enterSignedInState(pendingFlashId) {
        state.signedIn = true;
        state.sessionExpired = false;
        state.autoRefresh = true;
        $("auth-gate").hidden = true;
        $("dashboard-content").hidden = false;
        syncAutoRefreshTimer();
        refreshNow(true).then(() => handleOAuthFlash(pendingFlashId));
      }

      async function bootstrapAuth() {
        const loginCode = extractHashLoginCode();
        const pendingFlashId = extractOAuthFlashId();

        if (loginCode) {
          $("auth-gate-badge").className = "badge info";
          $("auth-gate-badge").textContent = "Signing in…";
          $("auth-gate-heading").textContent = "Signing in to bouncer";
          $("auth-gate-error").hidden = true;
          try {
            const resp = await fetch("/admin/session/exchange", {
              method: "POST",
              headers: {
                "Accept": "application/json",
                "Content-Type": "application/json",
              },
              body: JSON.stringify({ code: loginCode }),
              credentials: "omit",
              cache: "no-store",
            });
            let data = null;
            try {
              data = await resp.json();
            } catch (_err) {
              data = null;
            }
            if (resp.ok && data && typeof data.session_token === "string" && data.session_token.trim()) {
              saveSessionToken(data.session_token.trim());
              enterSignedInState(pendingFlashId);
              return;
            }
            const errMsg = (data && data.error)
              ? cleanText(data.error, 280)
              : "Invalid or expired login code. Run 'bouncer ui' in your terminal for a fresh link.";
            showAuthGate({
              expired: true,
              badgeCls: "bad",
              badgeLabel: "Link expired",
              heading: "Sign-in link invalid or expired",
              errorMessage: errMsg,
            });
          } catch (_netErr) {
            showAuthGate({
              expired: false,
              badgeCls: "bad",
              badgeLabel: "Connection error",
              heading: "Could not complete sign-in",
              errorMessage: "Failed to reach /admin/session/exchange. Ensure bouncer is running and run 'bouncer ui' again.",
            });
          }
          return;
        }

        const existingToken = readStoredSessionToken();
        if (existingToken) {
          state.sessionToken = existingToken;
          enterSignedInState(pendingFlashId);
          return;
        }

        showAuthGate({
          expired: false,
          badgeCls: "info",
          badgeLabel: "Session required",
          heading: "Sign in to bouncer",
          errorMessage: null,
        });
      }

      bootstrapAuth();
    })();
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
    """Render the self-contained MCP Gateway dashboard SPA HTML document.

    Authentication relies exclusively on the in-tab ``sessionStorage`` Bearer
    session token obtained via ``POST /admin/session/exchange`` (zero cookies).
    ``admin_secret`` is retained only for backwards-compatible call signatures
    and is NEVER embedded in HTML or JS.
    """
    _ = admin_secret  # Intentionally unused: zero secrets are ever embedded in HTML/JS.
    nonce_escaped = html.escape(csp_nonce, quote=True)
    safe_host = _sanitize_display_text(display_host_port, 120)
    host_label_js = json.dumps(safe_host).replace("<", "\\u003c").replace(">", "\\u003e")
    host_label_html = html.escape(safe_host, quote=True)

    return (
        _DASHBOARD_TEMPLATE.replace("__CSP_NONCE__", nonce_escaped)
        .replace("__THEME_INIT_JS__", _THEME_INIT_JS)
        .replace("__THEME_PALETTE_CSS__", _THEME_PALETTE_CSS)
        .replace("__AUTH_GATE_CSS__", _AUTH_GATE_CSS)
        .replace("__BRAND_DOOR_SVG__", _BRAND_DOOR_SVG)
        .replace("__HOST_LABEL_HTML__", host_label_html)
        .replace("__HOST_LABEL_JS__", host_label_js)
        .replace("__GATEWAY_VERSION__", html.escape(__version__, quote=True))
    )


__all__ = [
    "FAVICON_ICO_BYTES",
    "FAVICON_PNG_BYTES",
    "FAVICON_SVG",
    "render_dashboard_html",
    "render_login_required_html",
]
