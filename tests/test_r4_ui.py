"""Round-4 Web UI fixes (U10, U18, U22): the page's own JavaScript is run under node.

The dashboard script is one closure, so the tests cut out the pieces they need from the rendered page:

* the block between ``BOUNCER-PURE-BEGIN`` and ``BOUNCER-PURE-END`` (functions without DOM access), and
* named functions of the script (found by brace matching), run against a tiny fake DOM and stubs.

Nothing here starts a browser. Without ``node`` the node tests are reported as skipped with a message.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from bouncer.server import BouncerServer
from bouncer.ui import render_dashboard_html
from tests.test_bouncer import _unix_json

NODE = shutil.which("node")
SKIP_NODE = unittest.skipUnless(NODE, "node is not installed: the Web UI JavaScript tests need it")


def _page_script() -> str:
    html_text = render_dashboard_html(display_host_port="127.0.0.1:1", csp_nonce="testnonce")
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.S)
    return max(scripts, key=len)


def _pure_block(script: str) -> str:
    a = script.index("/* BOUNCER-PURE-BEGIN")
    b = script.index("/* BOUNCER-PURE-END */") + len("/* BOUNCER-PURE-END */")
    return script[a:b]


def _extract_function(script: str, name: str) -> str:
    """Return the source of ``function name(...) { ... }`` (or async) from the page script."""
    m = re.search(r"^ {6}(async )?function " + re.escape(name) + r"\(", script, flags=re.M)
    if not m:
        raise AssertionError(f"function {name} not found in the page script")
    i = script.index("{", script.index(")", m.end()) + 1)
    depth = 0
    quote = None
    j = i
    while j < len(script):
        ch = script[j]
        if quote:
            if ch == "\\":
                j += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif script.startswith("//", j):
            j = script.index("\n", j)
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return script[m.start() : j + 1]
        j += 1
    raise AssertionError(f"unbalanced braces in {name}")


FAKE_DOM = r"""
let __now = 1000000;
Date.now = () => __now;
const __timers = [];
const __announced = [];
class FakeNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase(); this.children = []; this.attrs = {}; this.dataset = {};
    this.className = ""; this._text = ""; this.listeners = {}; this.parentNode = null; this.hidden = false;
    this.value = ""; this.isContentEditable = false; this.open = false; this.id = "";
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = String(v); }
  appendChild(c) {
    if (c && c.tagName === "#FRAGMENT") { for (const k of c.children.slice()) this.appendChild(k); c.children = []; return c; }
    c.parentNode = this; this.children.push(c); return c;
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; for (const n of nodes) this.appendChild(n); }
  insertBefore(n, ref) {
    const i = this.children.indexOf(ref); n.parentNode = this;
    if (i < 0) this.children.push(n); else this.children.splice(i, 0, n);
  }
  remove() { if (this.parentNode) { this.parentNode.children = this.parentNode.children.filter((c) => c !== this); this.parentNode = null; } }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === "id") this.id = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; }
  focus() { document.activeElement = this; }
  blur() { if (document.activeElement === this) document.activeElement = document.body; }
  _match(sel) {
    if (sel.startsWith(".")) return (" " + this.className + " ").includes(" " + sel.slice(1) + " ");
    return this.tagName === sel.toUpperCase();
  }
  closest(sel) { for (let x = this; x; x = x.parentNode) if (x._match && x._match(sel)) return x; return null; }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => { for (const c of n.children) { if (c._match && c._match(sel)) out.push(c); walk(c); } };
    walk(this); return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const __byId = {};
const document = {
  body: new FakeNode("body"),
  activeElement: null,
  createElement: (t) => new FakeNode(t),
  createTextNode: (t) => { const n = new FakeNode("#text"); n._text = String(t); return n; },
  createDocumentFragment: () => new FakeNode("#fragment"),
  getElementById: (id) => __byId[id] || null,
  querySelectorAll: () => [],
};
document.activeElement = document.body;
const $ = (id) => __byId[id] || null;
function __mk(id, tag) { const n = new FakeNode(tag || "div"); n.id = id; n.attrs.id = id; __byId[id] = n; return n; }
let __selection = { isCollapsed: true, anchorNode: null, focusNode: null, toString: () => "" };
const window = {
  setTimeout: (f, ms) => { __timers.push([f, ms]); return __timers.length; },
  clearTimeout: () => {},
  getSelection: () => __selection,
  location: { origin: "http://127.0.0.1:1" },
};
const sessionStorage = { _v: {}, getItem(k) { return k in this._v ? this._v[k] : null; }, setItem(k, v) { this._v[k] = v; }, removeItem(k) { delete this._v[k]; } };
const HOST_LABEL = "127.0.0.1:1";
function announce(msg) { __announced.push(String(msg)); }
"""


def run_js(*, functions: list[str] | tuple[str, ...] = (), body: str, prelude: str = "") -> dict:
    """Run a snippet against the page's functions; ``body`` fills the object ``out`` that is returned."""
    script = _page_script()
    parts = [FAKE_DOM, prelude, _pure_block(script)]
    for name in dict.fromkeys(["cleanText", "cleanMultilineText", *functions]):
        parts.append(_extract_function(script, name))
    parts.append("(async () => { const out = {};\n" + body + "\nconsole.log(JSON.stringify(out)); })()"
                 ".catch((e) => { console.log('ERR ' + (e && e.stack)); process.exit(1); });")
    with tempfile.TemporaryDirectory(prefix="r4ui-") as td:
        path = Path(td) / "t.js"
        path.write_text("\n".join(parts), encoding="utf-8")
        proc = subprocess.run([NODE, str(path)], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 or proc.stdout.startswith("ERR"):
        raise AssertionError(f"node failed ({proc.returncode}): {proc.stdout[-1500:]} {proc.stderr[-1500:]}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


STATE_PRELUDE = r"""
const state = {
  signedIn: true, sessionExpired: false, autoRefresh: true, sessionToken: "tok",
  lastOverview: { grants: [], providers: [] }, serverOffsetMs: 0,
  armedRevokeId: null, armedRevokeAt: 0, armedRevokeTimer: null,
  armedRotateId: null, armedRotateAt: 0, armedRotateTimer: null,
  armedLiveId: null, armedLiveAt: 0, armedLiveTimer: null,
  armedRemoveProvider: null, armedRemoveAt: 0, armedRemoveTimer: null,
  armedRulesLiveKey: null, armedRulesLiveAt: 0, armedRulesLiveTimer: null,
  armedCreateLiveKey: null, armedCreateLiveAt: 0, armedCreateLiveTimer: null,
  pendingGrantIds: new Set(), pendingRotateIds: new Set(), pendingRemoveProviders: new Set(),
  editingAllowlistId: null, editingAllowlistDraft: "", editingPolicyRulesDraft: "", editingAllowlistError: null,
  providerToolsCache: new Map(), providerFeedback: new Map(), toolsShown: new Map(),
  dirtyGrants: false, dirtyProviders: false, dirtyAudit: false,
  lastGrantsJson: null, lastProvidersJson: null, lastAuditJson: null,
  shownGrantRows: [], shownProviderRows: [], shownAuditRows: [],
  signOutWarning: null, allowDynamicProviders: true,
  expandedAuditKeys: new Set(), pendingGrantProviders: new Map(), pendingRefreshProviders: new Set(), pendingOAuthProviders: new Set(),
};
const __calls = [];
async function apiFetch(path, opts) { __calls.push([(opts && opts.method) || "GET", path, (opts && opts.body) || ""]); return { token: "t" }; }
async function refreshNow() {}
function showConnectionError(m) { __calls.push(["conn-error", m]); }
function renderGrants() { __calls.push(["renderGrants"]); }
function renderProviders() { __calls.push(["renderProviders"]); }
function grantDisplayName(g) { return g.name || g.grant_id; }
function showMintedUrl() {}
function clearProviderFeedback() {}
function providerRefreshKey(p) { return p.provider + "::" + (p.owner || ""); }
const mode_dummy = 0;
"""


@SKIP_NODE
class MarkerTests(unittest.TestCase):
    """U18: invisible characters are shown, never silently dropped."""

    REQUIRED = [
        0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x180B, 0x180C, 0x180D, 0x180E, 0x2028, 0x2029,
        0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x206A, 0x2800, 0x3164, 0xFE00, 0xFE0F, 0xFFA0,
        0xFFF9, 0xE0041, 0x200B, 0x200D, 0x202E, 0x061C, 0xFEFF, 0x0000, 0x007F, 0x0085, 0x00A0,
    ]

    def test_every_listed_character_gets_a_visible_marker(self) -> None:
        cps = self.REQUIRED
        out = run_js(
            body="out.r = " + json.dumps(cps) + ".map((c) => markText('a' + String.fromCodePoint(c) + 'b', 200, false));"
        )
        for cp, text in zip(cps, out["r"]):
            hex_ = f"{cp:04X}"
            self.assertEqual(text, f"a\u2039U+{hex_}\u203ab", f"U+{hex_} must be marked, got {text!r}")

    def test_marked_text_keeps_tabs_as_spaces_and_respects_the_cap(self) -> None:
        out = run_js(
            body=r"""
out.tab = markText("a\tb\nc", 50, false);
out.multi = markText("a\tb\nc", 50, true);
out.nullish = [markText(null, 5, false), markText(undefined, 5, false)];
out.cap = markText("x".repeat(500), 20, false);
const capped = markText("ab" + "\u200b".repeat(10), 8, false);
out.capped = capped;
out.capNoHalfMarker = !/‹[^›]*$/.test(capped.replace(/…$/, ""));
out.clean = cleanText("hostile\u2060name", 50);
out.cleanMulti = cleanMultilineText("l1\nl2\u202e", 50);
"""
        )
        self.assertEqual(out["tab"], "a b c")
        self.assertEqual(out["multi"], "a\tb\nc")
        self.assertEqual(out["nullish"], ["", ""])
        self.assertEqual(len(out["cap"]), 20)
        self.assertTrue(out["cap"].endswith("…"))
        self.assertTrue(out["capNoHalfMarker"], out["capped"])
        self.assertEqual(out["clean"], "hostile\u2039U+2060\u203aname")
        self.assertEqual(out["cleanMulti"], "l1\nl2\u2039U+202E\u203a")

    def test_cleantext_default_cap_is_applied(self) -> None:
        # cleanText and cleanMultilineText are the page's only text sinks: the caps must hold
        out = run_js(body="""
out.a = cleanText("y".repeat(1000)).length;
out.b = cleanMultilineText("y".repeat(10000)).length;
out.c = cleanText("y".repeat(1000), 30).length;
""")
        self.assertEqual((out["a"], out["b"], out["c"]), (160, 4096, 30))

    def test_draft_problem_refuses_invisible_characters_and_leftover_markers(self) -> None:
        out = run_js(
            body=r"""
out.clean = draftProblem("hostile__*, linear__list_*");
out.zw = draftProblem("hostile__plain\u200b_delete");
out.marker = draftProblem("hostile__plain\u2039U+200B\u203a_delete");
out.nl = draftProblem("a=live\nb=deny");
"""
        )
        self.assertIsNone(out["clean"])
        self.assertIn("invisible", out["zw"])
        self.assertIn("U+200B", out["zw"])
        self.assertIn("marker", out["marker"])
        self.assertIsNone(out["nl"])

    def test_deny_rule_with_zero_width_space_is_shown_with_the_marker(self) -> None:
        # c8_spoof: the rule pill must not look like the correct rule
        out = run_js(body=r"""
out.shown = cleanText("hostile__plain_delete\u200b_thing", 160) + " → deny";
out.looksEqual = out.shown === "hostile__plain_delete_thing → deny";
""")
        self.assertFalse(out["looksEqual"])
        self.assertIn("U+200B", out["shown"])


@SKIP_NODE
class ConfirmationTests(unittest.TestCase):
    """U10: double activation, keyboard focus, and the paths to Live."""

    def test_decision_function(self) -> None:
        out = run_js(body="""
out.first = confirmClickDecision(null, "g1", 0, 1000, 400);
out.other = confirmClickDecision("g2", "g1", 900, 1000, 400);
out.dbl = confirmClickDecision("g1", "g1", 900, 1000, 400);
out.edge = confirmClickDecision("g1", "g1", 600, 1000, 400);
out.late = confirmClickDecision("g1", "g1", 500, 1000, 400);
out.badTime = confirmClickDecision("g1", "g1", NaN, 1000, 400);
""")
        self.assertEqual(
            (out["first"], out["other"], out["dbl"], out["edge"], out["late"], out["badTime"]),
            ("arm", "arm", "ignore", "confirm", "confirm", "ignore"),
        )

    def _grant_prelude(self) -> str:
        return STATE_PRELUDE + """
const g = { grant_id: "gr_1", name: "one", mode: "readonly", policy_rules: [] };
state.lastOverview.grants = [g];
"""

    def test_revoke_double_click_sends_nothing_and_a_deliberate_second_click_works(self) -> None:
        out = run_js(
            functions=["focusArmedControl", "revokeGrant"],
            prelude=self._grant_prelude(),
            body="""
await revokeGrant("gr_1");            // first click arms
out.armed = state.armedRevokeId;
__now += 50;
await revokeGrant("gr_1");            // double click: ignored
out.afterDouble = __calls.filter((c) => c[0] === "DELETE").length;
out.stillArmed = state.armedRevokeId;
__now += 500;
await revokeGrant("gr_1");            // deliberate click
out.afterDeliberate = __calls.filter((c) => c[0] === "DELETE").map((c) => c[1]);
""",
        )
        self.assertEqual(out["armed"], "gr_1")
        self.assertEqual(out["afterDouble"], 0)
        self.assertEqual(out["stillArmed"], "gr_1")
        self.assertEqual(out["afterDeliberate"], ["/admin/grants/gr_1"])

    def test_rotate_double_click_sends_nothing(self) -> None:
        out = run_js(
            functions=["focusArmedControl", "rotateGrant"],
            prelude=self._grant_prelude(),
            body="""
await rotateGrant(g);
__now += 60;
await rotateGrant(g);
out.afterDouble = __calls.filter((c) => c[0] === "POST").length;
__now += 500;
await rotateGrant(g);
out.afterDeliberate = __calls.filter((c) => c[0] === "POST").map((c) => c[1]);
""",
        )
        self.assertEqual(out["afterDouble"], 0)
        self.assertEqual(out["afterDeliberate"], ["/admin/grants/gr_1/rotate"])

    def test_remove_provider_double_click_sends_nothing(self) -> None:
        out = run_js(
            functions=["focusArmedControl", "removeProvider"],
            prelude=STATE_PRELUDE,
            body="""
const p = { provider: "prov", owner: "local" };
await removeProvider(p);
__now += 100;
await removeProvider(p);
out.afterDouble = __calls.filter((c) => c[0] === "DELETE").length;
__now += 450;
await removeProvider(p);
out.afterDeliberate = __calls.filter((c) => c[0] === "DELETE").map((c) => c[1]);
""",
        )
        self.assertEqual(out["afterDouble"], 0)
        self.assertEqual(out["afterDeliberate"], ["/admin/providers/prov"])

    def test_keyboard_focus_moves_to_the_confirmation_control(self) -> None:
        out = run_js(
            functions=["focusArmedControl", "revokeGrant"],
            prelude=self._grant_prelude() + """
const confirmBtn = new FakeNode("button"); confirmBtn.dataset.grantId = "gr_1"; confirmBtn.dataset.action = "revoke";
document.querySelectorAll = (sel) => (sel.includes('data-action="revoke"') ? [confirmBtn] : []);
""",
            body="""
await revokeGrant("gr_1");
out.focusOnConfirm = document.activeElement === confirmBtn;
""",
        )
        self.assertTrue(out["focusOnConfirm"])

    def test_live_button_confirmation_ignores_a_fast_second_activation(self) -> None:
        # armLiveConfirmation + the Confirm Live handler share the guard
        out = run_js(
            functions=["focusArmedControl", "clearArmedLive", "armLiveConfirmation"],
            prelude=self._grant_prelude() + "const LIVE_CONFIRM_TTL_MS = 6000;",
            body="""
armLiveConfirmation(g);
out.armed = state.armedLiveId;
out.decisionFast = confirmClickDecision(state.armedLiveId, "gr_1", state.armedLiveAt, __now + 20, CONFIRM_GUARD_MS);
out.decisionSlow = confirmClickDecision(state.armedLiveId, "gr_1", state.armedLiveAt, __now + 600, CONFIRM_GUARD_MS);
""",
        )
        self.assertEqual(out["armed"], "gr_1")
        self.assertEqual((out["decisionFast"], out["decisionSlow"]), ("ignore", "confirm"))

    def test_rules_that_make_a_grant_live_ask_first(self) -> None:
        prelude = self._grant_prelude() + """
const LIVE_CONFIRM_TTL_MS = 6000;
function parsePolicyRulesText(t) { return { rules: t.split("\\n").filter(Boolean).map((l) => ({ match: l.split("=")[0], mode: l.split("=")[1] })), error: null }; }
"""
        out = run_js(
            functions=["focusArmedControl", "saveGrantAllowlistAndRules"],
            prelude=prelude,
            body="""
await saveGrantAllowlistAndRules("gr_1", "hostile__*", "*=live");
out.afterFirst = __calls.filter((c) => c[0] === "PATCH").length;
out.warning = state.editingAllowlistError;
__now += 40;
await saveGrantAllowlistAndRules("gr_1", "hostile__*", "*=live");
out.afterFast = __calls.filter((c) => c[0] === "PATCH").length;
__now += 600;
await saveGrantAllowlistAndRules("gr_1", "hostile__*", "*=live");
out.afterSecond = __calls.filter((c) => c[0] === "PATCH").map((c) => JSON.parse(c[2]).policy_rules);
// rules that do not reach Live go straight through
__calls.length = 0;
await saveGrantAllowlistAndRules("gr_1", "hostile__*", "*=readonly");
out.plain = __calls.filter((c) => c[0] === "PATCH").length;
""",
        )
        self.assertEqual(out["afterFirst"], 0)
        self.assertIn("LIVE", out["warning"])
        self.assertEqual(out["afterFast"], 0)
        self.assertEqual(out["afterSecond"], [[{"match": "*", "mode": "live"}]])
        self.assertEqual(out["plain"], 1)

    def test_rules_decision_table(self) -> None:
        out = run_js(body="""
// r6 (V7): rulesNeedLiveConfirm was replaced by liveSaveNeedsConfirm(stored, patch); t2 now asks (rules changed on a live grant).
const rulesNeedLiveConfirm = (mode, oldRules, newRules) => liveSaveNeedsConfirm({ mode, policy_rules: oldRules }, { policy_rules: newRules });
out.t1 = rulesNeedLiveConfirm("readonly", [], [{match: "*", mode: "live"}]);
out.t2 = rulesNeedLiveConfirm("live", [], [{match: "*", mode: "live"}]);
out.t3 = rulesNeedLiveConfirm("shadow", [{match: "a__*", mode: "live"}], [{match: "a__*", mode: "live"}]);
out.t4 = rulesNeedLiveConfirm("shadow", [{match: "a__*", mode: "live"}], [{match: "b__*", mode: "live"}]);
out.t5 = rulesNeedLiveConfirm("readonly", [], [{match: "*", mode: "deny"}]);
out.n1 = newGrantNeedsLiveConfirm("live", []);
out.n2 = newGrantNeedsLiveConfirm("shadow", [{match: "*", mode: "live"}]);
out.n3 = newGrantNeedsLiveConfirm("shadow", []);
""")
        self.assertEqual([out[k] for k in ("t1", "t2", "t3", "t4", "t5")], [True, True, False, True, False])
        self.assertEqual([out[k] for k in ("n1", "n2", "n3")], [True, True, False])

    def test_new_grant_in_live_mode_asks_first(self) -> None:
        prelude = STATE_PRELUDE + """
const formError = __mk("form-error"); const __sub = __mk("btn-dialog-submit", "button"); __sub.textContent = "Create Grant";
const LIVE_CONFIRM_TTL_MS = 6000;
"""
        out = run_js(
            functions=["disarmCreateLive", "gateNewGrantLive"],
            prelude=prelude,
            body="""
const payload = { mode: "live", name: "x" };
out.first = gateNewGrantLive(payload, "live", []);
out.button = __sub.textContent;
out.notice = formError.textContent;
__now += 30;
out.fast = gateNewGrantLive(payload, "live", []);
__now += 600;
out.second = gateNewGrantLive(payload, "live", []);
out.shadow = gateNewGrantLive({ mode: "shadow" }, "shadow", []);
state.armedCreateLiveKey = null;
out.liveRule = gateNewGrantLive({ mode: "shadow", r: 1 }, "shadow", [{ match: "*", mode: "live" }]);
""",
        )
        self.assertFalse(out["first"])
        self.assertEqual(out["button"], "Confirm Live grant")
        self.assertIn("LIVE", out["notice"])
        self.assertFalse(out["fast"])
        self.assertTrue(out["second"])
        self.assertTrue(out["shadow"])
        self.assertFalse(out["liveRule"])


@SKIP_NODE
class FrozenSectionTests(unittest.TestCase):
    """U10: a deferred render must be visible, and the freeze must be narrow."""

    def test_freeze_decision_is_narrow(self) -> None:
        out = run_js(body="""
const base = { activeInside: false, activeTag: "", activeEditable: false, selectionText: false, selectionAnchorInside: false, selectionFocusInside: false };
out.summary = sectionFreezeDecision(Object.assign({}, base, { activeInside: true, activeTag: "SUMMARY" }));
out.input = sectionFreezeDecision(Object.assign({}, base, { activeInside: true, activeTag: "INPUT" }));
out.textarea = sectionFreezeDecision(Object.assign({}, base, { activeInside: true, activeTag: "TEXTAREA" }));
out.button = sectionFreezeDecision(Object.assign({}, base, { activeInside: true, activeTag: "BUTTON" }));
out.selectAll = sectionFreezeDecision(Object.assign({}, base, { selectionText: true, selectionAnchorInside: false, selectionFocusInside: false }));
out.overlap = sectionFreezeDecision(Object.assign({}, base, { selectionText: true, selectionAnchorInside: true, selectionFocusInside: false }));
out.inside = sectionFreezeDecision(Object.assign({}, base, { selectionText: true, selectionAnchorInside: true, selectionFocusInside: true }));
out.none = sectionFreezeDecision(base);
""")
        self.assertEqual(
            [out[k] for k in ("summary", "input", "textarea", "button", "selectAll", "overlap", "inside", "none")],
            [False, True, True, True, False, False, True, False],
        )

    def test_dom_wrapper_reads_the_real_focus_and_selection(self) -> None:
        out = run_js(
            functions=["sectionHasFocusOrSelection"],
            body="""
const container = new FakeNode("div");
const summary = new FakeNode("summary"); container.appendChild(summary);
const input = new FakeNode("input"); container.appendChild(input);
const outside = new FakeNode("p");
document.activeElement = summary; out.summary = sectionHasFocusOrSelection(container);
document.activeElement = input; out.input = sectionHasFocusOrSelection(container);
document.activeElement = document.body;
__selection = { isCollapsed: false, anchorNode: document.body, focusNode: document.body, toString: () => "all of it" };
out.selectAll = sectionHasFocusOrSelection(container);
__selection = { isCollapsed: false, anchorNode: input, focusNode: summary, toString: () => "some" };
out.selectInside = sectionHasFocusOrSelection(container);
""",
        )
        self.assertFalse(out["summary"])
        self.assertTrue(out["input"])
        self.assertFalse(out["selectAll"])
        self.assertTrue(out["selectInside"])

    def test_render_decision_and_pending_count(self) -> None:
        out = run_js(body="""
out.same = renderDecision({ force: false, sameSnapshot: true, frozen: true });
out.defer = renderDecision({ force: false, sameSnapshot: false, frozen: true });
out.render = renderDecision({ force: false, sameSnapshot: false, frozen: false });
out.force = renderDecision({ force: true, sameSnapshot: false, frozen: true });
out.count = pendingChangeCount([["a", "1"], ["b", "1"], ["c", "1"]], [["a", "1"], ["b", "2"], ["d", "1"]]);
out.zero = pendingChangeCount([["a", "1"]], [["a", "1"]]);
out.text1 = pausedStripText(1); out.text3 = pausedStripText(3); out.text0 = pausedStripText(0);
""")
        self.assertEqual((out["same"], out["defer"], out["render"], out["force"]), ("countdowns", "defer", "render", "render"))
        self.assertEqual(out["count"], 3)  # b changed, c removed, d added
        self.assertEqual(out["zero"], 0)
        self.assertIn("Paused: 1 change pending", out["text1"])
        self.assertIn("Paused: 3 changes pending", out["text3"])
        self.assertIn("Paused", out["text0"])

    def _render_prelude(self) -> str:
        return STATE_PRELUDE + r"""
const container = __mk("grants-container"); const holder = new FakeNode("section"); holder.appendChild(container);
__mk("grants-count"); __mk("providers-count");
const pcontainer = __mk("providers-container"); const pholder = new FakeNode("section"); pholder.appendChild(pcontainer);
let __frozen = false; const __strips = [];
function sectionHasFocusOrSelection() { return __frozen; }
function setPausedStrip(kind, anchor, n) { __strips.push([kind, n]); }
function updateGrantCountdownsInPlace() { __calls.push(["countdowns"]); }
function updateProviderCountdownsInPlace() { __calls.push(["countdowns"]); }
function registeredProviderNames() { return []; }
function remainingSeconds() { return null; }
function providerBadgeInfo() { return { cls: "", sym: "", label: "" }; }
"""

    def test_frozen_grants_section_reports_pending_changes(self) -> None:
        out = run_js(
            functions=["grantsSnapshotJson", "grantSnapshotRow", "grantRowSigs", "renderGrants"],
            prelude=self._render_prelude(),
            body="""
const live = { grant_id: "g1", name: "shadow-one", mode: "live", effective_mode: "live" };
const shadow = Object.assign({}, live, { mode: "shadow", effective_mode: "shadow" });
state.lastGrantsJson = grantsSnapshotJson([shadow]);   // what the page shows now: Shadow
state.shownGrantRows = grantRowSigs([shadow]);
__frozen = true;
renderGrants([live], false);                        // server now says live; the section is frozen
out.strips = __strips.slice();
out.dirty = state.dirtyGrants;
out.stillOld = state.shownGrantRows.length === 1 && JSON.parse(state.shownGrantRows[0][1]).mode;
__frozen = false; __strips.length = 0;
try { renderGrants([live], false); } catch (e) { out.renderThrew = true; }   // the fake DOM cannot finish the card; the decision is what counts
out.after = __strips.slice();
out.shownNow = JSON.parse(state.shownGrantRows[0][1]).mode;
""",
        )
        self.assertEqual(out["strips"], [["grants", 1]], "a deferred render must report one pending change")
        self.assertTrue(out["dirty"])
        self.assertEqual(out["stillOld"], "shadow")
        self.assertEqual(out["after"], [["grants", None]])
        self.assertEqual(out["shownNow"], "live")

    def test_frozen_providers_section_reports_pending_changes(self) -> None:
        out = run_js(
            functions=["providersSnapshotJson", "providerSnapshotRow", "providerRowSigs", "renderProviders", "providerToolCounts"],
            prelude=self._render_prelude(),
            body="""
const a = { provider: "a", owner: "local", status: "ok" };
const b = { provider: "zeta", owner: "local", status: "ok" };
state.lastProvidersJson = providersSnapshotJson([a, b]);
state.shownProviderRows = providerRowSigs([a, b]);
__frozen = true;
renderProviders([a], false);                         // zeta was removed on the server
out.strips = __strips.slice();
out.dirty = state.dirtyProviders;
""",
        )
        self.assertEqual(out["strips"], [["providers", 1]])
        self.assertTrue(out["dirty"])


@SKIP_NODE
class AuditSummaryTests(unittest.TestCase):
    def test_summary_formatting_treats_every_field_as_hostile(self) -> None:
        out = run_js(body=r"""
out.ok = formatSummaryEntry({ decision: "summary", summary_of: "denied", reason: "rate_limited", count: 37,
  first_ts: 100, last_ts: 160, tools: ["a__x", "b__y"] });
out.hostile = formatSummaryEntry({ decision: "summary", summary_of: "<img src=x onerror=1>\u202e", reason: "evil\u200b",
  count: "9".repeat(40), first_ts: "x", last_ts: {}, tools: { "t\u2060": 5, "<b>": 1 } });
out.badCount = formatSummaryEntry({ decision: "summary", count: -3, tools: 7 });
out.notSummary = formatSummaryEntry({ decision: "denied" });
out.many = formatSummaryEntry({ decision: "summary", count: 2, tools: ["a","b","c","d","e","f","g"] }).tools;
out.one = formatSummaryEntry({ decision: "summary", summary_of: "denied", count: 1 }).title;
out.oneNoKind = formatSummaryEntry({ decision: "summary", count: 1 }).title;
out.zero = formatSummaryEntry({ decision: "summary", summary_of: "denied", count: 0 }).title;
""")
        self.assertEqual(out["one"], "1 denied call summarised")
        self.assertEqual(out["oneNoKind"], "1 call summarised")
        self.assertEqual(out["zero"], "0 denied calls summarised")
        self.assertEqual(out["ok"]["title"], "37 denied calls summarised")
        self.assertEqual(out["ok"]["reason"], "rate limited")
        self.assertEqual(out["ok"]["tools"], "a__x, b__y")
        self.assertEqual((out["ok"]["firstTs"], out["ok"]["lastTs"]), (100, 160))
        self.assertIn("U+202E", out["hostile"]["title"])
        self.assertIn("U+200B", out["hostile"]["reason"])
        self.assertIn("U+2060", out["hostile"]["tools"])
        self.assertIsNone(out["hostile"]["firstTs"])
        self.assertTrue(out["hostile"]["title"].endswith("summarised"))
        self.assertIn("Some", out["badCount"]["title"])
        self.assertIsNone(out["notSummary"])
        self.assertIn("2 more", out["many"])

    def test_audit_table_shows_a_summary_row_not_a_broken_row(self) -> None:
        prelude = STATE_PRELUDE + r"""
const tbody = __mk("audit-tbody", "tbody"); const wrap = new FakeNode("div"); wrap.className = "table-wrapper"; wrap.appendChild(tbody);
__mk("audit-count");
function hasActiveAuditFilters() { return false; }
function matchesAuditEntryClientSide() { return true; }
function setPausedStrip() {}
function sectionHasFocusOrSelection() { return false; }
function modeBadgeClass() { return ""; }
function modeLabel(m) { return String(m); }
"""
        out = run_js(
            functions=["el", "formatClock", "decisionBadgeInfo", "auditRowKey", "renderAudit"],
            prelude=prelude,
            body=r"""
renderAudit([
  { ts: 100, decision: "denied", tool: "a__x", method: "tools/call", reason: "nope" },
  { ts: 200, decision: "summary", summary_of: "denied", reason: "day_share_exceeded", count: 37,
    first_ts: 150, last_ts: 199, tools: ["a__x", "b__\u200by"], arguments: { x: 1 } },
], false, true);
out.rows = tbody.children.map((tr) => tr.children.map((c) => c.textContent));
out.cellCounts = tbody.children.map((tr) => tr.children.length);
""",
        )
        self.assertEqual(out["cellCounts"], [9, 9])
        summary = out["rows"][1]
        self.assertIn("Summary", summary[1])
        self.assertIn("37 denied calls summarised", " ".join(summary))
        self.assertIn("daily share exceeded", summary[7])
        self.assertIn("U+200B", summary[7])


@SKIP_NODE
class SessionHandlingTests(unittest.TestCase):
    def test_failed_sign_out_keeps_the_session_and_says_so(self) -> None:
        prelude = STATE_PRELUDE + r"""
__mk("btn-logout", "button"); __mk("btn-logout-all", "button");
sessionStorage.setItem("bouncer-session", "tok");
function readStoredSessionToken() { return sessionStorage.getItem("bouncer-session"); }
function syncAutoRefreshTimer() {}
function clearMintedBanner() {}
let __gate = [];
function showAuthGate(o) { __gate.push(o); sessionStorage.removeItem("bouncer-session"); }
let __fetchMode = "500";
async function fetch(url, o) {
  if (__fetchMode === "net") throw new TypeError("Failed to fetch");
  const status = __fetchMode === "200" ? 200 : (__fetchMode === "401" ? 401 : 500);
  return { ok: status >= 200 && status < 300, status, json: async () => ({ error: "boom internal", revoked_count: 2 }) };
}
"""
        out = run_js(
            functions=["performLogout"],
            prelude=prelude,
            body="""
await performLogout(false);
out.s500 = { gate: __gate.length, stored: sessionStorage.getItem("bouncer-session"), warn: state.signOutWarning };
__fetchMode = "net"; __gate = [];
await performLogout(false);
out.net = { gate: __gate.length, stored: sessionStorage.getItem("bouncer-session") };
__fetchMode = "200"; __gate = [];
await performLogout(false);
out.ok = { gate: __gate.length, stored: sessionStorage.getItem("bouncer-session"), warn: state.signOutWarning };
sessionStorage.setItem("bouncer-session", "tok"); __fetchMode = "401"; __gate = [];
await performLogout(false);
out.s401 = { gate: __gate.length };
""",
        )
        self.assertEqual(out["s500"]["gate"], 0, "the page must not show 'signed out' after a failed sign-out")
        self.assertEqual(out["s500"]["stored"], "tok", "the token stays until the server confirms")
        self.assertIn("still active", out["s500"]["warn"])
        self.assertIn("Sign out everywhere", out["s500"]["warn"])
        self.assertEqual(out["net"], {"gate": 0, "stored": "tok"})
        self.assertEqual(out["ok"]["gate"], 1)
        self.assertIsNone(out["ok"]["stored"])
        self.assertIsNone(out["ok"]["warn"])
        self.assertEqual(out["s401"]["gate"], 1, "a 401 means the server already dropped the session")

    def test_sign_out_outcome_table(self) -> None:
        out = run_js(body="""
out.r = [signOutOutcome(200, false), signOutOutcome(204, false), signOutOutcome(401, false),
         signOutOutcome(500, false), signOutOutcome(403, false), signOutOutcome(undefined, true), signOutOutcome(200, true)];
""")
        self.assertEqual(out["r"], ["clear", "clear", "clear", "keep", "keep", "keep", "keep"])

    def test_upstream_needs_auth_401_does_not_sign_the_owner_out(self) -> None:
        prelude = STATE_PRELUDE + r"""
const __expired = [];
function handleSessionExpired(why) { __expired.push(why === undefined ? "expired" : why); }
function readStoredSessionToken() { return "tok"; }
let __reply = { status: 401, body: { error: "upstream wants login", needs_auth: true } };
async function fetch() { return { ok: false, status: __reply.status, json: async () => __reply.body }; }
class Headers { constructor() { this.m = {}; } set(k, v) { this.m[k] = v; } has(k) { return k in this.m; } }
"""
        out = run_js(
            functions=["apiFetch"],
            prelude=prelude,
            body="""
let err1 = null; try { await apiFetch("/admin/providers/x/tools"); } catch (e) { err1 = e; }
out.needsAuth = { expired: __expired.slice(), flag: !!(err1 && err1.needsAuth), session: !!(err1 && err1.sessionExpired) };
__expired.length = 0; __reply = { status: 401, body: { error: "unauthorized" } };
let err2 = null; try { await apiFetch("/admin/overview"); } catch (e) { err2 = e; }
out.plain = { expired: __expired.slice(), session: !!(err2 && err2.sessionExpired) };
__expired.length = 0; __reply = { status: 401, body: { error: "session replaced", reason: "session_evicted" } };
try { await apiFetch("/admin/overview"); } catch (e) {}
out.evicted = __expired.slice();
""",
        )
        self.assertEqual(out["needsAuth"], {"expired": [], "flag": True, "session": False})
        self.assertEqual(out["plain"], {"expired": ["expired"], "session": True})
        self.assertEqual(out["evicted"], ["evicted"], "an evicted tab must be told why")

    def test_session_expired_text_names_the_eviction(self) -> None:
        prelude = STATE_PRELUDE + r"""
const __gate = [];
function showAuthGate(o) { __gate.push(o); }
"""
        out = run_js(
            functions=["handleSessionExpired"],
            prelude=prelude,
            body="""
handleSessionExpired("evicted"); handleSessionExpired();
out.gate = __gate;
""",
        )
        evicted, plain = out["gate"]
        self.assertIn("more than 32", evicted["errorMessage"])
        self.assertEqual(evicted["badgeLabel"], "Session replaced")
        self.assertNotIn("more than 32", plain["errorMessage"])


@SKIP_NODE
class ToolsDrawerTests(unittest.TestCase):
    def test_two_thousand_tools_are_rendered_in_pages(self) -> None:
        out = run_js(body="""
const first = pageSlice(2000, 0, TOOLS_PAGE_SIZE);
const second = pageSlice(2000, first.nextShown, TOOLS_PAGE_SIZE);
const small = pageSlice(43, 0, TOOLS_PAGE_SIZE);
const last = pageSlice(2000, 1950, TOOLS_PAGE_SIZE);
out.first = first; out.second = second; out.small = small; out.last = last;
""")
        self.assertEqual(out["first"]["visible"], 100)
        self.assertEqual(out["first"]["remaining"], 1900)
        self.assertEqual(out["second"]["visible"], 200)
        self.assertEqual(out["small"], {"visible": 43, "remaining": 0, "nextShown": 43})
        self.assertEqual(out["last"]["visible"], 1950)

    def test_drawer_builds_one_page_of_nodes_and_a_more_button(self) -> None:
        prelude = STATE_PRELUDE + r"""
function paintToolsDrawerBody() { __calls.push(["paint"]); }
function loadProviderTools() {}
const p = { provider: "big", owner: "local" };
const tools = []; for (let i = 0; i < 2000; i++) tools.push({ name: "t" + i, is_read_only: i % 2 === 0, reason: "r" });
state.providerToolsCache.set(providerRefreshKey(p), { signature: "s", tools, loading: false, error: null, discoveryError: null });
"""
        out = run_js(
            functions=["el", "buildToolsDrawerContent"],
            prelude=prelude,
            body="""
const frag = buildToolsDrawerContent(p, "s");
const count = (n) => 1 + n.children.reduce((a, c) => a + count(c), 0);
out.rows = frag.querySelectorAll(".tool-detail-row").length;
out.nodes = count(frag);
const more = frag.querySelectorAll("button")[0];
out.moreText = more.textContent;
more.listeners.click[0]();
out.shownAfter = state.toolsShown.get(providerRefreshKey(p));
""",
        )
        self.assertEqual(out["rows"], 100)
        self.assertLess(out["nodes"], 1500, "2,000 tools must not create 21,000 nodes at once")
        self.assertEqual(out["moreText"], "Show 100 more")
        self.assertEqual(out["shownAfter"], 200)

    def test_cached_tools_label(self) -> None:
        out = run_js(body="""
out.cached = discoveryPrefix(12, false);
out.cachedEvenIfAuth = discoveryPrefix(3, true);
out.needsSignIn = discoveryPrefix(0, true);
out.none = discoveryPrefix(0, false);
""")
        self.assertIn("serving cached tools", out["cached"])
        self.assertIn("serving cached tools", out["cachedEvenIfAuth"])
        self.assertIn("needs sign-in", out["needsSignIn"])
        self.assertIn("no cached tools", out["none"])


class SessionServerTests(unittest.TestCase):
    """U22 on a real server: eviction audit line and reason, sign out everywhere cancels login codes, favicon paths."""

    def setUp(self) -> None:
        self.sock_dir = Path(tempfile.mkdtemp(prefix="r4u-", dir="/tmp"))
        os.chmod(self.sock_dir, 0o700)
        self.sock = self.sock_dir / "b.sock"
        self.server = BouncerServer(
            "127.0.0.1", 0, admin_secret="adm_fake_test_value", providers=[], enable_ui=True, socket_path=self.sock
        )
        self.server.start_background()
        self.port = self.server.server_address[1]
        self.assertNotEqual(self.port, 8090)
        self.origin = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.sock_dir, ignore_errors=True)

    def _req(self, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict, bytes]:
        parsed = urlsplit(self.origin)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
        headers = {"Origin": self.origin}
        if token:
            headers["Authorization"] = "Bearer " + token
        raw = None
        if body is not None:
            raw = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=raw, headers=headers)
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def _new_code(self) -> str:
        st, body = _unix_json(self.sock, "POST", "/admin/ui/login-code", {})
        self.assertEqual(st, 200)
        assert body is not None
        return body["code"]

    def _login(self) -> str:
        st, _, raw = self._req("POST", "/admin/session/exchange", {"code": self._new_code()})
        self.assertEqual(st, 200)
        return json.loads(raw)["session_token"]

    def _audit(self) -> list[dict]:
        st, body = _unix_json(self.sock, "GET", "/admin/audit?limit=500")
        self.assertEqual(st, 200)
        assert body is not None
        return body["entries"]

    def test_33rd_session_evicts_the_oldest_with_an_audit_line_and_a_reason(self) -> None:
        tokens = [self._login() for _ in range(33)]
        evictions = [e for e in self._audit() if e.get("method") == "admin/session_evicted"]
        self.assertEqual(len(evictions), 1, "evicting the oldest session must leave one audit line")
        self.assertIn("limit", evictions[0]["reason"])
        st_old, _, raw_old = self._req("GET", "/admin/health", token=tokens[0])
        self.assertEqual(st_old, 401)
        body = json.loads(raw_old)
        self.assertEqual(body.get("reason"), "session_evicted")
        self.assertIn("32", body["error"])
        st_new, _, _ = self._req("GET", "/admin/health", token=tokens[-1])
        self.assertEqual(st_new, 200)
        # a token that never existed gets the plain answer
        st_bad, _, raw_bad = self._req("GET", "/admin/health", token="not-a-session")
        self.assertEqual(st_bad, 401)
        self.assertNotIn("reason", json.loads(raw_bad))

    def test_sign_out_everywhere_cancels_pending_login_codes(self) -> None:
        token = self._login()
        pending = [self._new_code() for _ in range(3)]
        st, _, raw = self._req("POST", "/admin/logout?all=1", {"all": True}, token=token)
        self.assertEqual(st, 200)
        reply = json.loads(raw)
        self.assertEqual(reply["login_codes_cancelled"], 3)
        for code in pending:
            st_ex, _, _ = self._req("POST", "/admin/session/exchange", {"code": code})
            self.assertEqual(st_ex, 401, "a code minted before 'sign out everywhere' must not work after it")
        # a code minted afterwards works
        fresh = self._new_code()
        st_ok, _, _ = self._req("POST", "/admin/session/exchange", {"code": fresh})
        self.assertEqual(st_ok, 200)
        reasons = [e["reason"] for e in self._audit() if e.get("method") == "admin/logout"]
        self.assertTrue(any("login codes cancelled=3" in r for r in reasons), reasons)

    def test_single_sign_out_leaves_pending_login_codes_alone(self) -> None:
        token = self._login()
        code = self._new_code()
        st, _, _ = self._req("POST", "/admin/logout", {}, token=token)
        self.assertEqual(st, 200)
        st_ex, _, _ = self._req("POST", "/admin/session/exchange", {"code": code})
        self.assertEqual(st_ex, 200)

    def test_favicon_paths_with_a_query_string(self) -> None:
        for path, ctype in (
            ("/favicon.svg?v=2", "image/svg+xml"),
            ("/favicon.png?cache=bust&x=1", "image/png"),
            ("/favicon.ico?1", "image/x-icon"),
        ):
            st, headers, raw = self._req("GET", path)
            self.assertEqual(st, 200, path)
            self.assertTrue(headers["content-type"].startswith(ctype), (path, headers["content-type"]))
            self.assertGreater(len(raw), 50)

    def test_dashboard_page_keeps_the_nonce_policy_and_no_inline_sinks(self) -> None:
        st, headers, raw = self._req("GET", "/")
        self.assertEqual(st, 200)
        csp = headers.get("content-security-policy", "")
        self.assertIn("nonce-", csp)
        page = raw.decode("utf-8")
        self.assertNotIn("innerHTML", page)
        self.assertNotIn("insertAdjacentHTML", page)
        self.assertNotIn("document.write", page)
        self.assertIsNone(re.search(r"\son[a-z]+\s*=\s*[\"']", re.sub(r"<script.*?</script>", "", page, flags=re.S)))
        self.assertIn("BOUNCER-PURE-BEGIN", page)


if __name__ == "__main__":
    unittest.main()
