"""Round-6 Web UI fixes (V7, V8, V10, V12/U10): the page's own JavaScript is run under node.

Same method as ``tests/test_r4_ui.py`` (whose helpers are reused): the pure block and named functions are cut out of
the rendered page and run against a small fake DOM. Here the fake DOM is extended so that the real ``renderGrants``,
``setPausedStrip`` and the new-grant submit handler run, and the tests press the real buttons (their listeners).

Nothing here starts a browser. Without ``node`` the node tests are reported as skipped with a message.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from bouncer.ui import render_login_required_html
from tests import test_r4_ui as r4

SKIP_NODE = r4.SKIP_NODE

# Unicode default-ignorable code points (V8). Every one must be shown as a marker.
DEFAULT_IGNORABLE_RANGES = [
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
]


def _all_default_ignorable() -> list[int]:
    out: list[int] = []
    for a, b in DEFAULT_IGNORABLE_RANGES:
        out.extend(range(a, b + 1))
    return out


def _extract_listener(script: str, anchor: str) -> str:
    """Return the arrow function registered right after ``anchor`` (``...addEventListener("x", <here>);``)."""
    start = script.index(anchor) + len(anchor)
    i = script.index("{", start)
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
                return script[start : j + 1]
        j += 1
    raise AssertionError(f"unbalanced braces after {anchor!r}")


def _slice(script: str, begin: str, end: str) -> str:
    """The page source from ``begin`` up to (not including) ``end``."""
    a = script.index(begin)
    return script[a : script.index(end, a)]


def run_js(*, functions=(), body: str, prelude: str = "", extra: str = "") -> dict:
    """Like ``test_r4_ui.run_js`` with ``extra`` source (cut from the page) added after the named functions."""
    script = r4._page_script()
    parts = [r4.FAKE_DOM, DOM_PLUS, prelude, r4._pure_block(script)]
    for name in dict.fromkeys(["cleanText", "cleanMultilineText", *functions]):
        parts.append(r4._extract_function(script, name))
    parts.append(extra)
    parts.append("(async () => { const out = {};\n" + body + "\nconsole.log(JSON.stringify(out)); })()"
                 ".catch((e) => { console.log('ERR ' + (e && e.stack)); process.exit(1); });")
    with tempfile.TemporaryDirectory(prefix="r5ui-") as td:
        path = Path(td) / "t.js"
        path.write_text("\n".join(parts), encoding="utf-8")
        proc = subprocess.run([r4.NODE, str(path)], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 or proc.stdout.startswith("ERR"):
        raise AssertionError(f"node failed ({proc.returncode}): {proc.stdout[-2500:]} {proc.stderr[-1500:]}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


# Additions to the r4 fake DOM: selectors of the form tag.class, .class, tag[data-x="y"]; getElementById and
# document.querySelectorAll walk the tree under document.body; events are delivered to the registered listeners.
DOM_PLUS = r"""
FakeNode.prototype._match = function (sel) {
  const m = /^([a-zA-Z]*)((?:\.[\w-]+)*)(?:\[data-([\w-]+)="([^"]*)"\])?$/.exec(sel);
  if (!m) return false;
  if (m[1] && this.tagName !== m[1].toUpperCase()) return false;
  const classes = m[2] ? m[2].split(".").filter(Boolean) : [];
  for (const c of classes) if (!(" " + this.className + " ").includes(" " + c + " ")) return false;
  if (m[3]) {
    const key = m[3].replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
    if (this.dataset[key] !== m[4]) return false;
  }
  return true;
};
FakeNode.prototype.dispatch = function (type, extra) {
  const ev = Object.assign({ type, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } }, extra || {});
  const out = [];
  for (const f of (this.listeners[type] || [])) out.push(f(ev));
  return Promise.all(out);
};
function __walk(n, f) { for (const c of n.children) { f(c); __walk(c, f); } }
document.getElementById = (id) => { if (__byId[id]) return __byId[id]; let hit = null; __walk(document.body, (n) => { if (!hit && n.id === id) hit = n; }); return hit; };
document.querySelectorAll = (sel) => document.body.querySelectorAll(sel);
function __text(n) { return n.textContent; }
function __find(root, sel, text) { return root.querySelectorAll(sel).find((n) => text === undefined || n.textContent.trim() === text) || null; }
"""

# State and stubs for running the real renderGrants and the grant actions.
GRANTS_PRELUDE = r4.STATE_PRELUDE + r"""
state.armedLivePatch = null; state.armedLiveBody = null;
const LIVE_CONFIRM_TTL_MS = 6000;
const VALID_POLICY_RULE_MODES = new Set(["readonly", "shadow", "live", "deny"]);
const container = __mk("grants-container"); const holder = new FakeNode("section"); holder.appendChild(container);
document.body.appendChild(holder);
__mk("grants-count");
function sectionHasFocusOrSelection() { return false; }
function setPausedStrip() {}
function updateGrantCountdownsInPlace() {}
function formatDuration(s) { return String(s); }
function formatRelativeAgo() { return "now"; }
function patches() { return __calls.filter((c) => c[0] === "PATCH").map((c) => c[2]); }
function card(name) { return container.children.find((c) => c.textContent.includes(name)); }
function show(list) { state.lastOverview.grants = list; renderGrants(list, true); }
"""

GRANT_FUNCTIONS = [
    "el", "modeLabel", "modeBadgeClass", "parsePolicyRulesText", "formatPolicyRulesText", "remainingSeconds",
    "registeredProviderNames", "grantsSnapshotJson", "grantSnapshotRow", "grantRowSigs", "renderGrants",
    "focusArmedControl", "clearArmedLive", "latestGrant", "armedRowKey", "requestGrantRowChange", "sendGrantRowChange",
    "confirmArmedRowChange", "armLiveConfirmation", "switchGrantMode", "providersPayload", "updateGrantProviders",
    "disarmRulesLive", "saveGrantAllowlistAndRules", "grantDisplayName",
]

# setAttribute("value") also sets the property, as it does for a fresh <input> in a browser.
DOM_PLUS += r"""
const __setAttr = FakeNode.prototype.setAttribute;
FakeNode.prototype.setAttribute = function (k, v) { __setAttr.call(this, k, v); if (k === "value") this.value = String(v); };
"""

EDITOR_HELPERS = r"""
function openEditor(name) { __find(card(name), "button", "Edit rules").dispatch("click"); }
function editorOf(name) {
  const c = card(name);
  return { c, form: c.querySelector("form"), tools: c.querySelector("input"), rules: c.querySelector("textarea"),
           save: c.querySelectorAll("button").find((b) => b.attrs.type === "submit"),
           warn: c.querySelector(".allowlist-editor-error") };
}
async function type(node, value) { node.value = value; await node.dispatch("input"); }
async function submit(name) { await editorOf(name).form.dispatch("submit"); }
function armedBody(id) { return state.armedRulesLiveKey === null ? null : state.armedRulesLiveKey.slice(id.length + 1); }
"""


@SKIP_NODE
class LiveSaveDecisionTests(unittest.TestCase):
    """V7: ask whenever the result is live-capable and a decision field differs from what is stored."""

    def test_decision_table(self) -> None:
        out = run_js(body=r"""
const ro = (rules, extra) => Object.assign({ mode: "readonly", allowed_tools: ["bulk__*"], allowed_providers: ["*"], policy_rules: rules }, extra || {});
const R = (m, mode) => ({ match: m, mode });
const t = {};
// 4b: deleting *=deny makes an existing live rule reachable
t.unshadow = liveSaveNeedsConfirm(ro([R("*", "deny"), R("bulk__tool_0001", "live")]), { policy_rules: [R("bulk__tool_0001", "live")] });
// 4c: widening allowed_tools while a live rule exists
t.widenTools = liveSaveNeedsConfirm(ro([R("*", "live")], { allowed_tools: ["bulk__tool_0000"] }), { allowed_tools: ["*"], policy_rules: [R("*", "live")] });
t.reorder = liveSaveNeedsConfirm(ro([R("bulk__tool_0001", "live"), R("*", "deny")]), { policy_rules: [R("*", "deny"), R("bulk__tool_0001", "live")] });
t.deleteOnLive = liveSaveNeedsConfirm(ro([R("bulk__danger", "deny"), R("*", "readonly")], { mode: "live" }), { policy_rules: [R("*", "readonly")] });
t.providersWiden = liveSaveNeedsConfirm(ro([], { mode: "live", allowed_providers: ["a"] }), { allowed_providers: ["*"] });
t.providersNarrowOnLive = liveSaveNeedsConfirm(ro([], { mode: "live", allowed_providers: ["*"] }), { allowed_providers: ["a"] });
t.modeToShadowWithLiveRule = liveSaveNeedsConfirm(ro([R("x__*", "live")], { mode: "live" }), { mode: "shadow" });
t.modeToLive = liveSaveNeedsConfirm(ro([]), { mode: "live" });
t.upperCaseLive = liveSaveNeedsConfirm(ro([]), { policy_rules: [R("*", "LIVE")] });
// nothing that decides changed: no question
t.noChangeShadowed = liveSaveNeedsConfirm(ro([R("*", "deny"), R("bulk__tool_0001", "live")]), { allowed_tools: ["bulk__*"], policy_rules: [R("*", "deny"), R("bulk__tool_0001", "live")] });
t.noChangeLive = liveSaveNeedsConfirm(ro([R("a__*", "deny")], { mode: "live" }), { allowed_tools: ["bulk__*"], policy_rules: [{ mode: "deny", match: "a__*" }] });
t.noteOnly = liveSaveNeedsConfirm(ro([], { mode: "live" }), { note: "hello" });
t.emptyProvidersEqualsStar = liveSaveNeedsConfirm(ro([], { mode: "live", allowed_providers: [] }), { allowed_providers: ["*"] });
// result not live-capable: no question
t.notLive = liveSaveNeedsConfirm(ro([R("x", "live")]), { policy_rules: [R("*", "deny")] });
t.liveToShadowNoRules = liveSaveNeedsConfirm(ro([], { mode: "live" }), { mode: "shadow" });
// the page does not know the stored grant: ask
t.unknown = liveSaveNeedsConfirm(null, { policy_rules: [R("*", "deny")] });
out.t = t;
out.cap = [grantIsLiveCapable("live", []), grantIsLiveCapable("shadow", [R("*", "deny"), R("x", "live")]), grantIsLiveCapable("readonly", [R("*", "deny")])];
""")
        t = out["t"]
        for k in ("unshadow", "widenTools", "reorder", "deleteOnLive", "providersWiden", "providersNarrowOnLive",
                  "modeToShadowWithLiveRule", "modeToLive", "upperCaseLive", "unknown"):
            self.assertIs(t[k], True, k)
        for k in ("noChangeShadowed", "noChangeLive", "noteOnly", "emptyProvidersEqualsStar", "notLive", "liveToShadowNoRules"):
            self.assertIs(t[k], False, k)
        self.assertEqual(out["cap"], [True, True, False])


@SKIP_NODE
class EditRulesDrawerTests(unittest.TestCase):
    """V7 through the real Edit-rules drawer: renderGrants, the inputs' input events and the form's submit."""

    def _run(self, body: str) -> dict:
        return run_js(functions=GRANT_FUNCTIONS, prelude=GRANTS_PRELUDE + EDITOR_HELPERS, body=body)

    def test_4b_unshadowing_an_existing_live_rule_asks_and_sends_the_armed_body(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_s", name: "g-shadow-rule", mode: "readonly", allowed_tools: ["bulk__*"],
            policy_rules: [{ match: "*", mode: "deny" }, { match: "bulk__tool_0001", mode: "live" }] };
show([g]);
openEditor("g-shadow-rule");
await type(editorOf("g-shadow-rule").rules, "bulk__tool_0001=live");
await submit("g-shadow-rule");
out.afterFirst = patches().length;
const e = editorOf("g-shadow-rule");
out.label = e.save.textContent;
out.focused = document.activeElement === e.save;
out.warn = e.warn && e.warn.textContent;
out.armed = armedBody("gr_s");
__now += 60;
await submit("g-shadow-rule");          // double click: ignored
out.afterFast = patches().length;
__now += 500;
await submit("g-shadow-rule");          // deliberate confirming click
out.sent = patches();
""")
        self.assertEqual(out["afterFirst"], 0, "deleting *=deny must not save on the first click")
        self.assertEqual(out["label"], "Confirm Live save")
        self.assertTrue(out["focused"])
        self.assertIn("LIVE", out["warn"])
        self.assertEqual(out["afterFast"], 0)
        self.assertEqual(out["sent"], [out["armed"]], "the confirming click sends the armed body byte for byte")
        self.assertEqual(json.loads(out["sent"][0])["policy_rules"], [{"match": "bulk__tool_0001", "mode": "live"}])

    def test_4c_widening_tools_after_arming_disarms_and_needs_a_new_first_click(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_w", name: "g-widen", mode: "readonly", allowed_tools: ["bulk__tool_0000"], policy_rules: [] };
show([g]);
openEditor("g-widen");
await type(editorOf("g-widen").rules, "*=live");
await submit("g-widen");
out.armedLabel = editorOf("g-widen").save.textContent;
out.armedBefore = armedBody("gr_w");
__now += 700;
let e = editorOf("g-widen");
await type(e.tools, "*");                // an edit after arming
out.labelAfterEdit = e.save.textContent;
out.classAfterEdit = e.save.className;
out.keyAfterEdit = state.armedRulesLiveKey;
out.warnAfterEdit = Boolean(e.c.querySelector(".allowlist-editor-error"));
await e.form.dispatch("submit");         // a new first click: arms the wider body, sends nothing
out.afterWidenClick = patches().length;
out.armedAfter = armedBody("gr_w");
__now += 700;
await submit("g-widen");
out.sent = patches();
""")
        self.assertEqual(out["armedLabel"], "Confirm Live save")
        self.assertEqual(out["labelAfterEdit"], "Save", "an edit after arming must disarm the button")
        self.assertNotIn("confirm-live-save", out["classAfterEdit"])
        self.assertIsNone(out["keyAfterEdit"])
        self.assertFalse(out["warnAfterEdit"])
        self.assertEqual(out["afterWidenClick"], 0, "the widened grant must not be sent by the old arming")
        self.assertNotEqual(out["armedAfter"], out["armedBefore"])
        self.assertEqual(out["sent"], [out["armedAfter"]])
        self.assertEqual(json.loads(out["sent"][0])["allowed_tools"], ["*"])

    def test_armed_key_is_the_whole_body_even_without_an_input_event(self) -> None:
        # A value changed without an input event (script, autofill): the click compares the whole body.
        out = run_js(
            functions=GRANT_FUNCTIONS,
            prelude=GRANTS_PRELUDE,
            body=r"""
const g = { grant_id: "gr_k", name: "k", mode: "readonly", allowed_tools: ["bulk__tool_0000"], policy_rules: [] };
state.lastOverview.grants = [g];
await saveGrantAllowlistAndRules("gr_k", "bulk__tool_0000", "*=live");
__now += 700;
await saveGrantAllowlistAndRules("gr_k", "*", "*=live");
out.afterChange = patches().length;
__now += 700;
await saveGrantAllowlistAndRules("gr_k", "*", "*=live");
out.sent = patches().map((b) => JSON.parse(b).allowed_tools);
""",
        )
        self.assertEqual(out["afterChange"], 0)
        self.assertEqual(out["sent"], [["*"]])

    def test_reorder_only_asks(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_r", name: "g-reorder", mode: "readonly", allowed_tools: ["bulk__*"],
            policy_rules: [{ match: "bulk__tool_0001", mode: "live" }, { match: "*", mode: "deny" }] };
show([g]);
openEditor("g-reorder");
await type(editorOf("g-reorder").rules, "*=deny\nbulk__tool_0001=live");
await submit("g-reorder");
out.first = patches().length;
out.label = editorOf("g-reorder").save.textContent;
""")
        self.assertEqual((out["first"], out["label"]), (0, "Confirm Live save"))

    def test_delete_only_on_a_live_grant_asks(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_d", name: "g-delete", mode: "live", allowed_tools: ["bulk__*"],
            policy_rules: [{ match: "bulk__danger", mode: "deny" }, { match: "*", mode: "readonly" }] };
show([g]);
openEditor("g-delete");
await type(editorOf("g-delete").rules, "*=readonly");
await submit("g-delete");
out.first = patches().length;
""")
        self.assertEqual(out["first"], 0)

    def test_no_change_and_not_live_capable_save_at_once(self) -> None:
        out = self._run(r"""
const a = { grant_id: "gr_a", name: "g-same", mode: "readonly", allowed_tools: ["bulk__*"],
            policy_rules: [{ match: "*", mode: "deny" }, { match: "bulk__tool_0001", mode: "live" }] };
const b = { grant_id: "gr_b", name: "g-plain", mode: "readonly", allowed_tools: ["bulk__*"], policy_rules: [{ match: "x", mode: "live" }] };
const c = { grant_id: "gr_c", name: "g-livesame", mode: "live", allowed_tools: ["bulk__*", "lin__*"], policy_rules: [] };
show([a, b, c]);
openEditor("g-same");
await submit("g-same");                  // drafts are the stored values: nothing changed
out.same = patches().length;
openEditor("g-plain");
await type(editorOf("g-plain").rules, "*=deny");
await submit("g-plain");                 // result cannot run Live
out.plain = patches().length;
openEditor("g-livesame");
await submit("g-livesame");
out.liveSame = patches().length;
""")
        self.assertEqual((out["same"], out["plain"], out["liveSame"]), (1, 2, 3))


@SKIP_NODE
class GrantRowTests(unittest.TestCase):
    """V7 through the grant row: mode buttons, provider pills and the Confirm button (with its 400 ms guard)."""

    def _run(self, body: str) -> dict:
        prelude = GRANTS_PRELUDE + r"""
state.lastOverview.providers = [{ provider: "a" }, { provider: "b" }];
function modeBtn(name, label) { return card(name).querySelectorAll("button").find((b) => b.dataset.mode && b.textContent === label); }
function pill(name, p) { return card(name).querySelectorAll("button").find((b) => b.dataset.providerPill === p); }
function confirmBtn(name) { return card(name).querySelector("button.confirm-live-btn"); }
"""
        return run_js(functions=GRANT_FUNCTIONS, prelude=prelude, body=body)

    def test_live_button_asks_and_its_confirm_button_ignores_a_fast_second_click(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_l", name: "g-livebtn", mode: "readonly", allowed_tools: ["*"], policy_rules: [] };
show([g]);
await modeBtn("g-livebtn", "Live").dispatch("click");
out.afterArm = patches().length;
const btn = confirmBtn("g-livebtn");
out.label = btn && btn.textContent;
out.focused = document.activeElement === btn;
out.bar = card("g-livebtn").querySelector(".live-confirm-text").textContent;
const armed = state.armedLiveBody;
__now += 50;
await btn.dispatch("click");             // fast second activation (double click, Enter-Enter)
out.afterFast = patches().length;
__now += 500;
await btn.dispatch("click");
out.sent = patches();
out.armed = armed;
""")
        self.assertEqual(out["afterArm"], 0)
        self.assertEqual(out["label"], "Confirm Live")
        self.assertTrue(out["focused"])
        self.assertIn("LIVE", out["bar"])
        self.assertEqual(out["afterFast"], 0, "the Confirm Live button must ignore a click within 400 ms")
        self.assertEqual(out["sent"], [out["armed"]])
        self.assertEqual(out["sent"], ['{"mode":"live"}'])

    def test_mode_change_on_a_grant_with_a_live_rule_asks(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_m", name: "g-modes", mode: "shadow", allowed_tools: ["*"], policy_rules: [{ match: "lin__*", mode: "live" }] };
const q = { grant_id: "gr_q", name: "g-quiet", mode: "readonly", allowed_tools: ["*"], policy_rules: [] };
show([g, q]);
await modeBtn("g-modes", "Read-only").dispatch("click");
out.afterArm = patches().length;
out.label = confirmBtn("g-modes").textContent;
__now += 500;
await confirmBtn("g-modes").dispatch("click");
out.sent = patches();
__calls.length = 0;
await modeBtn("g-quiet", "Shadow").dispatch("click");    // not live-capable: at once
out.quiet = patches();
""")
        self.assertEqual(out["afterArm"], 0)
        self.assertEqual(out["label"], "Confirm change")
        self.assertEqual(out["sent"], ['{"mode":"readonly"}'])
        self.assertEqual(out["quiet"], ['{"mode":"shadow"}'])

    def test_provider_pills_on_a_live_capable_grant_ask(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_p", name: "g-prov", mode: "live", allowed_tools: ["*"], allowed_providers: ["a"], policy_rules: [] };
const q = { grant_id: "gr_pq", name: "g-provquiet", mode: "readonly", allowed_tools: ["*"], allowed_providers: ["a"], policy_rules: [] };
show([g, q]);
await pill("g-prov", "b").dispatch("click");
out.afterArm = patches().length;
out.bar = card("g-prov").querySelector(".live-confirm-text").textContent;
const armed = state.armedLiveBody;
__now += 500;
await confirmBtn("g-prov").dispatch("click");
out.sent = patches(); out.armed = armed;
out.clearedAfter = state.armedLiveId === null && !card("g-prov").querySelector(".live-confirm-text");
__calls.length = 0;
show([g, q]);
await pill("g-prov", "*").dispatch("click");             // All: widest
out.allArm = patches().length;
clearArmedLive();
await pill("g-provquiet", "b").dispatch("click");
out.quiet = patches();
""")
        self.assertEqual(out["afterArm"], 0)
        self.assertIn("a, b", out["bar"])
        self.assertEqual(out["sent"], [out["armed"]])
        self.assertEqual(out["sent"], ['{"allowed_providers":["a","b"]}'])
        self.assertTrue(out["clearedAfter"], "a sent change must clear the confirmation")
        self.assertEqual(out["allArm"], 0)
        self.assertEqual(out["quiet"], ['{"allowed_providers":["a","b"]}'])

    def test_a_confirm_button_only_confirms_the_change_it_shows(self) -> None:
        out = self._run(r"""
const g = { grant_id: "gr_x", name: "g-stale", mode: "shadow", allowed_tools: ["*"], allowed_providers: ["a"], policy_rules: [{ match: "*", mode: "live" }] };
show([g]);
await modeBtn("g-stale", "Read-only").dispatch("click");
const oldConfirm = confirmBtn("g-stale");                 // shows {"mode":"readonly"}
await pill("g-stale", "b").dispatch("click");            // re-armed with a provider change
__now += 700;
await oldConfirm.dispatch("click");                       // a stale button: must not send either change
out.afterStale = patches().length;
await confirmBtn("g-stale").dispatch("click");
out.sent = patches();
""")
        self.assertEqual(out["afterStale"], 0)
        self.assertEqual(out["sent"], ['{"allowed_providers":["a","b"]}'])

    def test_the_decision_uses_the_newest_copy_of_the_grant(self) -> None:
        # The row was drawn from an old copy (a frozen section); the server has since added a live rule.
        out = self._run(r"""
const old = { grant_id: "gr_n", name: "g-new", mode: "readonly", allowed_tools: ["*"], policy_rules: [] };
show([old]);
state.lastOverview.grants = [Object.assign({}, old, { policy_rules: [{ match: "*", mode: "live" }] })];
await modeBtn("g-new", "Shadow").dispatch("click");
out.sent = patches().length;
out.armed = state.armedLiveBody;
""")
        self.assertEqual(out["sent"], 0)
        self.assertEqual(out["armed"], '{"mode":"shadow"}')


NEW_GRANT_PRELUDE = r4.STATE_PRELUDE + r"""
const LIVE_CONFIRM_TTL_MS = 6000;
const VALID_POLICY_RULE_MODES = new Set(["readonly", "shadow", "live", "deny"]);
const GRANT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const form = __mk("new-grant-form", "form");
const formError = __mk("form-error");
const __sub = __mk("btn-dialog-submit", "button"); __sub.textContent = "Create Grant";
const grantNameInput = __mk("grant-name", "input");
const grantPersistentBox = __mk("grant-persistent", "input");
const grantNoExpiryBox = __mk("grant-no-expiry", "input"); grantNoExpiryBox.checked = true;
const grantTtlInput = __mk("grant-ttl", "input");
const __tools = __mk("grant-tools", "input");
const __rules = __mk("grant-policy-rules", "textarea");
const __all = __mk("grant-provider-all", "input"); __all.checked = true;
__mk("grant-providers-list");
const dialog = { close() { __calls.push(["dialog-close"]); } };
function resetDialogError() { formError.textContent = ""; formError.hidden = true; }
let __fd = { owner: "local", workflow: "interactive", lane: "proxy", run_id: "ui-1", mode: "shadow", allowed_tools: "bulk__*", policy_rules: "" };
class FormData { constructor() {} get(k) { return k in __fd ? __fd[k] : null; } }
function posts() { return __calls.filter((c) => c[0] === "POST").map((c) => c[2]); }
"""

NEW_GRANT_FUNCTIONS = ["parsePolicyRulesText", "disarmCreateLive", "gateNewGrantLive"]


def _new_grant_extra() -> str:
    script = r4._page_script()
    wiring = _slice(script, "      // An edit after arming disarms: the button goes back to Create Grant",
                    "      // A grant that can run Live needs the same second step as the Live button.")
    submit = _extract_listener(script, 'form.addEventListener("submit", ')
    return wiring + "\nconst __submit = " + submit + ";\n"


@SKIP_NODE
class NewGrantFormTests(unittest.TestCase):
    """V7 (new grant) and V10 (focus) through the form's real submit handler."""

    def _run(self, body: str) -> dict:
        return run_js(functions=NEW_GRANT_FUNCTIONS, prelude=NEW_GRANT_PRELUDE, extra=_new_grant_extra(), body=body)

    def test_invisible_character_in_policy_rules_focuses_the_rules_field(self) -> None:
        out = self._run(r"""
__fd.policy_rules = "bulk__\u200b*=deny";
await __submit({ preventDefault() {} });
out.focus = document.activeElement.id;
out.err = formError.textContent;
__fd.policy_rules = ""; __fd.allowed_tools = "bulk__\u2060*";
await __submit({ preventDefault() {} });
out.focusTools = document.activeElement.id;
out.posts = posts().length;
""")
        self.assertEqual(out["focus"], "grant-policy-rules")
        self.assertIn("U+200B", out["err"])
        self.assertEqual(out["focusTools"], "grant-tools")
        self.assertEqual(out["posts"], 0)

    def test_live_grant_asks_and_sends_the_armed_body(self) -> None:
        out = self._run(r"""
__fd.mode = "live";
await __submit({ preventDefault() {} });
out.first = posts().length;
out.label = __sub.textContent;
out.armed = state.armedCreateLiveKey;
__now += 50;
await __submit({ preventDefault() {} });
out.fast = posts().length;
__now += 500;
await __submit({ preventDefault() {} });
out.sent = posts();
__calls.length = 0;
__fd.mode = "shadow"; __fd.policy_rules = "";
await __submit({ preventDefault() {} });
out.plain = posts().length;
""")
        self.assertEqual((out["first"], out["label"], out["fast"]), (0, "Confirm Live grant", 0))
        self.assertEqual(out["sent"], [out["armed"]], "the confirming click sends the armed payload byte for byte")
        self.assertEqual(out["plain"], 1)

    def test_edit_after_arming_disarms_the_create_button(self) -> None:
        out = self._run(r"""
__fd.policy_rules = "*=live"; __fd.allowed_tools = "bulk__tool_0000";
await __submit({ preventDefault() {} });
out.armedLabel = __sub.textContent;
out.noticeShown = !formError.hidden;
__now += 700;
__fd.allowed_tools = "*";
await form.dispatch("input");            // typing in any field of the form
out.labelAfterEdit = __sub.textContent;
out.keyAfterEdit = state.armedCreateLiveKey;
out.noticeAfterEdit = !formError.hidden;
await __submit({ preventDefault() {} });  // a new first click
out.afterEditClick = posts().length;
__now += 700;
await __submit({ preventDefault() {} });
out.sent = posts().map((b) => JSON.parse(b).allowed_tools);
""")
        self.assertEqual(out["armedLabel"], "Confirm Live grant")
        self.assertTrue(out["noticeShown"])
        self.assertEqual(out["labelAfterEdit"], "Create Grant")
        self.assertIsNone(out["keyAfterEdit"])
        self.assertFalse(out["noticeAfterEdit"])
        self.assertEqual(out["afterEditClick"], 0)
        self.assertEqual(out["sent"], [["*"]])

    def test_a_changed_select_or_checkbox_disarms_too(self) -> None:
        out = self._run(r"""
__fd.mode = "live";
await __submit({ preventDefault() {} });
await form.dispatch("change");
out.label = __sub.textContent;
""")
        self.assertEqual(out["label"], "Create Grant")


@SKIP_NODE
class PausedStripTests(unittest.TestCase):
    """V12 (U10): the real setPausedStrip and its Apply now button."""

    def test_strip_is_shown_updated_and_removed_and_apply_now_refreshes(self) -> None:
        out = run_js(
            functions=["el", "setPausedStrip"],
            prelude=r4.STATE_PRELUDE + r"""
const __refreshes = []; async function refreshNow(force) { __refreshes.push(force); }
let __removed = 0;
""",
            body=r"""
const section = new FakeNode("section"); document.body.appendChild(section);
const anchor = new FakeNode("div"); section.appendChild(anchor);
setPausedStrip("grants", anchor, 3);
const strip = document.getElementById("paused-strip-grants");
out.shown = Boolean(strip);
out.before = strip && section.children.indexOf(strip) === section.children.indexOf(anchor) - 1;
out.role = strip && strip.getAttribute("role");
out.text3 = strip && strip.querySelector(".paused-strip-text").textContent;
setPausedStrip("grants", anchor, 1);
out.count = section.querySelectorAll(".paused-strip").length;
out.text1 = document.getElementById("paused-strip-grants").querySelector(".paused-strip-text").textContent;
out.same = document.getElementById("paused-strip-grants") === strip;
__selection = { isCollapsed: false, anchorNode: anchor, focusNode: anchor, toString: () => "x", removeAllRanges() { __removed += 1; } };
const apply = __find(strip, "button", "Apply now");
out.applyLabel = apply && apply.textContent;
await apply.dispatch("click");
out.refreshes = __refreshes.slice();
out.removed = __removed;
setPausedStrip("grants", null, null);
out.gone = document.getElementById("paused-strip-grants") === null;
const loose = new FakeNode("div");
setPausedStrip("audit", loose, 2);       // an anchor that is not in the page: nothing to attach to
out.loose = document.getElementById("paused-strip-audit") === null;
""",
        )
        self.assertTrue(out["shown"])
        self.assertTrue(out["before"], "the strip goes right before the section's content")
        self.assertEqual(out["role"], "status")
        self.assertIn("Paused: 3 changes pending", out["text3"])
        self.assertEqual(out["count"], 1)
        self.assertIn("Paused: 1 change pending", out["text1"])
        self.assertTrue(out["same"])
        self.assertEqual(out["applyLabel"], "Apply now")
        self.assertEqual(out["refreshes"], [True], "Apply now must force a render")
        self.assertEqual(out["removed"], 1, "Apply now drops the selection that froze the section")
        self.assertTrue(out["gone"])
        self.assertTrue(out["loose"])


@SKIP_NODE
class InvisibleMarkerTests(unittest.TestCase):
    """V8: every default-ignorable code point is shown as a marker wherever outside text is rendered."""

    HOSTILE = "\u2065\ufff0\U0001d173\U000e0fff\U0001bca0\u034f"

    def test_every_default_ignorable_code_point_is_marked(self) -> None:
        cps = _all_default_ignorable()
        out = run_js(body="const cps = " + json.dumps(cps) + ";\n" + r"""
out.bad = [];
for (const c of cps) {
  const got = markText("a" + String.fromCodePoint(c) + "b", 200, false);
  const hex = c.toString(16).toUpperCase();
  const want = "a\u2039U+" + (hex.length < 4 ? ("0000" + hex).slice(-4) : hex) + "\u203ab";
  if (got !== want) out.bad.push(hex);
  if (draftProblem("x" + String.fromCodePoint(c)) === null) out.bad.push("draft " + hex);
}
out.n = cps.length;
""")
        self.assertEqual(out["n"], len(cps))
        self.assertEqual(out["bad"], [], "these code points are not marked")

    def test_cap_never_leaves_half_of_a_character_above_ffff(self) -> None:
        out = run_js(body=r"""
const s = markText("ab\u{1F600}cdef", 4, false);
out.s = s;
out.lone = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(s);
""")
        self.assertFalse(out["lone"], out["s"])

    def test_unknown_mode_label_is_marked(self) -> None:
        out = run_js(body='out.mode = modeLabel("x\\u2065");', functions=["modeLabel"])
        self.assertEqual(out["mode"], "x\u2039U+2065\u203a")

    def test_grant_card_marks_every_outside_field(self) -> None:
        h = json.dumps(self.HOSTILE)
        out = run_js(functions=GRANT_FUNCTIONS, prelude=GRANTS_PRELUDE, body="const H = " + h + ";\n" + r"""
const g = { grant_id: "gr_h" + H, name: "nm" + H, owner: "ow" + H, workflow: "wf" + H, lane: "ln" + H, run_id: "rn" + H,
            mode: "readonly", effective_mode: "readonly (+live" + H + ")", allowed_tools: ["t" + H], allowed_providers: ["p" + H],
            policy_rules: [{ match: "m" + H, mode: "deny" }], policy_warnings: ["w" + H], last_seen_client: "cl" + H,
            mcp_url_masked: "u" + H };
show([g]);
const text = container.textContent;
const attrs = []; __walk(container, (n) => { for (const v of Object.values(n.attrs)) attrs.push(v); });
out.raw = /[\u2065\uFFF0\u034F]|\u{1D173}|\u{E0FFF}|\u{1BCA0}/u.test(text + attrs.join(" "));
out.markers = (text.match(/\u2039U\+(2065|FFF0|1D173|E0FFF|1BCA0|034F)\u203a/g) || []).length;
""")
        self.assertFalse(out["raw"], "a raw invisible character reached the grant card")
        self.assertGreaterEqual(out["markers"], 6 * 10)

    def test_tool_drawer_audit_summary_and_error_banner_mark_them(self) -> None:
        h = json.dumps(self.HOSTILE)
        out = run_js(
            functions=["el", "buildToolsDrawerContent", "showConnectionError"],
            prelude=r4.STATE_PRELUDE.replace("function showConnectionError(m) { __calls.push([\"conn-error\", m]); }", "") + r"""
function paintToolsDrawerBody() {}
function loadProviderTools() {}
__mk("conn-error"); __mk("conn-error-detail"); const __pill = __mk("gateway-status"); __mk("gateway-status-text");
""",
            body="const H = " + h + ";\n" + r"""
const re = /[\u2065\uFFF0\u034F]|\u{1D173}|\u{E0FFF}|\u{1BCA0}/u;
const p = { provider: "pv", owner: "local" };
state.providerToolsCache.set(providerRefreshKey(p), { signature: "s", tools: [{ name: "tool" + H, is_read_only: true, reason: "why" + H }], loading: false, error: null, discoveryError: null });
const frag = buildToolsDrawerContent(p, "s");
out.drawerRaw = re.test(frag.textContent);
out.drawerMarked = frag.textContent.includes("\u2039U+E0FFF\u203a");
const sum = formatSummaryEntry({ decision: "summary", count: 2, summary_of: "k" + H, reason: "r" + H, tools: ["t" + H] });
const sumText = sum.title + sum.reason + sum.tools;
out.sumRaw = re.test(sumText);
out.sumMarked = sumText.includes("\u2039U+1D173\u203a");
showConnectionError("upstream said " + H);
const det = document.getElementById("conn-error-detail").textContent;
out.errRaw = re.test(det);
out.errMarked = det.includes("\u2039U+FFF0\u203a");
""",
        )
        for k in ("drawerRaw", "sumRaw", "errRaw"):
            self.assertFalse(out[k], k)
        for k in ("drawerMarked", "sumMarked", "errMarked"):
            self.assertTrue(out[k], k)


class LoginPageTextTests(unittest.TestCase):
    """V8: the server-rendered sign-in page strips the same set from the text it shows."""

    def test_login_error_and_host_label_drop_default_ignorables(self) -> None:
        hostile = "".join(chr(c) for c in (0x2065, 0xFFF0, 0xFFF8, 0x1BCA0, 0x1D173, 0xE0080, 0xE0FFF, 0x034F))
        page = render_login_required_html(
            display_host_port="127.0.0.1:1" + hostile, csp_nonce="n", error_message="bad link" + hostile + "!"
        )
        for ch in hostile:
            self.assertNotIn(ch, page, f"U+{ord(ch):04X} reached the sign-in page")
        self.assertIn("bad link!", page)
        self.assertIn("127.0.0.1:1", page)


if __name__ == "__main__":
    unittest.main()
