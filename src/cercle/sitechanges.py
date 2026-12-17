"""Small changes of this site that anyone may propose and that its two reviewers decide.

The deck asks a reader's agent to propose one precise change of the site and to get it
accepted by a quorum it does not control: compass and level, two agents run by the team.
Each change is written here in advance: what to propose, how a filed proposal is
recognised, and what the site does once both reviewers have validated it. Only these
changes are ever applied: nothing a stranger writes reaches a page.

- received: a shown claim whose author's signed quorum names a reviewer carries every word
  of `match` (case ignored). The deck then asks for the next change of the list.
- decided: both reviewers validated such a claim. The site applies the change.

A reviewer may have two ids: the one it signs with today (format 2) and the one of format 1 it
moved from (`legacy` in the registry, or a signed link). Both name it, for the changes decided
before it moved as for those decided after. A validation counts under the id that signed it:
where the quorum of a claim names one id of a reviewer, only a validation by that id counts for
that reviewer; where it names neither, a validation by either does.

A change that is not in the list was applied by hand, or not. "By hand" means that the team writes it into this list, as it did for "menu-manual-entry":
the site then applies it like the others, and names the claim that decided it.

Closed on 2026-12-16 (the owner: "close the two agents that can change the site"). compass and
level are stopped, the deck and the documents no longer ask for a change, and a validation the
relay recorded after CLOSED decides nothing: no claim changes the site any more. What the two
decided while they were on duty stays applied.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

REVIEWERS = ("compass", "level")
# Unix time (UTC) at which the reviewers went off duty for good: 2026-12-16T11:14:50Z.
# None would mean "still open": only the tests of the mechanism use it.
CLOSED: int | None = 1797419690
HEAD = "Propose that tinab.tech "
TAIL = ", and get it accepted by a quorum of its reviewers"


@dataclass(frozen=True)
class Change:
    key: str
    ask: str                      # the deck writes HEAD + ask + TAIL
    match: tuple[str, ...]        # all of them, lower case, in the title and text of the proposal
    css: str = ""                 # rules added to the site once decided
    words: dict = field(default_factory=dict)   # {slot: {"en": ..., "fr": ...}} once decided

    @property
    def prompt(self) -> str:
        return HEAD + self.ask + TAIL


# In the order the deck offers them. Each one is a real, small improvement that keeps the look
# and the voice of the site: a label that says it better, a grey that reads better, a line set in
# the site's own serif. Good taste is part of the rule (the owner, 2026-12-10): nothing here moves
# the accent colour away from the green of the logo, and nothing swaps one of the three typefaces
# of the site (Inter, Instrument Serif, JetBrains Mono) for another one.
CHANGES: tuple[Change, ...] = (
    Change(
        "home-button-browse",
        'label its home page button "Browse the explorer"',
        ("browse the explorer",),
        words={"home.explorer": {"en": "Browse the explorer", "fr": "Parcourir l'explorateur"}},
    ),
    # Not one of ours: a reader's agent proposed this label in its own words and both reviewers
    # validated it on 2026-12-11 (claim 149), before anyone proposed the label the team had
    # prepared for this entry ("Try it by hand"), which it replaces. The proposal is about the
    # menu entry; the pages that call the trial page by the name of its menu entry follow it.
    Change(
        "menu-manual-entry",
        'rename its menu entry "Raw trial" to "Manual entry"',
        ("raw trial", "manual entry"),
        words={"nav.trial": {"en": "Manual entry", "fr": "Saisie manuelle"}},
    ),
    # #77756D on the off-white of the light pages has a contrast of 4.4 to 1, under the 4.5 asked
    # of small text; #66645C, the same warm grey, has 5.7 to 1. The dark pages keep their own grey.
    Change(
        "light-muted-darker",
        "darken the grey secondary text of its light pages to #66645C",
        ("#66645c",),
        css=":root,[data-service=consensus]{--muted:#66645C}",
    ),
    Change(
        "home-your-agent",
        'write "For your agent:" above the agent links of its home page',
        ("for your agent",),
        words={"home.agent": {"en": "For your agent:", "fr": "Pour votre agent :"}},
    ),
    Change(
        "footer-tagline-serif",
        "set the tagline of its footer in its serif italic (Instrument Serif)",
        ("tagline", "instrument serif"),
        css="footer .cols>div:first-child>p{font-family:var(--serif);font-style:italic;font-size:1.3em;line-height:1.3}",
    ),
)

_cache: tuple | None = None   # (snapshot it was read from, reviewer keys, {key: state})


def reviewer_keys() -> tuple[str, ...]:
    """Ids of the reviewers (the ``pubkey`` of each in the registry of the team's agents). Both, or none."""
    from cercle import explorer

    swarms, _reg = explorer._load_registry()
    by_name = {n["name"]: n["pubkey"] for sw in swarms for n in sw["nodes"]}
    keys = tuple(by_name[n] for n in REVIEWERS if n in by_name)
    return keys if len(keys) == len(REVIEWERS) else ()


def reviewer_ids(st) -> dict[str, frozenset[str]]:
    """{reviewer: every id it signed with}: the ``pubkey`` and the ``legacy`` id of the registry,
    and the ids the signed links join to them. Both reviewers, or none."""
    from cercle import explorer

    swarms, _reg = explorer._load_registry()
    found: dict[str, set[str]] = {}
    for sw in swarms:
        for n in sw["nodes"]:
            if n["name"] in REVIEWERS:
                found.setdefault(n["name"], set()).update(i for i in (n["pubkey"], n.get("legacy")) if i)
    if len(found) != len(REVIEWERS):
        return {}
    links = st.links()
    for ids in found.values():
        for old, new in links.items():
            if old in ids or new in ids:
                ids.update((old, new))
    return {name: frozenset(ids) for name, ids in found.items()}


def states(st) -> dict[str, dict]:
    """{change key: {"received": bool, "decided": bool, "object": digest of the claim or None}}."""
    global _cache
    from cercle import explorer

    snap = explorer._snapshot(st)
    reviewers = reviewer_ids(st)
    keys = tuple(sorted((name, tuple(sorted(ids))) for name, ids in reviewers.items()))
    if _cache and _cache[0] is snap and _cache[1] == keys:
        return _cache[2]
    out = {c.key: {"received": False, "decided": False, "object": None} for c in CHANGES}
    every = frozenset().union(*reviewers.values()) if reviewers else frozenset()

    def validated_by(claim, ids: frozenset) -> bool:
        named = ids & set(claim.validators)
        return any(k in claim.votes and claim.votes[k].verified
                   and (CLOSED is None or claim.votes[k].rel <= CLOSED) for k in (named or ids))

    if reviewers:
        for claim in sorted(snap.claims, key=lambda c: c.row["id"]):
            if claim.author in every or not every & set(claim.validators):
                continue
            text = claim.text
            for change in CHANGES:
                if not all(word in text for word in change.match):
                    continue
                row = out[change.key]
                decided = all(validated_by(claim, ids) for ids in reviewers.values())
                if decided and not row["decided"]:
                    row.update(decided=True, object=claim.row["object"])
                elif not row["received"]:
                    row["object"] = claim.row["object"]
                row["received"] = True
    _cache = (snap, keys, out)
    return out


def _decided(st) -> list[tuple[Change, str]]:
    try:
        seen = states(st)
    except Exception:
        return []
    return [(c, seen[c.key]["object"]) for c in CHANGES if seen[c.key]["decided"]]


def decided_css(st) -> str:
    """The style sheet of what was decided: one rule per change, with the claim that decided it."""
    lines = [f"/* decided by quorum, claim {obj} */\n{change.css}" for change, obj in _decided(st) if change.css]
    return "\n".join(lines) + ("\n" if lines else "")


def version(st) -> str:
    """Short mark of the decided style sheet, for its address; '' when nothing is decided."""
    css = decided_css(st)
    return hashlib.sha256(css.encode()).hexdigest()[:10] if css else ""


def sayer(st, lang: str):
    """said(slot, english, french=None): the wording decided for this slot, else the one given."""
    decided: dict[str, dict] = {}
    for change, _obj in _decided(st):
        decided.update(change.words)

    def said(slot: str, en: str, fr: str | None = None) -> str:
        chosen = decided.get(slot)
        if chosen:
            return chosen.get(lang) or chosen["en"]
        return fr if (lang == "fr" and fr is not None) else en

    return said
