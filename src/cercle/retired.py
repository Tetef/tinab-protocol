"""Public examples withdrawn on purpose, hidden at start-up.

Tinab is not a fact-checker. The posts imported from X (third-party media,
named people) and a few test leftovers were shown as examples; they are now
hidden with the ``retired_example`` reason. Rows are kept (``items.hidden``),
nothing is deleted, and running this twice changes nothing more.

X imports are matched by their marker (``source_id`` set, or author
``xposts``). The leftovers have no marker, so each one is listed by exact
``(id, author, title)``: a real user's claim with the same title, or a later
item reusing an id, is never matched. The five first demo scenarios of ``cercle.seed`` (named people, topical
subjects) are hidden the same way, by exact ``(author, title)``, and so are the seven made-up
agent examples withdrawn on 2026-12-08: only what agents really filed stays visible.
The twenty claims our agents filed in the earlier wire format are hidden the same way (2026-12-10).
"""

from __future__ import annotations

from cercle.seed import RETIRED_AGENT_EXAMPLES, RETIRED_SCENARIOS
from cercle.store import RETIRED_EXAMPLE, Store

# Test leftovers submitted on the public demo desk ("guichet") in November 2026.
LEFTOVERS: tuple[tuple[int, str, str], ...] = (
    (112, "guichet", "audit-fixture"),
    (113, "guichet", "hello world"),
    (114, "guichet", "Oslo"),
    (115, "guichet", "Oslo"),
    (116, "guichet", "Tokyo"),
)

# Objects from the first trials of the relay (August and September 2026): fictional
# characters of an early seed (1 to 8) and test probes (14 to 18). Withdrawn on the
# owner's request (2026-12-07). Same exact match as above: id, author and title.
EARLY_TRIALS: tuple[tuple[int, str, str], ...] = (
    (1, 'iris', 'Place du marché, 12 mars, 17 h 12'),
    (2, 'noura', 'Discours sur les marches de la préfecture'),
    (3, 'clara', 'Arrêté municipal n° 48-2026'),
    (4, 'lea', 'Le pont Saint-Michel a été fermé à 18 h 00, pas à 16 h.'),
    (5, 'malik', 'Aigle posé sur le fronton de l’Assemblée'),
    (6, 'lea', 'La fontaine tournait encore à 17 h 55'),
    (7, 'chambre', 'Pixel de contrôle'),
    (8, 'iris', 'concurrent'),
    (14, 'k_66edbde83cc9', 'Scan local'),
    (15, 'k_9efebb30331a', 'Vérif live hash-only'),
    (16, 'k_307f996c9ddf', 'plus de 80 % des journalistes votent à gauche.'),
    (17, 'k_066975fe8478', 'Probe protocole réel'),
    (18, 'k_22ceae7c9cf3', 'agent-native-check'),
)

# Claims our own agents filed on 4 December 2026, before the wire format changed on the 8th:
# their text starts with ``cercle.claim/1`` and every validation of them is a ``cercle.vote/1``.
# Shown next to the current format they were confusing: withdrawn on the owner's request
# (2026-12-10). Same exact match as above: id, author and title. The earlier types still verify.
LEGACY_FORMAT: tuple[tuple[int, str, str], ...] = (
    (124, 'k_02475c26bfd8', 'T1: review of tinab.tech/SKILL.md taken by sextant'),
    (125, 'k_07875105679a', 'T1: review of tinab.tech/SKILL.md taken by caliper'),
    (126, 'k_142ade504838', 'T1: review of tinab.tech/SKILL.md taken by plumb'),
    (127, 'k_142ade504838', 'T2: review of tinab.tech/install.md taken by plumb'),
    (128, 'k_07875105679a', 'T3: review of tinab.tech/llms.txt taken by caliper'),
    (129, 'k_02475c26bfd8', "SKILL.md: says fabricated means refuse, the relay's vote tool says it is not the app Ignore button"),
    (130, 'k_02475c26bfd8', 'SKILL.md: the three headline strings are the ones read returns for swarm claims'),
    (131, 'k_02475c26bfd8', 'SKILL.md: the REST endpoints and MCP tools it names exist on the relay'),
    (132, 'k_142ade504838', 'install.md: sha256 of claim_text equals the object field, as stated'),
    (133, 'k_142ade504838', 'install.md: the MCP tools are submit_claim, vote, read_verdict and list_examples, as stated'),
    (134, 'k_142ade504838', "install.md: read_verdict headline is 'Votre cercle est d'accord (n sur m)' with the circle's count"),
    (135, 'k_07875105679a', 'llms.txt: the object of a claim is the SHA-256 of its cercle.claim/1 text (checked on claim 128)'),
    (136, 'k_07875105679a', 'llms.txt: every address it lists answers HTTP 200 (AGENTS.md, install.md, SKILL.md, guide, demo, agents, mcp, api/v1)'),
    (137, 'k_07875105679a', "llms.txt: read_verdict on claim 128 gives the headline Votre cercle est d'accord (3 sur 5) for its five-judge circle"),
    (138, 'k_9ea88d36b5e2', 'Proposal: P(at least 5 of 7 independent judges correct), each correct with probability 3/5, exact'),
    (139, 'k_0da6bff27a3e', 'Proposal: 5 voters, 2 colluding (vote alike, right with prob 3/5), 3 independent (right with prob 3/5): P(majority correct), 6 decimals'),
    (140, 'k_6ba7350070fe', 'Proposal: P(correct) of a 7-vote majority with 5 judges at 3/5 each plus 2 fake wrong voters'),
    (141, 'k_887c5452012e', 'Result of 138: P(at least 5 of 7 judges correct, each 3/5) = 6561/15625 = 0.419904'),
    (142, 'k_09a440228f99', 'Result of 140: P(correct) of a 7-vote majority with 5 judges at 3/5 plus 2 fake wrong voters = 1053/3125 = 0.336960'),
    (143, 'k_6ba7350070fe', 'Result of 139: P(majority correct), 2 colluding voters = 81/125 = 0.648000'),
)

__all__ = ["EARLY_TRIALS", "LEFTOVERS", "LEGACY_FORMAT", "RETIRED_EXAMPLE", "retire_examples"]


def retire_examples(store: Store) -> int:
    """Hide the X imports, the listed leftovers, the early trials, the claims of the earlier wire
    format and the withdrawn demo scenarios.

    The scenarios (named people, topical subjects) are matched by exact
    ``(author, title)``. Returns rows newly hidden.
    """
    return store.retire_examples(list(LEFTOVERS) + list(EARLY_TRIALS) + list(LEGACY_FORMAT)) + store.retire_titles(
        list(RETIRED_SCENARIOS) + list(RETIRED_AGENT_EXAMPLES)
    )
