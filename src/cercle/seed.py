"""Demo network: tiered trust (Figure 3) + two islands (Figure 6) + scenarios."""

from __future__ import annotations

from pathlib import Path

from cercle.store import Store, User

TOP = ["sceau", "forensic", "nord", "chambre"]
MID = ["iris", "clara", "malik", "lea"]
LEAF = ["noura", "paul"]
EST = ["est_atelier", "est_gazette", "est_labo"]
OUEST = ["ouest_atelier", "ouest_gazette", "ouest_labo"]
MAIN = TOP + MID + LEAF

# Old scenarios, withdrawn on purpose (hidden at start-up by ``cercle.retired``).
# Their titles stay here only so the rows can be matched; nothing creates them.
T_UNANIME = "[Unanime] La fontaine de la halle, même heure sur cinq appareils"
T_MALGRE_FAKE = "[Accepté malgré des voix fake] Photo du convoi, un nœud crie au montage"
T_MALGRE_AUTH = "[Fabriqué malgré des voix authentic] Clip du ministre — phrase jamais dite"
T_BLOQUE = "[Bloqué] Horodatage de la coupure de courant"
T_ILOTS = "[Deux îlots] Le même pont, deux cercles qui ne se parlent pas"
RETIRED_SCENARIOS: tuple[tuple[str, str], ...] = (
    ("iris", T_UNANIME),
    ("sceau", T_MALGRE_FAKE),
    ("forensic", T_MALGRE_AUTH),
    ("lea", T_BLOQUE),
    ("est_gazette", T_ILOTS),
)

# Seven made-up objects ("agent-a" to "agent-d": a job shared out, a patch reviewed) were
# seeded here as examples until 2026-12-08. Withdrawn on the owner's request: the relay
# shows only what agents really filed and validated. They are no longer created, and
# ``cercle.retired`` hides the rows that exist, matched by exact ``(author, title)``.
RETIRED_AGENT_EXAMPLES: tuple[tuple[str, str], ...] = (
    ("agent-a", "Correctif 9c1f4e : les 12 tests passent"),
    ("agent-a", "Correctif 5b07d2 : la migration échoue sur une base vide"),
    ("agent-a", "Correctif 2d6c90 : les tests passent, deux relecteurs voient une régression"),
    ("agent-a", "T1 : prise par agent-a"),
    ("agent-b", "T2 : prise par agent-b"),
    ("agent-c", "T3 : prise par agent-c"),
    ("agent-b", "T1 : prise par agent-b (affirmation concurrente)"),
)


def people() -> list[User]:
    return [
        User("sceau", "Rédaction Le Sceau", "rédaction",
             "Journal quotidien. Slice : 3 des 4 institutions du premier cercle.", 3, TOP),
        User("forensic", "Atelier Forensic", "laboratoire",
             "Labo d’authentification d’images et de documents.", 3, TOP),
        User("nord", "Collectif Nord", "osint",
             "Collectif OSINT. Croise les sources ouvertes.", 3, TOP),
        User("chambre", "Chambre d’archives", "archives",
             "Conservation des originaux. Ne vote que ce qu’elle a vu.", 3, TOP),
        User("iris", "Iris Benali", "photojournaliste",
             "Photo. Fait confiance à deux institutions du premier cercle.", 3, ["iris"] + TOP),
        User("clara", "Clara Voss", "documentaliste",
             "Documents officiels et provenance des fichiers.", 3, ["clara"] + TOP),
        User("malik", "Malik Renard", "chercheur",
             "Détection de médias synthétiques — avis, pas oracle.", 3, ["malik"] + TOP),
        User("lea", "Léa Horton", "fact-check",
             "Cellule de vérification. S’appuie sur le premier cercle.", 3, ["lea"] + TOP),
        User("noura", "Noura K.", "citoyenne",
             "Témoin. Slice : elle-même et deux relais du second cercle.", 3, ["noura"] + MID),
        User("paul", "Paul M.", "citoyen",
             "Témoin. Autre slice du second cercle.", 3, ["paul"] + MID),
        User("est_atelier", "Atelier Est", "île-est",
             "Premier îlot. Quorum = les trois ateliers de l’est, unanimes. "
             "Ne connaît pas l’ouest.", 3, EST),
        User("est_gazette", "Gazette de l’Est", "île-est",
             "Journal local. Même slice que l’Atelier Est.", 3, EST),
        User("est_labo", "Labo Est", "île-est",
             "Labo municipal. Même slice.", 3, EST),
        User("ouest_atelier", "Atelier Ouest", "île-ouest",
             "Second îlot. Quorum = les trois de l’ouest, unanimes. "
             "Aucune slice en commun avec l’est — pas d’intersection (fig. 6).", 3, OUEST),
        User("ouest_gazette", "Gazette de l’Ouest", "île-ouest",
             "Journal local. Même slice que l’Atelier Ouest.", 3, OUEST),
        User("ouest_labo", "Labo Ouest", "île-ouest",
             "Labo municipal. Même slice.", 3, OUEST),
    ]


def seed(store: Store, upload_dir: Path | None = None) -> None:
    ensure_people(store)
    store.ensure_example_bots()
    store.ensure_all_signing_keys()
    store.backfill_bot_votes()
    store.resign_votes()
    from cercle.public_demo import ensure_desk

    ensure_desk(store)
    if upload_dir:
        _write_seed_svgs(upload_dir)


def ensure_people(store: Store) -> None:
    for u in people():
        existing = store.user(u.id)
        if existing is None:
            store.upsert_user(u)
        elif set(existing.trusted) != set(u.trusted) or existing.threshold != u.threshold:
            # Keep human-edited slices on the live demo nodes; only fill newcomers.
            if u.id in EST + OUEST:
                store.upsert_user(u)


def _write_seed_svgs(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    cards = {
        "seed_place.svg": ("Place du marché", "#3d5a45", "12 mars · 17:12"),
        "seed_discours.svg": ("Préfecture", "#1a1f3a", "prise unique · téléphone"),
        "seed_arrete.svg": ("Arrêté n° 48-2026", "#5c4a2a", "tampon + cachet"),
        "seed_aigle.svg": ("Fronton · source inconnue", "#9b1d2e", "suspect synthétique"),
        "seed_unanime.svg": ("Cinq empreintes identiques", "#2f4a38", "scénario 1 · unanime"),
        "seed_malgre_fake.svg": ("Résultat contesté", "#7a5420", "scénario 2 · accepté quand même"),
        "seed_malgre_auth.svg": ("Correctif relu", "#9a1f2e", "scénario 3 · pas de quorum"),
        "seed_bloque.svg": ("Horodatage · 2 contre 2", "#5c5648", "scénario 4 · bloqué"),
        "seed_ilots.svg": ("Le pont · Est ≠ Ouest", "#9a1f2e", "scénario 5 · réseau scindé"),
    }
    for name, (label, color, sub) in cards.items():
        path = directory / name
        path.write_text(
            f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 500">
  <rect width="800" height="500" fill="#e8dcc4"/>
  <rect x="36" y="36" width="728" height="428" fill="none" stroke="{color}" stroke-width="3"/>
  <circle cx="400" cy="210" r="72" fill="none" stroke="{color}" stroke-width="4"/>
  <text x="400" y="218" text-anchor="middle" font-family="Georgia, serif"
        font-size="18" fill="{color}">CERCLE</text>
  <text x="400" y="320" text-anchor="middle" font-family="Georgia, serif"
        font-size="26" fill="#1a1f3a">{label}</text>
  <text x="400" y="360" text-anchor="middle" font-family="Georgia, serif"
        font-size="16" fill="{color}">{sub}</text>
</svg>""",
            encoding="utf-8",
        )
