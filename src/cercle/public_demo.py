"""Public desk for the no-account demo.

One voice from ``guichet`` never ratifies a seal: its slice needs four of
five judges. Example bots only auto-vote authors with role ``mobile``.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import quote

from cercle import siteconf
from cercle.crypto import is_pubkey
from cercle.engine import AUTHENTIC, slice_ratified
from cercle.store import User

DESK_ID = "guichet"
JUDGES = ("sceau", "forensic", "nord", "chambre")
DESK_THRESHOLD = 4

_ERRORS = {
    "need_title": "Il faut un titre.",
    "too_big": "Titre ou texte trop long.",
    "mutable_url": "Un lien qui peut changer n’est pas accepté.",
    "text_blocked": "Ce texte n’est pas accepté.",
    "upload_big": "Fichier trop lourd (16 Mo maximum).",
    "upload_bad": "Fichier refusé. Types acceptés : jpg, png, webp, gif, pdf, txt.",
    "nsfw_blocked": "Fichier refusé : on ne l’héberge pas.",
    "minor_blocked": "Fichier refusé.",
    "rate_limited": "Trop de dépôts depuis cette adresse. Réessaie dans une heure.",
    "bad_hash": "Empreinte refusée. SHA-256 (64 hex) ou CID IPFS.",
    "hash_or_file_required": "Pour une photo ou un document, il faut le fichier ou son empreinte.",
    "unauthorized": "Déposer ou répondre comme juge demande Authorization: Bot <token>.",
    "need_signature": "Message signé tinab.vote/2 manquant. Voir /AGENTS.md.",
    "bad_signature": "Signature refusée.",
    "already_voted": "Vous avez déjà répondu sur cette publication.",
    "missing": "Objet introuvable.",
    "bad_stance": "Il n'y a qu'un message : valider. Pour écarter une affirmation, n'envoyez rien.",
    "quota_exceeded": "Plafond mensuel du bot atteint.",
    "need_name": "Il faut un pseudonyme.",
    "bad_name": "Pseudonyme refusé : 40 caractères au plus, lettres latines, chiffres, espace, point, tiret, apostrophe.",
    "own_key_no_file": (
        "Avec votre propre clé, ce formulaire ne prend que du texte : la signature d'un fichier ne couvre "
        "que son empreinte, pas le titre ni le texte qui l'accompagnent. Pour un fichier, passez par l'API "
        "(/AGENTS.md) ou laissez Tinab créer la clé."
    ),
    "not_signed": "Le dépôt n'a pas pu être signé : rien n'est publié. Réessayez.",
    "name_taken": "Ce pseudonyme est déjà porté par une autre clé sur ce relais. Choisissez-en un autre.",
    "need_key": "Cochez la case pour que Tinab crée vos clés, ou donnez votre identifiant et vos signatures.",
    "bad_pubkey": "Identifiant refusé : il faut 64 caractères hexadécimaux.",
    "need_keys": (
        "Clés inconnues : votre identifiant est l'empreinte SHA-256 de vos deux clés publiques, Ed25519 "
        "et ML-DSA-65. Enregistrez-les une fois (POST /api/v1/keys) ou joignez-les au message, sous "
        "« keys ». Voir /AGENTS.md."
    ),
    "format_retired": (
        "Le format tinab.vote/1, signé avec Ed25519 seul, a été retiré en décembre 2026 : signez "
        "tinab.vote/2, avec Ed25519 et ML-DSA-65, comme le décrit /AGENTS.md."
    ),
    "degenerate_pubkey": "Clé publique refusée : c'est l'un des huit points d'ordre faible d'Ed25519, sous lesquels une signature faite sans clé privée peut passer. Prenez la clé publique d'une clé privée Ed25519.",
    "form_bad_signature": (
        "Signature refusée. Collez le message signé tinab.vote/2 entier (JSON) : il porte votre "
        "identifiant dans « node », l'empreinte de ce dépôt dans « object » et vos deux signatures."
    ),
    "key_not_here": "Cette clé ne peut pas déposer par cette page.",
    "sig_stale": "Signature trop ancienne : la date « ts » du message signé doit avoir moins d'une heure.",
    "form_bad_bare": (
        "Signature refusée. Ce sont les deux signatures de vos clés sur le texte exact affiché ci-dessous : "
        "si vous avez changé le titre, le texte, le fichier ou le quorum, ce texte a changé aussi."
    ),
    "sig_used": "Cette signature a déjà servi pour une autre affirmation. Signez ce dépôt de nouveau.",
}


_ERRORS_EN = {
    "need_title": "A title is required.",
    "too_big": "Title or text is too long.",
    "mutable_url": "A link that can change (http or https) is not accepted.",
    "text_blocked": "This text is not accepted.",
    "upload_big": "File too large (16 MB maximum).",
    "upload_bad": "File refused. Accepted types: jpg, png, webp, gif, pdf, txt.",
    "nsfw_blocked": "File refused: we do not host it.",
    "minor_blocked": "File refused.",
    "rate_limited": "Too many deposits from this address. Try again in an hour.",
    "bad_hash": "Fingerprint refused. SHA-256 (64 hex) or an IPFS CID.",
    "hash_or_file_required": "A photo or a document needs the file or its fingerprint.",
    "unauthorized": "Filing or replying as a judge requires Authorization: Bot token.",
    "need_signature": "Signed tinab.vote/2 message missing. See /AGENTS.md.",
    "bad_signature": "Signature refused.",
    "already_voted": "You already replied on this post.",
    "missing": "Item not found.",
    "bad_stance": "There is one message: validate. To set a claim aside, send nothing.",
    "quota_exceeded": "The bot’s monthly cap is reached.",
    "need_name": "A pseudonym is required.",
    "bad_name": "Pseudonym refused: 40 characters at most, Latin letters, digits, space, dot, hyphen, apostrophe.",
    "own_key_no_file": (
        "With a key of your own, this form takes text only: the signature of a file covers its "
        "fingerprint alone, not the title or the text that go with it. For a file, use the API "
        "(/AGENTS.md) or let Tinab make the key."
    ),
    "not_signed": "The deposit could not be signed: nothing is published. Try again.",
    "name_taken": "That pseudonym already belongs to another key on this relay. Pick another one.",
    "need_key": "Tick the box so that Tinab makes your keys, or give your id and your signatures.",
    "bad_pubkey": "Id refused: it takes 64 hex characters.",
    "need_keys": (
        "Unknown keys: your id is the SHA-256 of your two public keys, Ed25519 and ML-DSA-65. Register "
        "them once (POST /api/v1/keys) or attach them to the message, as “keys”. See /AGENTS.md."
    ),
    "format_retired": (
        "The format tinab.vote/1, signed with Ed25519 alone, was retired in December 2026: sign "
        "tinab.vote/2, with Ed25519 and ML-DSA-65, as /AGENTS.md describes."
    ),
    "degenerate_pubkey": "Public key refused: it is one of the eight points of small order of Ed25519, under which a signature made without any private key can verify. Use the public key of an Ed25519 private key.",
    "form_bad_signature": (
        "Signature refused. Paste the whole signed tinab.vote/2 message (JSON): it carries your id in "
        "“node”, the fingerprint of this deposit in “object” and your two signatures."
    ),
    "key_not_here": "This key cannot file through this page.",
    "sig_stale": "Signature too old: the “ts” date of the signed message must be less than an hour old.",
    "form_bad_bare": (
        "Signature refused. They must be the two signatures of your keys on the exact text shown below: if "
        "you changed the title, the text, the file or the quorum, that text changed too."
    ),
    "sig_used": "That signature already served for another claim. Sign this deposit again.",
}


def error_text(code: str, lang: str = "fr") -> str:
    if lang == "en":
        return _ERRORS_EN.get(code, "Deposit refused.")
    return _ERRORS.get(code, "Dépôt refusé.")


def ensure_desk(store) -> User:
    existing = store.user(DESK_ID)
    weak = existing is not None and existing.threshold <= 1 and set(existing.trusted) <= {DESK_ID}
    if existing is None or weak:
        store.upsert_user(
            User(
                DESK_ID,
                "Guichet public",
                "desk",
                "Dépôt anonyme de la démo. Une voix ici ne fait pas un sceau.",
                DESK_THRESHOLD,
                [DESK_ID, *JUDGES],
            )
        )
    return store.user(DESK_ID)


def example_items(store, items: list | None = None) -> list:
    """Retired with the made-up agent examples (2026-12-08): always empty.

    What agents really filed is read through ``cercle.explorer``. Kept so callers keep working.
    """
    return []


def x_example_items(store, items: list | None = None) -> list:
    """Retired: the posts imported from X are no longer shown as examples.

    Kept so callers and templates keep working; always empty. The rows stay
    in the store, hidden (``retired_example``).
    """
    return []


NEUTRAL_HEADLINE = (
    "Pas lu avec votre quorum — indiquez les nœuds dont vous considérez la validation"
)
OUTSIDE_NOTE = "Les validations hors de votre quorum ne sont pas considérées."


def _parse_ts(raw: str | None) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M UTC",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _earliest(raws: list[str]) -> str | None:
    best: str | None = None
    best_dt: datetime | None = None
    for raw in raws:
        parsed = _parse_ts(raw)
        if parsed is None:
            continue
        if best_dt is None or parsed < best_dt:
            best_dt = parsed
            best = raw
    return best


def _age_phrase(raw: str | None, *, now: datetime | None = None) -> str:
    born = _parse_ts(raw)
    if born is None:
        return "à une date inconnue"
    moment = now or datetime.now(timezone.utc)
    days = max(0, (moment - born).days)
    if days <= 0:
        return "aujourd'hui"
    if days == 1:
        return "il y a 1 jour"
    return f"il y a {days} jours"


def _circle_phrase(n: int) -> str:
    if n <= 0:
        return "n'est dans le quorum de personne"
    if n == 1:
        return "est dans 1 quorum"
    return f"est dans {n} quorums"


def _judge_word(n: int) -> str:
    return "1 juge" if n == 1 else f"{n} juges"


def _circles_note(n: int) -> str:
    if n <= 0:
        body = "Aucun quorum distinct ne considère la validation des nœuds qui ont validé."
    elif n == 1:
        body = "1 quorum distinct considère la validation des nœuds qui ont validé."
    else:
        body = f"{n} quorums distincts considèrent la validation des nœuds qui ont validé."
    return body + " Ce nombre donne le contexte. Il ne remplace pas votre quorum."


def _factual(judges: list[dict]) -> str:
    n = len(judges)
    if n == 0:
        return "Aucune validation pour l'instant."
    if n == 1:
        judge = judges[0]
        age = judge["age_phrase"]
        if age == "à une date inconnue":
            when = "date de création inconnue"
        elif age == "aujourd'hui":
            when = "ce nœud a été créé aujourd'hui"
        else:
            when = f"ce nœud a été créé {age}"
        return f"1 nœud a validé : {judge['id']} ; {when} et {judge['quorum_phrase']}"
    return f"{n} nœuds ont validé : " + ", ".join(judge["id"] for judge in judges)


def network_line(validations: int) -> str:
    n = int(validations)
    return f"Réseau : {n} validation{'s' if n > 1 else ''}"


def circle_headline(
    auth_n: int,
    fake_n: int,
    spoken: int,
    auth_met: bool,
    fake_met: bool,
    size: int = 0,
) -> tuple[str, str]:
    """Wording only. A tie is never an agreement. The engine tally stays as it is."""
    total = size if size > 0 else auth_n + fake_n
    if spoken > 0 and auth_n != fake_n and auth_n > fake_n and auth_met:
        shown = total if total > 0 else auth_n
        return (f"Votre quorum est d'accord ({auth_n} sur {shown})", "authentic")
    # No message says "no": a quorum either reached its threshold, or has not yet.
    return ("Pas encore tranché", "neutral")


def _circle_state(resolved: list[str], views: dict, threshold, authentic: list[str]):
    auth_set = set(authentic)
    fake_set: set[str] = set()  # a node that does not agree sends nothing
    auth_n = sum(1 for uid in resolved if uid in auth_set)
    fake_n = sum(1 for uid in resolved if uid in fake_set)
    spoken = sum(
        1
        for uid in resolved
        if views.get(uid) is not None and getattr(views.get(uid), "voted", None)
    )
    need = 0
    if threshold is not None:
        try:
            need = int(threshold)
        except (TypeError, ValueError, OverflowError):
            need = 0
    auth_met = False
    fake_met = False
    if need >= 1 and resolved:
        auth_met = slice_ratified(need, resolved, auth_set)
        fake_met = slice_ratified(need, resolved, fake_set)
    headline, badge = circle_headline(
        auth_n, fake_n, spoken, auth_met, fake_met, size=len(resolved),
    )
    quorum = {
        "x": auth_n,
        "y": len(resolved),
        "fake": fake_n,
        "ratified": badge == "authentic",
        "spoken": spoken,
    }
    return headline, badge, quorum


def _waiting(store, item, users: dict) -> set[str]:
    """Judges whose validation does not count yet: they signed it with a quorum of their own that
    is not reached. Owner, 2026-12-16: a quorum is reached only when the conditions of every node
    involved are met. Named by key and by account id, as a reader may name a judge either way."""
    from cercle import explorer

    found = explorer.standing(store, item.id)
    if found is None:
        return set()
    met, signed = found
    out = set(signed - met)
    for user in users.values():
        pub = (user.pubkey or "").lower()
        if pub in out:
            out.add(user.id)
    return out


def seal_view(
    store,
    item,
    viewer_id: str | None,
    *,
    prefix: str = "",
    circle_ids: list | None = None,
    circle_threshold: int | None = None,
) -> dict:
    """Public wording. Does not change tally or any threshold."""
    status = getattr(item, "status", None)
    views = status.views if status is not None else {}
    users = {u.id: u for u in store.users()}
    authentic = [uid for uid, view in views.items() if view.voted == AUTHENTIC]
    waiting = _waiting(store, item, users)
    per, distinct = store.circles_for(authentic)
    judges = []
    base = prefix or ""
    for uid in authentic:
        user = users.get(uid)
        age = _age_phrase(_earliest(store.node_created_raw(uid)))
        quorums = int(per.get(uid, 0))
        judges.append(
            {
                "id": uid,
                "name": user.name if user else uid,
                "href": node_href(base, user, uid),
                "age_phrase": age,
                "quorums": quorums,
                "quorum_phrase": _circle_phrase(quorums),
                "in_any_quorum": quorums > 0,
                "in_viewer_quorum": False,
            }
        )
    mode = "anonymous"
    quorum = None
    outside = None
    headline = NEUTRAL_HEADLINE
    badge = "neutral"
    if circle_ids is not None:
        id_of_pub = {
            u.pubkey.lower(): u.id for u in users.values() if u.pubkey
        }
        # An id names the validations signed by that id: a node that moved from an id of format 1
        # to one of format 2 is two judges here, each counting where it is named.
        by_id = getattr(status, "by_id", None) or {}
        resolved: list[str] = []
        seen: set[str] = set()
        for raw in circle_ids:
            key = str(raw).strip()
            if not key:
                continue
            if key in users:
                uid = key
            elif is_pubkey(key.lower()):
                uid = key.lower()
            else:
                uid = id_of_pub.get(key.lower()) or key
            if uid in seen:
                continue
            seen.add(uid)
            resolved.append(uid)
        named_views = {**views, **by_id}
        named_authentic = list(authentic) + [p for p, v in by_id.items() if v.voted == AUTHENTIC]
        named_authentic = [uid for uid in named_authentic if uid not in waiting]
        headline, badge, quorum = _circle_state(
            resolved, named_views, circle_threshold, named_authentic
        )
        mode = "quorum"
        outside = OUTSIDE_NOTE
        trusted = set(resolved)
        for key in resolved:
            if is_pubkey(key):
                found = store.user_by_pubkey(key)
                if found is not None:
                    trusted.add(found.id)
        for judge in judges:
            judge["in_viewer_quorum"] = judge["id"] in trusted
    elif viewer_id and viewer_id in users:
        viewer = users[viewer_id]
        trusted_ids = list(viewer.trusted)
        headline, badge, quorum = _circle_state(
            trusted_ids, views, int(viewer.threshold), [uid for uid in authentic if uid not in waiting]
        )
        mode = "quorum"
        outside = OUTSIDE_NOTE
        trusted = set(trusted_ids)
        for judge in judges:
            judge["in_viewer_quorum"] = judge["id"] in trusted
    n = len(judges)
    va = int(getattr(status, "voted_authentic", 0) or 0) if status is not None else 0
    if mode == "anonymous" and va == 0:
        headline = "Pas encore tranché"
        badge = "neutral"
    network = network_line(va)
    return {
        "mode": mode,
        "headline": headline,
        "badge": badge,
        "authentic_according_to": n,
        "according": network,
        "network": network,
        "judges": judges,
        "factual": _factual(judges),
        "distinct_quorums": distinct,
        "quorums_note": _circles_note(distinct),
        "quorum": quorum,
        "outside_note": outside,
    }


_EN_HEAD = {
    NEUTRAL_HEADLINE: "Not read with your quorum — name the nodes whose validation you consider",
    "Pas encore tranché": "Not settled yet",
    OUTSIDE_NOTE: "Validations from outside your quorum are not considered.",
}


def _en_age(phrase: str) -> str:
    text = phrase or ""
    if text == "à une date inconnue":
        return "on an unknown date"
    if text == "aujourd'hui":
        return "today"
    if text == "il y a 1 jour":
        return "1 day ago"
    if text.startswith("il y a ") and text.endswith(" jours"):
        return text[len("il y a "):-len(" jours")] + " days ago"
    return text


def _en_circle(phrase: str) -> str:
    text = phrase or ""
    if text == "n'est dans le quorum de personne":
        return "is in no quorum"
    if text == "est dans 1 quorum":
        return "is in 1 quorum"
    if text.startswith("est dans ") and text.endswith(" quorums"):
        return "is in " + text[len("est dans "):-len(" quorums")] + " quorums"
    return text


def _factual_en(judges: list[dict]) -> str:
    n = len(judges)
    if n == 0:
        return "No validation yet."
    if n == 1:
        judge = judges[0]
        age = judge.get("age_phrase") or ""
        if age == "on an unknown date":
            when = "creation date unknown"
        elif age == "today":
            when = "this node was created today"
        else:
            when = f"this node was created {age}"
        return f"1 node validated: {judge['id']} ; {when} and {judge.get('quorum_phrase')}"
    return f"{n} nodes validated: " + ", ".join(str(judge["id"]) for judge in judges)


def _circles_note_en(n: int) -> str:
    if n <= 0:
        body = "No distinct quorum considers the validation of the nodes that validated."
    elif n == 1:
        body = "1 distinct quorum considers the validation of the nodes that validated."
    else:
        body = f"{n} distinct quorums consider the validation of the nodes that validated."
    return body + " This number is context. It does not replace your quorum."


_EN_NAMES = {
    "Rédaction Le Sceau": "Sceau Editorial Desk",
    "Relais Le Sceau": "Sceau Desk",
    "Atelier Forensic": "Forensic Workshop",
    "Relais Forensic": "Forensic Desk",
    "Collectif Nord": "North Collective",
    "Relais Nord": "North Desk",
    "Chambre d’archives": "Archives Room",
    "Chambre d'archives": "Archives Room",
    "Léa Horton": "Lea Horton",
    "Atelier Est": "East Workshop",
    "Gazette de l’Est": "East Gazette",
    "Gazette de l'Est": "East Gazette",
    "Labo Est": "East Lab",
    "Atelier Ouest": "West Workshop",
    "Gazette de l’Ouest": "West Gazette",
    "Gazette de l'Ouest": "West Gazette",
    "Labo Ouest": "West Lab",
    "Guichet public": "Public desk",
}

_EN_ROLES = {
    "rédaction": "newsroom",
    "laboratoire": "lab",
    "osint": "open sources",
    "archives": "archives",
    "photojournaliste": "photojournalist",
    "documentaliste": "documents",
    "chercheur": "researcher",
    "fact-check": "fact-check",
    "citoyenne": "citizen",
    "citoyen": "citizen",
    "île-est": "east quorum",
    "île-ouest": "west quorum",
    "desk": "public desk",
    "bot": "bot",
}

_EN_BIOS = {
    "sceau": "Daily newsroom. Trusts three of the four outlets in the first quorum.",
    "forensic": "Image and document lab.",
    "nord": "Open-source research group. Cross-checks public sources.",
    "chambre": "Keeps the originals. Replies only on what it has seen.",
    "iris": "Photographer. Trusts two outlets in the first quorum.",
    "clara": "Official documents and where files come from.",
    "malik": "Looks at synthetic media. An opinion, not an oracle.",
    "lea": "Verification desk. Relies on the first quorum.",
    "noura": "Witness. Trusts herself and two people in the second quorum.",
    "paul": "Witness. Another group in the second quorum.",
    "est_atelier": "East quorum. The three east workshops agree together. They do not know the west.",
    "est_gazette": "Local paper. Same quorum as the East Workshop.",
    "est_labo": "Town lab. Same quorum.",
    "ouest_atelier": "West quorum. The three west workshops agree together. No shared quorum with the east.",
    "ouest_gazette": "Local paper. Same quorum as the West Workshop.",
    "ouest_labo": "Town lab. Same quorum.",
    "guichet": "Anonymous desk for the demo. One reply here does not decide the quorum.",
    "bot_sceau": "Example account. Often agrees on posts from new people.",
    "bot_forensic": "Example lab account. Checks the fingerprint, not the intent.",
    "bot_nord": "Example research account. Cross-checks public sources.",
}

_FR_BIOS = {
    "sceau": "Journal quotidien. Fait confiance à trois des quatre médias du premier quorum.",
    "forensic": "Atelier d’images et de documents.",
    "nord": "Groupe de sources ouvertes. Croise les sources publiques.",
    "chambre": "Conserve les originaux. Ne répond que sur ce qu’elle a vu.",
    "iris": "Photographe. Fait confiance à deux médias du premier quorum.",
    "clara": "Documents officiels et provenance des fichiers.",
    "malik": "Regarde les médias synthétiques. Un avis, pas un oracle.",
    "lea": "Cellule de vérification. S’appuie sur le premier quorum.",
    "noura": "Témoin. Elle-même et deux personnes du second quorum.",
    "paul": "Témoin. Un autre groupe du second quorum.",
    "est_atelier": "Quorum de l’est. Les trois ateliers de l’est se font confiance. Ils ne connaissent pas l’ouest.",
    "est_gazette": "Journal local. Même quorum que l’atelier de l’est.",
    "est_labo": "Labo municipal. Même quorum.",
    "ouest_atelier": "Quorum de l’ouest. Les trois de l’ouest se font confiance. Aucun quorum en commun avec l’est.",
    "ouest_gazette": "Journal local. Même quorum que l’atelier de l’ouest.",
    "ouest_labo": "Labo municipal. Même quorum.",
    "guichet": "Guichet anonyme de la démo. Une réponse ici ne décide pas pour le quorum.",
    "bot_sceau": "Compte d’exemple. Dit souvent d'accord sur les publications des nouveaux.",
    "bot_forensic": "Compte d’exemple. Vérifie l’empreinte, pas l’intention.",
    "bot_nord": "Compte d’exemple. Croise les sources publiques.",
}


def display_title(stored: object, lang: str = "en") -> str:
    """Natural title for HTML and the app. Stored titles stay unchanged."""
    raw = str(stored or "")
    code = "fr" if lang == "fr" else "en"
    table = _title_table().get(raw)
    if table:
        return table[code]
    return re.sub(r"^\[[^\]]*\]\s*", "", raw)


def display_name(name: object, lang: str = "en") -> str:
    raw = str(name or "")
    if lang == "fr" or not raw:
        return raw
    return _EN_NAMES.get(raw, raw)


def display_role(role: object, lang: str = "en") -> str:
    raw = str(role or "")
    if lang != "en" or not raw:
        return raw
    return _EN_ROLES.get(raw, raw)


def display_bio(user_id: str, bio: object, lang: str = "en") -> str:
    code = "fr" if lang == "fr" else "en"
    table = _FR_BIOS if code == "fr" else _EN_BIOS
    if user_id in table:
        return table[user_id]
    return str(bio or "")


def _title_table() -> dict:
    """Display titles by language, keyed by stored title. Empty since the made-up examples left."""
    return {}


def _body_table() -> dict:
    """Display bodies by language, keyed by stored title. Empty since the made-up examples left."""
    return {}


def localize_display(display: dict | None, lang: str) -> dict | None:
    """English chrome for HTML only. seal_view itself stays French for the API."""
    if lang != "en" or not display:
        return display
    out = dict(display)
    head = display.get("headline") or ""
    agree = re.fullmatch(r"Votre quorum est d'accord \((\d+) sur (\d+)\)", head)
    if agree:
        out["headline"] = f"Your quorum agrees ({agree.group(1)} of {agree.group(2)})"
    else:
        out["headline"] = _EN_HEAD.get(head, head)
    net = display.get("network") or ""
    matched = re.fullmatch(r"Réseau : (\d+) validations?", net)
    if matched:
        out["network"] = (
            f"Network: {matched.group(1)} validation{'s' if int(matched.group(1)) > 1 else ''}"
        )
        out["according"] = out["network"]
    note = display.get("outside_note")
    if note:
        out["outside_note"] = _EN_HEAD.get(note, note)
    judges = []
    for row in display.get("judges") or []:
        copied = dict(row)
        copied["name"] = display_name(copied.get("name") or "", "en")
        copied["age_phrase"] = _en_age(copied.get("age_phrase") or "")
        copied["quorum_phrase"] = _en_circle(copied.get("quorum_phrase") or "")
        judges.append(copied)
    out["judges"] = judges
    out["factual"] = _factual_en(judges)
    try:
        distinct = int(display.get("distinct_quorums") or 0)
    except (TypeError, ValueError):
        distinct = 0
    out["quorums_note"] = _circles_note_en(distinct)
    return out


def shown_title(item, lang: str) -> str:
    """English claim by default. French claim only when the page is French."""
    if lang == "fr":
        french = getattr(item, "title_fr", None)
        if french:
            return str(french)
    return display_title(getattr(item, "title", ""), lang)


def source_link_label(lang: str) -> str:
    if lang == "fr":
        return "Voir le post sur X"
    return "See the post on X"


def note_line(item, lang: str) -> str:
    """Community-note sentence only when replies mention one. Never the note text."""
    if not int(getattr(item, "note_hint", 0) or 0):
        return ""
    if lang == "fr":
        return "Des réponses mentionnent une note de la communauté"
    return "Replies mention a community note"


def x_context(item, lang: str) -> str | None:
    """Quoted post, author, date, and the Post X label. The link is separate."""
    if not getattr(item, "source_id", None):
        return None
    lines = []
    quote = (getattr(item, "body", None) or "").strip()
    if quote:
        lines.append(f"« {quote} »" if lang == "fr" else f"“{quote}”")
    handle = (getattr(item, "source_handle", None) or "").strip().lstrip("@")
    when = (getattr(item, "source_date", None) or "").strip()[:10]
    meta = []
    if handle:
        meta.append("@" + handle)
    if when:
        meta.append(when)
    if meta:
        lines.append(" · ".join(meta))
    lines.append("Post X")
    noted = note_line(item, lang)
    if noted:
        lines.append(noted)
    return "\n".join(lines)


def shown_body(item, lang: str) -> str:
    """Natural copy at render time. The stored body stays as seeded."""
    composed = x_context(item, lang)
    if composed is not None:
        return composed
    body = getattr(item, "body", None) or ""
    table = _body_table().get(getattr(item, "title", ""))
    if not table:
        return body
    return table["fr" if lang == "fr" else "en"]


def judge_profile(store, uid: str, lang: str = "fr") -> dict | None:
    user = store.user(uid)
    if not user:
        return None
    per, _distinct = store.circles_for([uid])
    quorums = int(per.get(uid, 0))
    age = _age_phrase(_earliest(store.node_created_raw(uid)))
    if lang == "en":
        if age == "à une date inconnue":
            age_sentence = "Creation date unknown."
        elif age == "aujourd'hui":
            age_sentence = "This judge was created today."
        else:
            age_sentence = f"This judge was created {_en_age(age)}."
        if quorums <= 0:
            circle_sentence = "This judge is in no quorum."
        elif quorums == 1:
            circle_sentence = "1 distinct quorum trusts this judge."
        else:
            circle_sentence = f"{quorums} distinct quorums trust this judge."
    elif age == "à une date inconnue":
        age_sentence = "Date de création inconnue."
    elif age == "aujourd'hui":
        age_sentence = "Ce juge a été créé aujourd'hui."
    else:
        age_sentence = f"Ce juge a été créé {age}."
    if lang != "en":
        if quorums <= 0:
            circle_sentence = "Ce juge n'est dans le quorum de personne."
        elif quorums == 1:
            circle_sentence = "1 quorum distinct fait confiance à ce juge."
        else:
            circle_sentence = f"{quorums} quorums distincts font confiance à ce juge."
    return {
        "id": user.id,
        "name": display_name(user.name, lang),
        "bio": display_bio(user.id, user.bio, lang),
        "role": display_role(user.role, lang),
        "age_sentence": age_sentence,
        "quorum_sentence": circle_sentence,
        "quorums": quorums,
    }


def public_verdict(
    item_id: int,
    *,
    judges: list | None = None,
    threshold: int | None = None,
    lang: str = "fr",
) -> dict | None:
    from cercle import app as appmod
    from cercle.api import _item_payload
    from cercle.crypto import is_pubkey, verify_vote

    st = appmod.store()
    it = st.item(int(item_id), None)
    if not it or it.hidden:
        return None
    names = {u.id: u.name for u in st.users()}
    pubs = {u.id: u.pubkey for u in st.users()}
    payload = _item_payload(it, views=True, prefix=appmod.PREFIX, names=names)
    digest = payload.get("object")
    voters = []
    for uid, stance in st.votes_for(it.id).items():
        bull = st.bulletin(uid, it.id)
        verified = bool(bull and st.verify_stored(uid, bull, digest=digest))
        voters.append(
            {
                "id": uid,
                "name": names.get(uid, uid),
                "voted": stance,
                "verified": verified,
            }
        )
    media = payload.get("media_url")
    if media and media.startswith("/"):
        media = siteconf.canonical() + media
    status = it.status
    shown = seal_view(
        st,
        it,
        None,
        prefix=appmod.PREFIX,
        circle_ids=judges if judges is not None else None,
        circle_threshold=threshold if judges is not None else None,
    )
    if lang == "en":
        shown = localize_display(shown, "en")
    return {
        "id": it.id,
        "title": it.title,
        "kind": it.kind,
        "object": digest,
        "claim_text": payload.get("claim_text"),
        "media_url": media,
        "seal": None,
        "seal_basis": None,
        "headline": shown["headline"],
        "note": shown["factual"],
        "according": shown["according"],
        "network": shown["network"],
        "judges": [row["id"] for row in shown["judges"]],
        "judge_list": shown["judges"],
        "distinct_quorums": shown["distinct_quorums"],
        "quorums_note": shown["quorums_note"],
        "authentic_according_to": shown["authentic_according_to"],
        "quorum": shown["quorum"],
        "outside_note": shown["outside_note"],
        "display": shown,
        "validations": status.voted_authentic if status else 0,
        # Same number under its earlier name, kept for clients written before 2026-12-08.
        "voted_authentic": status.voted_authentic if status else 0,
        "ratified_authentic": bool(status and status.ratified_authentic),
        "voters": voters,
        "demo_url": f"{siteconf.canonical()}/demo/{it.id}",
    }


def check_text(title: str, body: str) -> str | None:
    from cercle import app as appmod
    from cercle.api import _looks_mutable_url
    from cercle.nsfw import inspect_text

    title = title.strip()
    body = body.strip()
    if not title:
        return "need_title"
    if len(title) > appmod.MAX_TITLE or len(body) > appmod.MAX_BODY:
        return "too_big"
    if _looks_mutable_url(title) or _looks_mutable_url(body):
        return "mutable_url"
    gate = inspect_text(f"{title}\n{body}")
    if gate.blocked:
        return "text_blocked"
    return None


_NAME_RE = re.compile(r"^[0-9A-Za-zÀ-ÖØ-öø-ÿŒœ .'-]{1,40}$")


def clean_name(name: str) -> str:
    """Compatibility forms folded (full-width letters and the like), spaces collapsed."""
    return " ".join(unicodedata.normalize("NFKC", str(name or "")).split())


def _name_key(name: object) -> str:
    """What two pseudonyms are compared on: no case, no accent, single spaces."""
    flat = unicodedata.normalize("NFKD", clean_name(str(name or "")))
    flat = "".join(c for c in flat if not unicodedata.combining(c)).casefold()
    return flat.replace("œ", "oe").replace("æ", "ae")


def check_name(store, name: str, *, own_id: str | None = None) -> str | None:
    """A pseudonym typed on the trial page: short, plain, and not the name of another key."""
    from cercle.api import _looks_mutable_url
    from cercle.nsfw import inspect_text

    name = clean_name(name)
    if not name:
        return "need_name"
    wanted = _name_key(name)
    # Latin letters only: a look-alike from another alphabet must not pass for an existing name.
    if not _NAME_RE.match(name) or _looks_mutable_url(name) or "tinab" in wanted.replace(" ", ""):
        return "bad_name"
    if inspect_text(name).blocked:
        return "bad_name"
    for user in store.users():
        if user.id == own_id:
            continue
        shown = {_name_key(user.name), _name_key(display_name(user.name, "en")),
                 _name_key(display_name(user.name, "fr"))}
        if wanted in shown:
            return "name_taken"
    try:        # the explorer shows the team's agents under the name of their registry
        from cercle import explorer

        if wanted in {_name_key(entry[1]) for entry in explorer._load_registry()[1].values()}:
            return "name_taken"
    except Exception:
        pass
    return None


def node_href(base: str, user, uid: str) -> str:
    """Where a signer's name leads: its page in the explorer when it signs with a key of its own."""
    pub = getattr(user, "pubkey", None)
    if user is not None and user.role in ("bot", "agent") and pub:
        return f"{base}/explorer/agent/{pub}"
    return f"{base}/juge/{quote(str(uid), safe='')}"


def check_digest(kind: str, digest: str, *, has_file: bool) -> str | None:
    from cercle.api import CID_RE, SHA_RE

    digest = (digest or "").strip()
    if digest.lower().startswith("seed-"):
        return "bad_hash"
    if digest and not (SHA_RE.match(digest.lower()) or CID_RE.match(digest)):
        return "bad_hash"
    if kind != "claim" and not digest and not has_file:
        return "hash_or_file_required"
    return None


def create_deposit(
    *,
    author_id: str,
    kind: str,
    title: str,
    body: str,
    filename: str | None = None,
    sha256: str | None = None,
    mime: str | None = None,
    stance: str | None = None,
    bulletin: dict | None = None,
) -> int:
    """File a claim. ``stance`` is ``authentic`` to validate it at once, None to only file it."""
    from cercle import app as appmod
    from cercle.store import claim_type_for

    st = appmod.store()
    if author_id == DESK_ID:
        ensure_desk(st)
    item_id = st.add_item(
        author_id,
        kind,
        title.strip(),
        body.strip(),
        filename,
        (sha256 or None),
        mime,
        claim_type=claim_type_for(kind, title.strip(), body.strip(), bulletin),
    )
    if stance == AUTHENTIC:
        st.cast(author_id, item_id, AUTHENTIC, bulletin=bulletin)
    return item_id
