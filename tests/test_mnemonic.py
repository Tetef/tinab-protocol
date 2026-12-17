"""BIP39 24-word seed: same 32 bytes as the ASCII hex form."""

from cercle.crypto import generate_keypair, pubkey_of
from cercle.mnemonic import entropy_to_mnemonic, mnemonic_to_entropy, parse_secret, wordlist


def test_wordlist_is_bip39_english():
    words = wordlist()
    assert len(words) == 2048
    assert words[0] == "abandon"
    assert words[-1] == "zoo"


def test_zero_entropy_vector():
    phrase = entropy_to_mnemonic(bytes(32))
    assert phrase.split()[0] == "abandon"
    assert len(phrase.split()) == 24
    assert mnemonic_to_entropy(phrase) == bytes(32)


def test_roundtrip_and_parse():
    priv, pub = generate_keypair()
    words = entropy_to_mnemonic(bytes.fromhex(priv))
    assert mnemonic_to_entropy(words).hex() == priv
    assert parse_secret(priv) == priv
    assert parse_secret(priv.upper()) == priv
    assert parse_secret(words) == priv
    assert parse_secret("  " + words.replace(" ", "  ") + " ") == priv
    assert pubkey_of(parse_secret(words)) == pub


def test_bad_checksum_and_count():
    priv, _ = generate_keypair()
    parts = entropy_to_mnemonic(bytes.fromhex(priv)).split()
    parts[-1] = "abandon" if parts[-1] != "abandon" else "ability"
    try:
        mnemonic_to_entropy(" ".join(parts))
        raise AssertionError("checksum")
    except ValueError as exc:
        assert "checksum" in str(exc) or "word" in str(exc)
    try:
        mnemonic_to_entropy("abandon " * 12)
        raise AssertionError("count")
    except ValueError:
        pass
