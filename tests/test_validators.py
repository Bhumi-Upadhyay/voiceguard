from voiceguard.validators import luhn_complete, luhn_ok, verhoeff_complete, verhoeff_ok


def test_luhn_known_vectors():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")


def test_luhn_complete_roundtrip():
    for body in ("453201511283036", "400000000000000", "999999999999999"):
        assert luhn_ok(luhn_complete(body))


def test_verhoeff_known_vectors():
    assert verhoeff_complete("236") == "2363"
    assert verhoeff_ok("2363") and not verhoeff_ok("2364")


def test_verhoeff_detects_single_digit_errors():
    good = verhoeff_complete("23456789012")
    for i in range(len(good)):
        bad = good[:i] + str((int(good[i]) + 1) % 10) + good[i + 1:]
        assert not verhoeff_ok(bad)