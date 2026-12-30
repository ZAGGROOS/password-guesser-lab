"""Unit tests for Password Guesser Lab — run with: python3 -m unittest -v"""
import unittest

from password_guesser import (
    LOCKOUT_ATTEMPTS,
    LOCKOUT_SECONDS,
    TABLE_CHARSETS,
    compare,
    create_passphrase,
    create_password,
    estimate_bruteforce,
    guess_number,
    human_time,
    length_table,
    lockout_simulation,
    mutations,
    mutations_preview,
    run_demo,
    targeted_attack,
    targeted_candidates,
)


class TestLevels(unittest.TestCase):
    def test_common_password_falls_at_level_1(self):
        r = run_demo("password")
        self.assertEqual(r["found_by"], 1)

    def test_name_plus_year_falls_at_level_2(self):
        r = run_demo("Ahmed2024")
        self.assertEqual(r["found_by"], 2)

    def test_short_mix_falls_at_level_3(self):
        r = run_demo("ab12")
        self.assertEqual(r["found_by"], 3)

    def test_strong_password_is_not_guessed(self):
        r = run_demo("Tr7!falcon-River-92")
        self.assertIsNone(r["found_by"])
        self.assertEqual(r["levels"][-1]["level"], 4)


class TestPieces(unittest.TestCase):
    def test_mutations_include_year_and_leet(self):
        m = list(mutations("ahmed"))
        self.assertIn("Ahmed2024", m)
        self.assertIn("4hm3d", m)

    def test_estimation_space(self):
        est = estimate_bruteforce("abcd", 1000.0)
        self.assertEqual(est["charset_size"], 26)
        self.assertEqual(est["space"], 26 ** 4)

    def test_created_password_resists_the_lab(self):
        pw = create_password()
        self.assertEqual(len(pw), 16)
        self.assertIsNone(run_demo(pw)["found_by"])

    def test_created_passphrase_shape(self):
        phrase = create_passphrase()
        words = phrase.rstrip("0123456789").rstrip("-").split("-")
        self.assertEqual(len(words), len(set(words)))

    def test_compare_weak_vs_strong(self):
        r = compare("Ahmed2024", "Tr7!falcon-River-92")
        self.assertEqual(r["first"]["found_by"], 2)
        self.assertIsNone(r["second"]["found_by"])

    def test_length_table_shape_and_growth(self):
        rows = length_table()
        self.assertEqual([r["length"] for r in rows], list(range(6, 17)))
        for label, size in TABLE_CHARSETS:
            times = [r["times"][label] for r in rows]
            # Each extra character multiplies the time by the charset size.
            for shorter, longer in zip(times, times[1:]):
                self.assertAlmostEqual(longer / shorter, size, places=6)
        # A random 6-char lowercase password falls in well under a second
        # at the table's stated rate; 16 chars with symbols is astronomical.
        self.assertLess(rows[0]["times"]["lowercase (26)"], 1)
        self.assertGreater(rows[-1]["times"]["+symbols (95)"], 1e15)

    def test_mutations_preview_sample_and_total(self):
        preview = mutations_preview("ahmed")
        self.assertEqual(preview["total"], len(list(mutations("ahmed"))))
        flat = [c for cands in preview["sample"].values() for c in cands]
        for expected in ("ahmed", "Ahmed", "AHMED", "4hm3d",
                         "ahmed123", "Ahmed2024"):
            self.assertIn(expected, flat)
        # Every previewed candidate is one the lab really tries.
        self.assertTrue(set(flat) <= set(mutations("ahmed")))

    def test_guess_number_exact_and_estimated(self):
        attempts, basis = guess_number("password")
        self.assertEqual(attempts, 8)  # level 1 position
        self.assertIn("level 1", basis)
        attempts, basis = guess_number("Ahmed2024")
        self.assertIn("level 2", basis)
        self.assertGreater(attempts, 8)
        attempts, basis = guess_number("Tr7!falcon-River-92")
        self.assertIn("estimated", basis)
        self.assertGreater(attempts, 10 ** 20)

    def test_lockout_simulation_contrast(self):
        sim = lockout_simulation("Ahmed2024")
        offline, online, locked = (s["seconds"] for s in sim["scenarios"])
        # Same password, wildly different survival: offline is instant,
        # lockout stretches the same guess count enormously.
        self.assertLess(offline, 1)
        self.assertGreater(online, offline)
        self.assertGreater(locked, online * 100)
        # Lockout math: a lock every LOCKOUT_ATTEMPTS guesses.
        expected_locks = (sim["attempts"] - 1) // LOCKOUT_ATTEMPTS
        self.assertAlmostEqual(
            locked - online, expected_locks * LOCKOUT_SECONDS, places=6)
        # A strong password survives even offline for ages.
        strong = lockout_simulation("Tr7!falcon-River-92")
        self.assertGreater(strong["scenarios"][0]["seconds"], 10 ** 12)

    def test_targeted_attack_finds_personal_password(self):
        r = targeted_attack("Ahmed1998", ["ahmed", "1998", "ahly"])
        self.assertTrue(r["found"])
        self.assertLess(r["attempts"], 5000)
        r = targeted_attack("ahly-ahmed!", ["ahmed", "1998", "ahly"])
        self.assertTrue(r["found"])

    def test_targeted_attack_misses_unrelated_password(self):
        r = targeted_attack("Tr7!falcon-River-92", ["ahmed", "1998", "ahly"])
        self.assertFalse(r["found"])
        # Bounded: the whole targeted family is far below the cap.
        self.assertLess(r["attempts"], r["cap"])

    def test_targeted_candidates_deduplicated_and_capped(self):
        cands = list(targeted_candidates(["ahmed", "1998"]))
        self.assertEqual(len(cands), len(set(cands)))
        self.assertIn("Ahmed1998", cands)
        self.assertIn("ahmed-1998", cands)
        self.assertLess(len(cands), 200_000)

    def test_human_time(self):
        self.assertIn("milliseconds", human_time(0.5))
        self.assertIn("years", human_time(400 * 86400 * 365))


if __name__ == "__main__":
    unittest.main()
