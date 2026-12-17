"""Unit tests for Password Guesser Lab — run with: python3 -m unittest -v"""
import unittest

from password_guesser import (
    compare,
    create_passphrase,
    create_password,
    estimate_bruteforce,
    human_time,
    mutations,
    run_demo,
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

    def test_human_time(self):
        self.assertIn("milliseconds", human_time(0.5))
        self.assertIn("years", human_time(400 * 86400 * 365))


if __name__ == "__main__":
    unittest.main()
