import unittest

from password_strength import evaluate_password


class EvaluatePasswordTests(unittest.TestCase):
    def test_strong_password_meets_length_and_character_requirements(self):
        rating, feedback = evaluate_password("LongerPassphrase9!")

        self.assertEqual(rating, "Strong")
        self.assertFalse(any("Add a " in suggestion for suggestion in feedback))

    def test_moderate_password_has_minimum_length_and_three_character_types(self):
        rating, _ = evaluate_password("GoodPass9")

        self.assertEqual(rating, "Moderate")

    def test_weak_password_reports_missing_requirements(self):
        rating, feedback = evaluate_password("short")

        self.assertEqual(rating, "Weak")
        self.assertTrue(any("12 characters" in suggestion for suggestion in feedback))
        self.assertTrue(any("uppercase" in suggestion for suggestion in feedback))
        self.assertTrue(any("number" in suggestion for suggestion in feedback))
        self.assertTrue(any("special character" in suggestion for suggestion in feedback))

    def test_whitespace_alone_does_not_count_as_special_character(self):
        _, feedback = evaluate_password("Long passphrase 9A")

        self.assertTrue(any("special character" in suggestion for suggestion in feedback))


if __name__ == "__main__":
    unittest.main()
