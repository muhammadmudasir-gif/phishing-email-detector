import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import phishing_detector as pd  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def load(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


class TestVerdicts(unittest.TestCase):
    def test_obvious_phish(self):
        r = pd.analyze(load("phish1.eml"))
        self.assertEqual(r["verdict"], "PHISHING")
        self.assertGreaterEqual(r["score"], 60)

    def test_legit_mail_is_safe(self):
        r = pd.analyze(load("legit1.eml"))
        self.assertEqual(r["verdict"], "LIKELY SAFE")
        self.assertEqual(r["score"], 0)

    def test_prize_scam_is_flagged(self):
        r = pd.analyze(load("suspicious1.eml"))
        self.assertIn(r["verdict"], ("SUSPICIOUS", "PHISHING"))

    def test_score_capped_at_100(self):
        self.assertLessEqual(pd.analyze(load("phish1.eml"))["score"], 100)


class TestLinks(unittest.TestCase):
    def test_raw_ip(self):
        self.assertTrue(any("raw IP" in r for _, r in pd.analyze_link("http://10.0.0.5/login")))

    def test_shortener(self):
        self.assertTrue(any("shortener" in r for _, r in pd.analyze_link("https://bit.ly/abc")))

    def test_at_sign_trick(self):
        f = pd.analyze_link("https://paypal.com@evil.example/login")
        self.assertTrue(any("'@'" in r for _, r in f))

    def test_mismatched_text(self):
        f = pd.analyze_link("http://evil.example/x", "https://www.paypal.com/verify")
        self.assertTrue(any("actually goes to" in r for _, r in f))

    def test_brand_spoof(self):
        f = pd.analyze_link("https://paypal.secure-check.example/login")
        self.assertTrue(any("Brand 'paypal'" in r for _, r in f))

    def test_real_brand_not_flagged(self):
        f = pd.analyze_link("https://www.paypal.com/signin")
        self.assertFalse(any("Brand" in r for _, r in f))

    def test_clean_https_link(self):
        self.assertEqual(pd.analyze_link("https://www.iiu.edu.pk/courses"), [])

    def test_executable_link(self):
        f = pd.analyze_link("https://files.example.org/setup.exe")
        self.assertTrue(any("executable" in r for _, r in f))


class TestEdgeCases(unittest.TestCase):
    def test_empty_input(self):
        r = pd.analyze("")
        self.assertEqual(r["verdict"], "LIKELY SAFE")
        self.assertEqual(r["links"], [])

    def test_plain_text_no_headers(self):
        r = pd.analyze("Urgent! Verify your account immediately at http://1.2.3.4/login")
        self.assertIn(r["verdict"], ("SUSPICIOUS", "PHISHING"))

    def test_malformed_url_does_not_crash(self):
        pd.analyze_link("http://[bad-url/")

    def test_registrable_domain(self):
        self.assertEqual(pd.registrable_domain("mail.google.com"), "google.com")
        self.assertEqual(pd.registrable_domain("www.iiu.edu.pk"), "iiu.edu.pk")

    def test_multipart_message(self):
        raw = (
            "From: a@b.com\nSubject: hi\nMIME-Version: 1.0\n"
            'Content-Type: multipart/alternative; boundary="X"\n\n'
            "--X\nContent-Type: text/plain\n\nhello there\n--X--\n"
        )
        self.assertEqual(pd.analyze(raw)["verdict"], "LIKELY SAFE")


if __name__ == "__main__":
    unittest.main()
