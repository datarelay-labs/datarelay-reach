#!/usr/bin/env python3
"""Nothing that looks like a credential gets into a run ledger. Every value here is made up."""
import unittest

import test_reach_user_journey_run as ledger


class Secrets(unittest.TestCase):
    setUpClass = classmethod(ledger.Run.setUpClass.__func__)
    setUp, batch, put, bad = ledger.Run.setUp, ledger.Run.batch, ledger.Run.put, ledger.Run.bad

    def test_secrets_are_never_saved(self):
        self.bad("password, token or cookie", self.batch(result={"observed": "signed in with password: made-up-value-1 and it worked"}))
        log = self.base / "log.txt"
        log.write_text("authorization: Bearer made.up.value.that.is.long.enough")
        self.bad("log.txt looks as if", self.batch(evidence=[{"path": str(log), "what": "server log"}]))
        self.assertFalse(any((self.dir / "evidence").iterdir()))

    def test_ordinary_words_are_kept(self):
        self.assertEqual(self.put(self.batch(result={"observed": "the password field was empty and the token count was 1200"})), "RECORDED")


if __name__ == "__main__":
    unittest.main()
