import hashlib
import base64
import unittest
from urllib.parse import parse_qs, urlsplit
from orca_login import Login

class LoginTest(unittest.TestCase):
    def test_pkce_and_single_use_state(self):
        flow = Login("public-client", "http://127.0.0.1:4567/callback")
        params = parse_qs(urlsplit(flow.authorize()).query)
        self.assertEqual(params["redirect_uri"], [flow.redirect])
        with self.assertRaises(ValueError):
            flow.exchange_params("wrong", "code")
        payload = flow.exchange_params(params["state"][0], "code")
        digest = hashlib.sha256(payload["code_verifier"].encode()).digest()
        self.assertEqual(params["code_challenge"], [base64.urlsafe_b64encode(digest).decode().rstrip("=")])
        with self.assertRaises(ValueError):
            flow.exchange_params(params["state"][0], "code")
