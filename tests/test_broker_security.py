"""
tests/test_broker_security.py
Comprehensive Cryptographic Security Test Suite for PICB Broker (Audit Rounds 6.1 - 6.4).
Validates:
  - Test 1: Forged cryptographic signature (token signed with wrong RSA key) -> Rejected
  - Test 2: Payload tampering (altered job_id without re-signing) -> Rejected
  - Test 3: Invalid issuer (unexpected iss) -> Rejected
  - Test 4: Invalid audience (unexpected aud) -> Rejected
  - Test 5: Expired token (exp < now) -> Rejected
  - Test 6: Missing required claims (no job_id) -> Rejected
  - Test 7: Cross-job retrieval (Job A requesting Job B credentials) -> AccessDenied
  - Test 8: Valid authentic token -> Accepted, distinct cache binding
  - Test 9: Robust statistical latency benchmarking of RS256 verification (N=200)
  - Test 10: Missing 'iat' claim -> Rejected
  - Test 11: Missing 'project_id' claim -> Rejected
  - Test 12: Project ID mismatch -> AccessDenied
  - Test 13: Missing 'pipeline_id' claim -> Rejected
  - Test 14: Pipeline ID mismatch -> AccessDenied
  - Test 15: Invalid 'job_id' format (non-numeric) -> Rejected
"""

import unittest
import time
import base64
import json
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from benchmarks.broker_service import PipelineCredentialBroker

class TestBrokerSecurity(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Generate primary trusted RSA key pair for tests (2048-bit)
        cls.trusted_priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.trusted_pub_key = cls.trusted_priv_key.public_key()
        cls.trusted_pub_pem = cls.trusted_pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cls.trusted_kid = "trusted-gitlab-key-1"

        # Generate an attacker RSA key pair (untrusted)
        cls.attacker_priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.attacker_kid = "attacker-key-evil"

    def setUp(self):
        # Initialize broker with injected trusted public keys (replaces remote JWKS for deterministic unit testing)
        self.broker = PipelineCredentialBroker(
            pipeline_id="999",
            expected_jobs=2,
            sts_endpoint="http://minio:9000",
            role_arn="arn:minio:iam:::role/dummy",
            expected_issuer="http://gitlab",
            expected_audience="minio-client",
            expected_project_id="1",
            trusted_public_keys={
                self.trusted_kid: self.trusted_pub_pem,
                "__default__": self.trusted_pub_pem,
            }
        )

    def _create_token(self, job_id: str = "101", pipeline_id: str = "999", project_id: str = "1",
                      iss: str = "http://gitlab", aud: str = "minio-client",
                      exp_offset: int = 3600, key=None, kid: str = None, alg: str = "RS256",
                      include_iat: bool = True):
        signing_key = key if key is not None else self.trusted_priv_key
        key_id = kid if kid is not None else self.trusted_kid
        payload = {
            "sub": f"project:{project_id}:job:{job_id}",
            "job_id": job_id,
            "pipeline_id": pipeline_id,
            "project_id": project_id,
            "iss": iss,
            "aud": aud,
            "exp": int(time.time()) + exp_offset,
        }
        if include_iat:
            payload["iat"] = int(time.time())
        headers = {"kid": key_id, "alg": alg}
        return jwt.encode(payload, signing_key, algorithm=alg, headers=headers)

    def test_1_forged_cryptographic_signature(self):
        """
        Test 1 — Forged signature: Token signed by attacker's private key must be rejected.
        """
        forged_token = self._create_token(
            job_id="101",
            key=self.attacker_priv_key,
            kid=self.attacker_kid
        )
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(forged_token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("AuthenticationFailed", err)
        print(f"\n[Test 1 PASSED] Forged signature rejected: {err}")

    def test_2_payload_tampering(self):
        """
        Test 2 — Payload tampering: Changing job_id in base64 payload without valid signature must fail.
        """
        valid_token = self._create_token(job_id="101")
        parts = valid_token.split(".")
        
        # Tamper payload part to claim job_id: 102
        payload_dict = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        payload_dict["job_id"] = "102"
        tampered_b64 = base64.urlsafe_b64encode(json.dumps(payload_dict).encode("utf-8")).decode("utf-8").rstrip("=")
        tampered_token = f"{parts[0]}.{tampered_b64}.{parts[2]}"

        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(tampered_token, claimed_job_id="102")
        self.assertFalse(is_auth)
        self.assertIn("verification failed", err.lower())
        print(f"[Test 2 PASSED] Tampered payload rejected: {err}")

    def test_3_invalid_issuer(self):
        """
        Test 3 — Invalid issuer: Correctly signed token with untrusted iss must be rejected.
        """
        evil_iss_token = self._create_token(job_id="101", iss="http://evil-attacker-gitlab.com")
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(evil_iss_token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("issuer", err.lower())
        print(f"[Test 3 PASSED] Untrusted issuer rejected: {err}")

    def test_4_invalid_audience(self):
        """
        Test 4 — Invalid audience: Correctly signed token intended for another service must be rejected.
        """
        wrong_aud_token = self._create_token(job_id="101", aud="some-other-audience")
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(wrong_aud_token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("audience", err.lower())
        print(f"[Test 4 PASSED] Invalid audience rejected: {err}")

    def test_5_expired_token(self):
        """
        Test 5 — Expired token: Token with exp in the past must be rejected.
        """
        expired_token = self._create_token(job_id="101", exp_offset=-120)
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(expired_token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("expired", err.lower())
        print(f"[Test 5 PASSED] Expired token rejected: {err}")

    def test_6_missing_required_claims(self):
        """
        Test 6 — Missing claims: Token without job_id must be rejected.
        """
        payload = {
            "iss": "http://gitlab",
            "aud": "minio-client",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "pipeline_id": "999",
            "project_id": "1",
            # missing job_id
        }
        token = jwt.encode(payload, self.trusted_priv_key, algorithm="RS256", headers={"kid": self.trusted_kid})
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("missing required 'job_id' claim", err.lower())
        print(f"[Test 6 PASSED] Missing job_id rejected: {err}")

    def test_7_cross_job_retrieval(self):
        """
        Test 7 — Cross-job retrieval: Job A presenting authentic token for job 101 attempting
        to retrieve credentials of job 102 must be rejected.
        """
        token_101 = self._create_token(job_id="101")
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token_101, claimed_job_id="102")
        self.assertFalse(is_auth)
        self.assertIn("AccessDenied", err)
        self.assertIn("102", err)
        self.assertIn("101", err)
        print(f"[Test 7 PASSED] Cross-job retrieval blocked: {err}")

    def test_8_valid_authentic_token(self):
        """
        Test 8 — Valid token: Correctly signed token with all claims passes cryptographic verification
        and authorizes strictly the authenticated job identity.
        """
        token_101 = self._create_token(job_id="101")
        auth_id, is_auth, err, t_ms = self.broker.verify_and_authorize_token(token_101, claimed_job_id="101")
        self.assertTrue(is_auth)
        self.assertEqual(auth_id, "101")
        self.assertEqual(err, "")
        print(f"[Test 8 PASSED] Valid token authenticated in {t_ms:.4f} ms")

    def test_9_benchmark_rs256_verification_latency(self):
        """
        Test 9 — High-resolution benchmarking of RS256 signature verification overhead (N=200).
        Measures: Mean, Median, StdDev, Min, Max, P95.
        """
        import numpy as np
        token = self._create_token(job_id="101")
        latencies = []
        for _ in range(200):
            _, is_auth, _, t_ms = self.broker.verify_and_authorize_token(token, claimed_job_id="101")
            self.assertTrue(is_auth)
            latencies.append(t_ms)

        mean_l = float(np.mean(latencies))
        median_l = float(np.median(latencies))
        std_l = float(np.std(latencies))
        min_l = float(np.min(latencies))
        max_l = float(np.max(latencies))
        p95_l = float(np.percentile(latencies, 95))

        print(f"\n=== TEST 9: RS256 CRYPTOGRAPHIC VERIFICATION LATENCY (N=200) ===")
        print(f"  Samples (N):   {len(latencies)}")
        print(f"  Mean:          {mean_l:.4f} ms")
        print(f"  Median (p50):  {median_l:.4f} ms")
        print(f"  Std Dev:       {std_l:.4f} ms")
        print(f"  P95:           {p95_l:.4f} ms")
        print(f"  Min / Max:     {min_l:.4f} ms / {max_l:.4f} ms")
        print(f"==================================================================")
        self.assertLess(median_l, 0.5)

    def test_10_missing_iat_claim(self):
        """
        Test 10 — Missing iat claim: Token without 'iat' must be strictly rejected.
        """
        token_no_iat = self._create_token(job_id="101", include_iat=False)
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token_no_iat, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("missing required claim", err.lower())
        print(f"[Test 10 PASSED] Missing 'iat' rejected: {err}")

    def test_11_missing_project_id_claim(self):
        """
        Test 11 — Missing project_id claim: Token without 'project_id' when expected_project_id is set must fail.
        """
        payload = {
            "iss": "http://gitlab",
            "aud": "minio-client",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "job_id": "101",
            "pipeline_id": "999",
            # missing project_id
        }
        token = jwt.encode(payload, self.trusted_priv_key, algorithm="RS256", headers={"kid": self.trusted_kid})
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("missing required 'project_id' claim", err.lower())
        print(f"[Test 11 PASSED] Missing 'project_id' rejected: {err}")

    def test_12_project_id_mismatch(self):
        """
        Test 12 — Project ID mismatch: Token from another project (e.g. project_id=2) must be rejected.
        """
        token_wrong_proj = self._create_token(job_id="101", project_id="2")
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token_wrong_proj, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("accessdenied", err.lower())
        self.assertIn("project_id", err.lower())
        print(f"[Test 12 PASSED] Project mismatch rejected: {err}")

    def test_13_missing_pipeline_id_claim(self):
        """
        Test 13 — Missing pipeline_id claim: Token without 'pipeline_id' must be rejected.
        """
        payload = {
            "iss": "http://gitlab",
            "aud": "minio-client",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "job_id": "101",
            "project_id": "1",
            # missing pipeline_id
        }
        token = jwt.encode(payload, self.trusted_priv_key, algorithm="RS256", headers={"kid": self.trusted_kid})
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("missing required 'pipeline_id' claim", err.lower())
        print(f"[Test 13 PASSED] Missing 'pipeline_id' rejected: {err}")

    def test_14_pipeline_id_mismatch(self):
        """
        Test 14 — Pipeline ID mismatch: Token from another pipeline (e.g. pipeline_id=888) must be rejected.
        """
        token_wrong_pipe = self._create_token(job_id="101", pipeline_id="888")
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token_wrong_pipe, claimed_job_id="101")
        self.assertFalse(is_auth)
        self.assertIn("accessdenied", err.lower())
        self.assertIn("pipeline_id", err.lower())
        print(f"[Test 14 PASSED] Pipeline mismatch rejected: {err}")

    def test_15_invalid_job_id_format(self):
        """
        Test 15 — Invalid job_id format: Non-numeric job_id must be rejected.
        """
        token_bad_job = self._create_token(job_id="invalid_not_a_number")
        auth_id, is_auth, err, _ = self.broker.verify_and_authorize_token(token_bad_job, claimed_job_id="invalid_not_a_number")
        self.assertFalse(is_auth)
        self.assertIn("invalid 'job_id' format", err.lower())
        print(f"[Test 15 PASSED] Invalid job_id format rejected: {err}")

if __name__ == "__main__":
    unittest.main()
