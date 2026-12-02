"""
benchmarks/broker_service.py
Pipeline-Integrated Credential Broker (PICB) with Early Credential Acquisition (ECA).
Author: Paweł Rus (AGH University of Krakow)

Architectural Role:
- Runs as an ephemeral in-pipeline background service (parallel job with needs: []).
- Communicates with workload jobs via Unix Domain Socket in RAM (/dev/shm) with 0600 permissions.
- Ingests GitLab OIDC JWTs early during worker setup/barrier synchronization (ACQUIRE).
- Asynchronously prefetches temporary MinIO STS credentials using traffic shaping (Semaphore <= 5).
- Delivers credentials to workers in RAM via UDS in ~30 microseconds upon request (RETRIEVE).
- Implements the Zero-Hang Protocol (auto-terminates when all DONE confirmations arrive,
  or when watchdog / hard timeout triggers).
"""

import os
import sys
import time
import json
import signal
import asyncio
import argparse
import urllib.parse
import urllib.request
try:
    import jwt
except ImportError:
    jwt = None
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

class PipelineCredentialBroker:
    def __init__(self, pipeline_id: str, expected_jobs: int,
                 sts_endpoint: str, role_arn: str,
                 strategy: str = "BROKER_ECA_TS",
                 max_concurrent_sts: int = 10,
                 timeout: float = 60.0, idle_timeout: float = 15.0,
                 socket_path: str = None,
                 jwks_url: str = None,
                 trusted_public_keys: dict = None,
                 expected_issuer: str = None,
                 expected_audience: str = "minio-client",
                 expected_project_id: str = None,
                 enforce_pipeline_affinity: bool = True):
        self.pipeline_id = str(pipeline_id)
        self.expected_jobs = expected_jobs
        self.sts_endpoint = sts_endpoint
        self.role_arn = role_arn
        self.strategy = strategy.upper()
        self.max_concurrent_sts = max_concurrent_sts
        self.timeout = timeout
        self.idle_timeout = idle_timeout
        self.jwks_url = jwks_url or os.environ.get("GITLAB_JWKS_URL", "http://gitlab:80/oauth/discovery/keys")
        self.trusted_public_keys = trusted_public_keys or {}  # kid -> key (PEM or RSA public key object)
        self.expected_issuer = expected_issuer or os.environ.get("GITLAB_ISSUER", "http://gitlab")
        self.expected_audience = expected_audience or os.environ.get("GITLAB_AUDIENCE", "minio-client")
        self.expected_project_id = str(expected_project_id) if expected_project_id else os.environ.get("CI_PROJECT_ID", None)
        self.enforce_pipeline_affinity = enforce_pipeline_affinity
        
        self.jwk_client = None
        if jwt is not None and hasattr(jwt, "PyJWKClient") and self.jwks_url:
            try:
                self.jwk_client = jwt.PyJWKClient(self.jwks_url, cache_keys=True, max_cached_keys=16)
            except Exception as e:
                print(f"[broker] Warning: Failed to init PyJWKClient for {self.jwks_url}: {e}", file=sys.stderr)
        # Socket path resolution: prioritize /dev/shm, fallback to /tmp
        if socket_path:
            self.socket_path = socket_path
        else:
            shm_dir = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else "/tmp"
            self.socket_path = os.path.join(shm_dir, f"broker_{self.pipeline_id}.sock")

        # State management
        self.credentials_cache = {}      # job_id -> creds_dict
        self.pending_tasks = {}          # job_id -> asyncio.Task / Future
        self.early_acq_times = {}        # job_id -> early_acq_ms
        self.queue_wait_times = {}       # job_id -> queue_wait_ms
        self.ready_mono_ns = {}          # job_id -> time.monotonic_ns()
        self.issue_mono_ns = {}          # job_id -> time.monotonic_ns()
        self.issue_utc = {}              # job_id -> ISO string
        self.sts_exchange_latencies = [] # list of all STS exchange latencies (including renewals)
        self.active_sts_count = 0
        self.peak_concurrent_sts = 0
        self.delivered_jobs = set()       # set of job_ids that called RETRIEVE
        self.done_jobs = set()            # set of job_ids that called DONE

        self.shutdown_event = asyncio.Event()
        self.semaphore = None
        self.server = None
        workers = max(max_concurrent_sts * 2, 8) if max_concurrent_sts > 0 else 64
        self.thread_pool = ThreadPoolExecutor(max_workers=workers)
        self.start_time = 0.0

    def parse_sts_xml(self, xml_bytes: bytes) -> tuple[dict, bool]:
        """Parses STS XML response from MinIO AssumeRoleWithWebIdentity."""
        try:
            root = ET.fromstring(xml_bytes)
            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}")[0] + "}"

            creds_elem = root.find(f".//{ns}Credentials")
            if creds_elem is None:
                return {}, True

            ak = creds_elem.find(f"{ns}AccessKeyId")
            sk = creds_elem.find(f"{ns}SecretAccessKey")
            st = creds_elem.find(f"{ns}SessionToken")
            exp = creds_elem.find(f"{ns}Expiration")

            access_key = ak.text if ak is not None else ""
            secret_key = sk.text if sk is not None else ""
            session_token = st.text if st is not None else ""
            expiration = exp.text if exp is not None else ""

            if not access_key or not secret_key or not session_token:
                return {}, True

            return {
                "access_key": access_key,
                "secret_key": secret_key,
                "session_token": session_token,
                "expiration": expiration,
            }, False
        except Exception as e:
            print(f"[broker] XML Parse Error: {e}", file=sys.stderr)
            return {}, True

    def _sync_fetch_sts(self, jwt_token: str, job_id: str) -> tuple[dict, float, bool]:
        """Synchronously calls MinIO STS AssumeRoleWithWebIdentity (runs in worker thread)."""
        t0 = time.perf_counter_ns()
        form_data = {
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "DurationSeconds": "900",
            "WebIdentityToken": jwt_token,
            "RoleSessionName": f"picb-job-{job_id}",
        }
        if self.role_arn:
            form_data["RoleArn"] = self.role_arn

        encoded_body = urllib.parse.urlencode(form_data).encode("utf-8")
        req = urllib.request.Request(
            url=self.sts_endpoint,
            data=encoded_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST"
        )

        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                xml_data = resp.read()
                t1 = time.perf_counter_ns()
                creds, err = self.parse_sts_xml(xml_data)
                return creds, (t1 - t0) / 1_000_000.0, err
        except urllib.error.HTTPError as e:
            t1 = time.perf_counter_ns()
            body = e.read()
            print(f"[broker] STS HTTP Error {e.code} for job {job_id}: {body.decode('utf-8', errors='replace')[:200]}", file=sys.stderr)
            return {}, (t1 - t0) / 1_000_000.0, True
        except Exception as e:
            t1 = time.perf_counter_ns()
            print(f"[broker] STS Exception for job {job_id}: {e}", file=sys.stderr)
            return {}, (t1 - t0) / 1_000_000.0, True

    async def fetch_credentials_worker(self, job_id: str, jwt_token: str):
        """Asynchronously executes STS exchange (guarded by concurrency limiting if enabled)."""
        loop = asyncio.get_running_loop()
        t_q_start = time.monotonic_ns()

        if self.semaphore is not None:
            async with self.semaphore:
                t_q_end = time.monotonic_ns()
                q_wait_ms = (t_q_end - t_q_start) / 1_000_000.0
                self.active_sts_count += 1
                if self.active_sts_count > self.peak_concurrent_sts:
                    self.peak_concurrent_sts = self.active_sts_count
                try:
                    creds, acq_ms, err = await loop.run_in_executor(
                        self.thread_pool, self._sync_fetch_sts, jwt_token, job_id
                    )
                finally:
                    self.active_sts_count -= 1
        else:
            q_wait_ms = 0.0
            self.active_sts_count += 1
            if self.active_sts_count > self.peak_concurrent_sts:
                self.peak_concurrent_sts = self.active_sts_count
            try:
                creds, acq_ms, err = await loop.run_in_executor(
                    self.thread_pool, self._sync_fetch_sts, jwt_token, job_id
                )
            finally:
                self.active_sts_count -= 1

        now_mono = time.monotonic_ns()
        now_utc = datetime.now(timezone.utc).isoformat()
        self.early_acq_times[job_id] = acq_ms
        self.sts_exchange_latencies.append(acq_ms)
        self.queue_wait_times[job_id] = q_wait_ms
        self.issue_mono_ns[job_id] = now_mono
        self.ready_mono_ns[job_id] = now_mono
        self.issue_utc[job_id] = now_utc

        if not err and creds:
            self.credentials_cache[job_id] = creds
            print(f"[broker] -> Acquired credentials for job {job_id} in {acq_ms:.2f} ms (queue wait: {q_wait_ms:.2f} ms)")
        else:
            self.credentials_cache[job_id] = {"error": "STS exchange failed"}
            print(f"[broker] [!] Failed to acquire credentials for job {job_id}", file=sys.stderr)


    def verify_and_authorize_token(self, jwt_token: str, claimed_job_id: str = None) -> tuple[str, bool, str, float]:
        """
        Cryptographically validates caller identity via RS256 signature verification and authorizes cache access.
        Returns: (authenticated_job_id, is_authorized, error_message, latency_ms)
        """
        t0 = time.perf_counter_ns()
        if not jwt_token:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, "AuthenticationFailed: Missing JWT token", elapsed

        if jwt is None:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, "AuthenticationFailed: PyJWT library is not installed", elapsed

        try:
            # Step 1: Inspect header to enforce strict RS256 algorithm and extract kid
            try:
                unverified_header = jwt.get_unverified_header(jwt_token)
            except Exception as e:
                elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                return "", False, f"AuthenticationFailed: Malformed JWT header: {e}", elapsed

            alg = unverified_header.get("alg")
            if alg != "RS256":
                elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                return "", False, f"AuthenticationFailed: Insecure or unsupported algorithm: {alg} (strictly RS256 required)", elapsed

            kid = unverified_header.get("kid")

            # Step 2: Resolve signing key (from trusted_public_keys dict or cached JWKS client)
            signing_key = None
            if kid and kid in self.trusted_public_keys:
                signing_key = self.trusted_public_keys[kid]
            elif "__default__" in self.trusted_public_keys:
                signing_key = self.trusted_public_keys["__default__"]
            elif self.jwk_client is not None:
                try:
                    jwk_obj = self.jwk_client.get_signing_key_from_jwt(jwt_token)
                    signing_key = jwk_obj.key
                except Exception as e:
                    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                    return "", False, f"AuthenticationFailed: Key retrieval failed for kid '{kid}': {e}", elapsed

            if signing_key is None:
                elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                return "", False, f"AuthenticationFailed: Untrusted token (no matching public key found for kid '{kid}')", elapsed

            # Step 3: Full cryptographic RS256 signature verification and claims validation
            decode_options = {
                "verify_signature": True,
                "require": ["exp", "iat"],
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
            }
            # Strictly require issuer and audience if configured
            if self.expected_audience:
                decode_options["require"].append("aud")
                decode_options["verify_aud"] = True
            if self.expected_issuer:
                decode_options["require"].append("iss")
                decode_options["verify_iss"] = True

            decoded = jwt.decode(
                jwt_token,
                key=signing_key,
                algorithms=["RS256"],
                audience=self.expected_audience if self.expected_audience else None,
                issuer=self.expected_issuer if self.expected_issuer else None,
                options=decode_options
            )

            # Step 4: Extract and validate authentic job identity from verified claims
            auth_job_id = str(decoded.get("job_id") or "")
            if not auth_job_id:
                elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                return "", False, "AuthenticationFailed: Token missing required 'job_id' claim", elapsed
            if not auth_job_id.isdigit():
                elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                return "", False, f"AuthenticationFailed: Invalid 'job_id' format in token: {auth_job_id}", elapsed

            # Step 5: Verify project_id claim strictly when expected_project_id is configured
            if self.expected_project_id:
                token_project = str(decoded.get("project_id") or "")
                if not token_project:
                    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                    return "", False, "AuthenticationFailed: Token missing required 'project_id' claim", elapsed
                if token_project != str(self.expected_project_id):
                    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                    return "", False, f"AccessDenied: Token project_id ({token_project}) does not match expected project ({self.expected_project_id})", elapsed

            # Step 6: Verify pipeline affinity strictly
            if self.enforce_pipeline_affinity:
                token_pipe = str(decoded.get("pipeline_id") or "")
                if not token_pipe:
                    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                    return "", False, "AuthenticationFailed: Token missing required 'pipeline_id' claim", elapsed
                if token_pipe != str(self.pipeline_id):
                    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                    return "", False, f"AccessDenied: Token pipeline_id ({token_pipe}) does not match broker pipeline ({self.pipeline_id})", elapsed

            # Step 7: AUTHORIZATION CHECK: Prevent caller from asking for another job's credentials
            if claimed_job_id and str(claimed_job_id) != auth_job_id:
                elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
                return "", False, f"AccessDenied: Claimed job_id ({claimed_job_id}) does not match authenticated token job_id ({auth_job_id})", elapsed

            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return auth_job_id, True, "", elapsed

        except jwt.exceptions.MissingRequiredClaimError as e:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, f"AuthenticationFailed: Missing required claim: {str(e)}", elapsed
        except jwt.exceptions.ExpiredSignatureError:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, "AuthenticationFailed: Token has expired", elapsed
        except jwt.exceptions.InvalidSignatureError:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, "AuthenticationFailed: Cryptographic signature verification failed (forged or wrong key)", elapsed
        except jwt.exceptions.InvalidIssuerError:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, "AuthenticationFailed: Invalid token issuer (iss mismatch)", elapsed
        except jwt.exceptions.InvalidAudienceError:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, "AuthenticationFailed: Invalid token audience (aud mismatch)", elapsed
        except Exception as e:
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            return "", False, f"AuthenticationFailed: {type(e).__name__}: {str(e)}", elapsed

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Handles incoming IPC requests over Unix Domain Socket."""
        try:
            while not reader.at_eof():
                line = await reader.readline()
                if not line:
                    break

                try:
                    msg = json.loads(line.decode("utf-8").strip())
                except Exception:
                    writer.write(json.dumps({"status": "ERROR", "message": "Invalid JSON"}).encode("utf-8") + b"\n")
                    await writer.drain()
                    continue

                cmd = msg.get("cmd", "").upper()
                job_id = str(msg.get("job_id", ""))

                if cmd == "PING":
                    writer.write(json.dumps({"status": "PONG", "expected": self.expected_jobs}).encode("utf-8") + b"\n")
                    await writer.drain()

                elif cmd == "ACQUIRE":
                    jwt_token = msg.get("jwt", "")
                    auth_job_id, is_auth, err_msg, t_auth_ms = self.verify_and_authorize_token(jwt_token, job_id)
                    if not is_auth:
                        print(f"[broker] [SECURITY ALERT] Unauthorized ACQUIRE blocked: {err_msg}", file=sys.stderr)
                        writer.write(json.dumps({"status": "FORBIDDEN", "message": err_msg, "job_id": job_id}).encode("utf-8") + b"\n")
                        await writer.drain()
                        continue

                    effective_job_id = auth_job_id
                    if effective_job_id not in self.pending_tasks and effective_job_id not in self.credentials_cache:
                        task = asyncio.create_task(self.fetch_credentials_worker(effective_job_id, jwt_token))
                        self.pending_tasks[effective_job_id] = task
                        print(f"[broker] Registered authenticated early ACQUIRE from job {effective_job_id} (RS256 verified in {t_auth_ms:.3f} ms)")

                    writer.write(json.dumps({"status": "ACCEPTED", "job_id": effective_job_id}).encode("utf-8") + b"\n")
                    await writer.drain()

                elif cmd == "RETRIEVE":
                    jwt_token = msg.get("jwt", "")
                    auth_job_id, is_auth, err_msg, t_auth_ms = self.verify_and_authorize_token(jwt_token, job_id)
                    if not is_auth:
                        print(f"[broker] [SECURITY ALERT] Unauthorized RETRIEVE blocked: {err_msg}", file=sys.stderr)
                        writer.write(json.dumps({"status": "FORBIDDEN", "message": err_msg, "job_id": job_id}).encode("utf-8") + b"\n")
                        await writer.drain()
                        continue

                    # Bound strictly to authenticated identity, never unauthenticated claimed job_id
                    effective_job_id = auth_job_id
                    force_refresh = bool(msg.get("renew", False) or msg.get("force_refresh", False))

                    if force_refresh:
                        # Invalidate existing cache entry to force fresh STS exchange with MinIO
                        self.credentials_cache.pop(effective_job_id, None)
                        self.pending_tasks.pop(effective_job_id, None)
                        print(f"[broker] Renewal requested for job {effective_job_id}. Triggering fresh STS exchange with MinIO.")

                    # If job did not call ACQUIRE beforehand (on-demand mode) or renewal forced, trigger fetch now
                    if effective_job_id not in self.credentials_cache:
                        if effective_job_id not in self.pending_tasks:
                            task = asyncio.create_task(self.fetch_credentials_worker(effective_job_id, jwt_token))
                            self.pending_tasks[effective_job_id] = task

                        # Wait for pending task to finish
                        await self.pending_tasks[effective_job_id]

                    creds = self.credentials_cache.get(effective_job_id, {})
                    acq_ms = self.early_acq_times.get(effective_job_id, 0.0)
                    q_wait_ms = self.queue_wait_times.get(effective_job_id, 0.0)
                    ready_mono = self.ready_mono_ns.get(effective_job_id, time.monotonic_ns())
                    issue_mono = self.issue_mono_ns.get(effective_job_id, time.monotonic_ns())
                    issue_utc_str = self.issue_utc.get(effective_job_id, datetime.now(timezone.utc).isoformat())

                    if "error" in creds or not creds:
                        resp = {"status": "ERROR", "message": creds.get("error", "Unknown auth failure"), "job_id": effective_job_id}
                    else:
                        resp = {
                            "status": "OK",
                            "job_id": effective_job_id,
                            "credentials": creds,
                            "early_acq_ms": round(acq_ms, 3),
                            "acquisition_ms": round(acq_ms, 3),
                            "queue_wait_ms": round(q_wait_ms, 3),
                            "jwt_verify_ms": round(t_auth_ms, 4),
                            "ready_mono_ns": ready_mono,
                            "issue_mono_ns": issue_mono,
                            "issue_utc": issue_utc_str,
                            "ttl_seconds": 900,
                        }
                        self.delivered_jobs.add(effective_job_id)

                    writer.write(json.dumps(resp).encode("utf-8") + b"\n")
                    await writer.drain()

                elif cmd == "DONE":
                    self.done_jobs.add(job_id)
                    done_count = len(self.done_jobs)
                    print(f"[broker] Job {job_id} reported DONE ({done_count}/{self.expected_jobs})")
                    writer.write(json.dumps({"status": "ACK", "done_count": done_count}).encode("utf-8") + b"\n")
                    await writer.drain()

                    # Condition 1: All expected jobs have finished
                    if done_count >= self.expected_jobs:
                        print(f"[broker] [Zero-Hang] All {self.expected_jobs} jobs finished successfully. Initiating shutdown...")
                        self.shutdown_event.set()

                elif cmd == "SHUTDOWN":
                    print("[broker] Explicit SHUTDOWN command received.")
                    self.shutdown_event.set()
                    writer.write(json.dumps({"status": "SHUTTING_DOWN"}).encode("utf-8") + b"\n")
                    await writer.drain()

        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def watchdog_task(self):
        """Zero-Hang watchdog: terminates broker on idle timeout after delivery or on hard deadline."""
        t_delivery_start = None
        while not self.shutdown_event.is_set():
            await asyncio.sleep(1.0)
            elapsed = time.time() - self.start_time

            # Condition 3: Hard deadline
            if elapsed > self.timeout:
                print(f"[broker] [Zero-Hang] Hard deadline reached ({self.timeout}s). Shutting down.", file=sys.stderr)
                self.shutdown_event.set()
                break

            # Condition 2: Idle timeout after all expected credentials delivered
            if len(self.delivered_jobs) >= self.expected_jobs:
                if t_delivery_start is None:
                    t_delivery_start = time.time()
                elif (time.time() - t_delivery_start) > self.idle_timeout:
                    print(f"[broker] [Zero-Hang] Idle timeout ({self.idle_timeout}s) expired after token delivery. Shutting down.", file=sys.stderr)
                    self.shutdown_event.set()
                    break

    def prewarm_jwks(self):
        """
        Pre-fetches GitLab's public JWKS keys into memory at broker startup
        so the first RETRIEVE/ACQUIRE does not block the asyncio event loop on HTTP I/O.
        Cryptographic RS256 verification still executes on every single job request.
        """
        if self.jwk_client is None or self.trusted_public_keys:
            return
        t0 = time.perf_counter_ns()
        try:
            signing_keys = self.jwk_client.get_signing_keys()
            loaded = 0
            for jwk_obj in signing_keys:
                kid = getattr(jwk_obj, "key_id", None)
                if kid and getattr(jwk_obj, "key", None) is not None:
                    self.trusted_public_keys[kid] = jwk_obj.key
                    loaded += 1
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            print(f"[broker] Pre-warmed {loaded} public JWKS key(s) from {self.jwks_url} in {elapsed:.2f} ms")
        except Exception as e:
            print(f"[broker] Warning: JWKS startup pre-warm failed ({e}); will retry on demand.", file=sys.stderr)

    async def run(self):
        self.start_time = time.time()
        self.prewarm_jwks()
        if self.max_concurrent_sts > 0:
            self.semaphore = asyncio.Semaphore(self.max_concurrent_sts)
            ts_info = f"Semaphore (<= {self.max_concurrent_sts} STS concurrent)"
        else:
            self.semaphore = None
            ts_info = "Disabled (unlimited concurrent STS)"

        # Ensure old socket is removed
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

        # Set restrictive umask before socket creation so permissions are 0600
        old_umask = os.umask(0o177)
        try:
            self.server = await asyncio.start_unix_server(self.handle_client, path=self.socket_path)
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(old_umask)

        print(f"=======================================================================")
        print(f"[*] Pipeline-Integrated Credential Broker (PICB) Started")
        print(f"    Strategy:           {self.strategy}")
        print(f"    Pipeline ID:        {self.pipeline_id}")
        print(f"    Expected Jobs:      {self.expected_jobs}")
        print(f"    Unix Socket:        {self.socket_path}")
        print(f"    Traffic Shaping:    {ts_info}")
        print(f"    Hard Timeout:       {self.timeout}s")
        print(f"=======================================================================")

        watchdog = asyncio.create_task(self.watchdog_task())

        # Wait until shutdown event fires
        await self.shutdown_event.wait()
        watchdog.cancel()

        print("[broker] Cleaning up Unix Domain Socket and stopping server...")
        self.server.close()
        await self.server.wait_closed()
        self.thread_pool.shutdown(wait=False)

        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

        # Calculate and persist broker-side batch telemetry (Infrastructure & STS Perspective)
        acq_times = list(self.sts_exchange_latencies)
        avg_sts = round(sum(acq_times) / len(acq_times), 3) if acq_times else 0.0
        max_sts = round(max(acq_times), 3) if acq_times else 0.0
        min_sts = round(min(acq_times), 3) if acq_times else 0.0
        total_lifetime = round(time.time() - self.start_time, 2)

        print(f"[broker] =======================================================================")
        print(f"[broker] STS Batch Telemetry (Infrastructure Perspective):")
        print(f"[broker]   Strategy:                {self.strategy}")
        print(f"[broker]   Jobs Handled:            {len(self.delivered_jobs)} / {self.expected_jobs}")
        print(f"[broker]   Total STS Exchanges:     {len(acq_times)}")
        print(f"[broker]   Avg Background STS Time: {avg_sts} ms")
        print(f"[broker]   Min / Max STS Time:      {min_sts} ms / {max_sts} ms")
        print(f"[broker]   Peak Concurrent STS:     {self.peak_concurrent_sts}")
        print(f"[broker]   Total Broker Lifetime:   {total_lifetime} s")
        print(f"[broker] =======================================================================")

        try:
            results_dir = os.environ.get("RESULTS_DIR", "/results")
            broker_dir = os.path.join(results_dir, "raw_broker")
            os.makedirs(broker_dir, exist_ok=True)
            batch_csv = os.path.join(broker_dir, f"broker_batch_{self.pipeline_id}.csv")
            with open(batch_csv, "w", encoding="utf-8") as bf:
                bf.write("pipeline_id,strategy,expected_jobs,sts_exchanges,peak_concurrent_sts,avg_sts_ms,min_sts_ms,max_sts_ms,total_broker_lifetime_s\n")
                bf.write(f"{self.pipeline_id},{self.strategy},{self.expected_jobs},{len(acq_times)},{self.peak_concurrent_sts},{avg_sts},{min_sts},{max_sts},{total_lifetime}\n")
        except Exception as e:
            print(f"[broker] Warning: Failed to write broker batch telemetry: {e}", file=sys.stderr)

        print(f"[broker] Broker service exited cleanly. Total lifetime: {total_lifetime}s")

def main():
    parser = argparse.ArgumentParser(description="Pipeline-Integrated Credential Broker Service")
    parser.add_argument("--strategy", default=os.environ.get("AUTH_STRATEGY", "BROKER_ECA_TS"))
    parser.add_argument("--pipeline-id", default=os.environ.get("CI_PIPELINE_ID", "0"))
    parser.add_argument("--project-id", default=os.environ.get("CI_PROJECT_ID", None))
    parser.add_argument("--expected-jobs", type=int, default=int(os.environ.get("CONCURRENCY_LEVEL", "1")))
    parser.add_argument("--sts-endpoint", default=os.environ.get("STS_ENDPOINT", "http://minio:9000"))
    parser.add_argument("--role-arn", default=os.environ.get("MINIO_ROLE_ARN", "arn:minio:iam:::role/1mAsqpUGox8eewepDQ1dmtwpdY8"))
    parser.add_argument("--max-concurrent-sts", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--idle-timeout", type=float, default=15.0)
    parser.add_argument("--socket-path", default=None)
    parser.add_argument("--test-mode", action="store_true", help="Allow unconstrained mock IDs for testing")

    args = parser.parse_args()

    # Production startup check: prevent accidental insecure execution with unconstrained IDs
    if not args.test_mode and (not args.pipeline_id or str(args.pipeline_id) == "0"):
        print("[broker] FATAL CONFIG ERROR: Production security mode requires valid non-zero --pipeline-id (CI_PIPELINE_ID). Use --test-mode for unconstrained testing.", file=sys.stderr)
        sys.exit(1)

    # Determine traffic shaping limit
    strat = args.strategy.upper()
    if args.max_concurrent_sts is not None:
        max_sts = args.max_concurrent_sts
    else:
        # Default policy: TS enabled (10) for _TS or default broker; disabled (0) for non-TS variants
        if strat in ["BROKER_ECA", "BROKER_ON_DEMAND"]:
            max_sts = 0
        else:
            max_sts = 10

    broker = PipelineCredentialBroker(
        pipeline_id=args.pipeline_id,
        expected_jobs=args.expected_jobs,
        sts_endpoint=args.sts_endpoint,
        role_arn=args.role_arn,
        strategy=strat,
        max_concurrent_sts=max_sts,
        timeout=args.timeout,
        idle_timeout=args.idle_timeout,
        socket_path=args.socket_path,
        expected_project_id=args.project_id,
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def handle_signal():
        broker.shutdown_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, handle_signal)
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(broker.run())
    finally:
        loop.close()

if __name__ == "__main__":
    main()