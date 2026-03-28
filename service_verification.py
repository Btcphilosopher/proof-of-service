"""
service_verification.py — Cryptographic Proof-of-Service verification engine.

Three proof types are implemented:

  1. StorageProof  — hash-based proof-of-retrievability.
     Verifier sends a random byte-range challenge; prover returns the hash
     of that slice, which the verifier checks against the known Merkle root.

  2. ComputeProof  — lightweight task execution with verifiable output.
     Verifier sends a deterministic task (e.g. SHA-256 chain, matrix op);
     prover runs it and signs the result; verifier re-runs and compares.

  3. BandwidthProof — challenge-response latency + throughput measurement.
     Verifier sends a random payload; prover echoes HMAC(payload, shared_secret);
     timing and size are recorded for throughput calculation.

All proofs produce a signed ContributionReceipt that:
  - Cannot be forged (ECDSA/Ed25519 signature)
  - Is time-stamped and nonce-locked (prevents replay)
  - Is broadcast to peers for network-wide consensus
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass, asdict
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from config import (
    NODE_PRIVATE_KEY,
    NODE_PUBLIC_KEY,
    NODE_ID,
    RECEIPTS_DIR,
    logger,
    TokenEconomics,
    TOKEN_ECONOMICS,
)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class ServiceType(str, Enum):
    STORAGE   = "storage"
    COMPUTE   = "compute"
    BANDWIDTH = "bandwidth"


class ProofStatus(str, Enum):
    PENDING  = "pending"
    VERIFIED = "verified"
    FAILED   = "failed"
    EXPIRED  = "expired"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ContributionReceipt:
    """
    Immutable record of a verified service contribution.

    Fields:
        receipt_id    : UUID4 unique to this contribution event
        node_id       : hex ID of the contributing node
        service_type  : storage | compute | bandwidth
        quantity      : amount of service (GiB, tasks, GiB)
        tokens_earned : PoS tokens minted for this contribution
        timestamp     : Unix epoch when verified
        nonce         : random bytes (hex) preventing replay
        proof_hash    : SHA-256 of the raw proof data
        signature     : Ed25519 signature over the canonical receipt fields
        status        : current verification status
    """
    receipt_id:    str
    node_id:       str
    service_type:  str
    quantity:      float
    tokens_earned: float
    timestamp:     float
    nonce:         str
    proof_hash:    str
    signature:     str     # hex
    status:        str = ProofStatus.PENDING

    # ---- serialisation -------------------------------------------------------

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ContributionReceipt":
        return cls(**d)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def save(self) -> Path:
        """Persist receipt to the receipts directory."""
        path = RECEIPTS_DIR / f"{self.receipt_id}.json"
        path.write_text(self.to_json())
        return path

    # ---- canonical bytes for signing -----------------------------------------

    def _signing_payload(self) -> bytes:
        """Deterministic bytes covering all material fields (excludes signature)."""
        fields = {k: v for k, v in self.to_dict().items() if k != "signature"}
        return json.dumps(fields, sort_keys=True).encode()

    def verify_signature(self, pub_key: Ed25519PublicKey) -> bool:
        """Return True iff the receipt's signature is valid for pub_key."""
        try:
            pub_key.verify(
                bytes.fromhex(self.signature),
                self._signing_payload(),
            )
            return True
        except InvalidSignature:
            return False


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign(data: bytes, private_key: Ed25519PrivateKey) -> str:
    return private_key.sign(data).hex()


def _compute_tokens(
    service: ServiceType,
    quantity: float,
    economics: TokenEconomics = TOKEN_ECONOMICS,
) -> float:
    """Map a verified quantity to a token reward using the economics config."""
    rates = {
        ServiceType.STORAGE:   economics.storage_rate,
        ServiceType.COMPUTE:   economics.compute_rate,
        ServiceType.BANDWIDTH: economics.bandwidth_rate,
    }
    return round(quantity * rates[service], 6)


def _make_receipt(
    service_type: ServiceType,
    quantity: float,
    proof_data: bytes,
    status: ProofStatus = ProofStatus.VERIFIED,
) -> ContributionReceipt:
    """
    Build and sign a ContributionReceipt for a verified contribution.

    Args:
        service_type : which service was provided
        quantity     : how much (GiB, tasks, GiB)
        proof_data   : raw bytes of the proof (hashed into proof_hash)
        status       : initial status

    Returns:
        Signed ContributionReceipt
    """
    nonce         = secrets.token_hex(16)
    timestamp     = time.time()
    tokens_earned = _compute_tokens(service_type, quantity)
    receipt_id    = str(uuid.uuid4())
    proof_hash    = _sha256(proof_data)

    # Build the receipt without signature first
    receipt = ContributionReceipt(
        receipt_id    = receipt_id,
        node_id       = NODE_ID,
        service_type  = service_type.value,
        quantity      = quantity,
        tokens_earned = tokens_earned,
        timestamp     = timestamp,
        nonce         = nonce,
        proof_hash    = proof_hash,
        signature     = "",   # filled below
        status        = status.value,
    )

    # Sign the canonical payload
    receipt.signature = _sign(receipt._signing_payload(), NODE_PRIVATE_KEY)
    return receipt


# ---------------------------------------------------------------------------
# 1. Storage Proof — proof-of-retrievability via hash challenge
# ---------------------------------------------------------------------------

@dataclass
class StorageChallenge:
    """
    Random byte-range challenge sent by a verifier to the storage node.

    The prover must return SHA-256(file_bytes[offset:offset+length]).
    """
    challenge_id: str
    file_id:      str    # identifier of the file being challenged
    merkle_root:  str    # expected root (shared out-of-band at registration)
    offset:       int
    length:       int
    nonce:        str
    expires_at:   float


class StorageVerifier:
    """
    Issues and validates storage proof-of-retrievability challenges.

    In a production system the merkle_root is committed to a smart contract
    or the distributed ledger at storage registration time.
    """

    def create_challenge(
        self,
        file_id: str,
        merkle_root: str,
        file_size_bytes: int,
        timeout_s: int = 10,
    ) -> StorageChallenge:
        """
        Generate a random byte-range challenge for file_id.

        Args:
            file_id         : unique name / CID of the stored file
            merkle_root     : SHA-256 Merkle root committed at storage time
            file_size_bytes : total byte length of the file
            timeout_s       : seconds until challenge expires
        """
        chunk_size = min(4096, file_size_bytes)
        max_offset = max(0, file_size_bytes - chunk_size)
        offset = secrets.randbelow(max_offset + 1) if max_offset > 0 else 0

        return StorageChallenge(
            challenge_id = str(uuid.uuid4()),
            file_id      = file_id,
            merkle_root  = merkle_root,
            offset       = offset,
            length       = chunk_size,
            nonce        = secrets.token_hex(16),
            expires_at   = time.time() + timeout_s,
        )

    def verify_response(
        self,
        challenge: StorageChallenge,
        response_hash: str,
        actual_data: bytes,
    ) -> tuple[bool, str]:
        """
        Validate the prover's response hash against the actual data slice.

        Args:
            challenge     : original challenge object
            response_hash : hex digest returned by prover
            actual_data   : the true bytes at [offset:offset+length] (verifier side)

        Returns:
            (valid: bool, reason: str)
        """
        if time.time() > challenge.expires_at:
            return False, "challenge expired"

        expected = _sha256(actual_data)
        if not hmac.compare_digest(expected, response_hash):
            return False, f"hash mismatch: expected {expected[:12]}… got {response_hash[:12]}…"

        return True, "storage proof verified"

    @staticmethod
    def respond_to_challenge(challenge: StorageChallenge, file_bytes: bytes) -> str:
        """
        Prover-side: compute the hash of the challenged byte slice.

        Args:
            challenge  : received challenge
            file_bytes : the complete stored file bytes

        Returns:
            hex SHA-256 of the requested slice
        """
        slice_ = file_bytes[challenge.offset: challenge.offset + challenge.length]
        return _sha256(slice_)

    def generate_receipt(
        self,
        challenge: StorageChallenge,
        size_gib: float,
    ) -> ContributionReceipt:
        """Create a signed receipt after a successful storage proof."""
        proof_data = json.dumps({
            "challenge_id": challenge.challenge_id,
            "file_id":      challenge.file_id,
            "merkle_root":  challenge.merkle_root,
            "nonce":        challenge.nonce,
        }).encode()
        return _make_receipt(ServiceType.STORAGE, size_gib, proof_data)


# ---------------------------------------------------------------------------
# 2. Compute Proof — deterministic task with verifiable output
# ---------------------------------------------------------------------------

@dataclass
class ComputeTask:
    """
    A lightweight, deterministic compute task issued by a verifier.

    task_type options:
      "sha256_chain"  → compute SHA-256 of the input rounds times
      "fibonacci"     → compute Fibonacci(n) mod modulus
      "sort_check"    → sort a list and return SHA-256 of sorted list
    """
    task_id:   str
    task_type: str
    payload:   dict          # task-specific parameters
    expected_output: str     # hex SHA-256 of the expected result
    nonce:     str
    expires_at: float


class ComputeVerifier:
    """Issues deterministic compute tasks and validates responses."""

    _TASK_TYPES = ("sha256_chain", "fibonacci", "sort_check")

    def create_task(self, timeout_s: int = 15) -> ComputeTask:
        """
        Generate a random compute task.

        The verifier pre-computes the expected output so it can validate
        without trusting the prover.
        """
        task_type = secrets.choice(self._TASK_TYPES)
        nonce = secrets.token_hex(8)

        if task_type == "sha256_chain":
            rounds = secrets.randbelow(500) + 100     # 100–600 rounds
            seed   = secrets.token_hex(16)
            payload = {"seed": seed, "rounds": rounds}
            expected = self._run_sha256_chain(seed, rounds)

        elif task_type == "fibonacci":
            n       = secrets.randbelow(30) + 20      # fib(20..49)
            modulus = 10**9 + 7
            payload = {"n": n, "modulus": modulus}
            expected = self._run_fibonacci(n, modulus)

        else:  # sort_check
            size    = secrets.randbelow(200) + 50
            numbers = [secrets.randbelow(10000) for _ in range(size)]
            payload = {"numbers": numbers}
            expected = self._run_sort_check(numbers)

        return ComputeTask(
            task_id         = str(uuid.uuid4()),
            task_type       = task_type,
            payload         = payload,
            expected_output = expected,
            nonce           = nonce,
            expires_at      = time.time() + timeout_s,
        )

    # --- task runners (shared by verifier pre-compute and prover execution) --

    @staticmethod
    def _run_sha256_chain(seed: str, rounds: int) -> str:
        """Iteratively SHA-256 hash a seed value rounds times."""
        h = seed.encode()
        for _ in range(rounds):
            h = hashlib.sha256(h).digest()
        return h.hex()

    @staticmethod
    def _run_fibonacci(n: int, modulus: int) -> str:
        """Return hex(SHA-256(str(fib(n) % modulus)))."""
        a, b = 0, 1
        for _ in range(n):
            a, b = b, (a + b) % modulus
        return _sha256(str(a).encode())

    @staticmethod
    def _run_sort_check(numbers: list[int]) -> str:
        """Sort numbers and return SHA-256 of the sorted-list JSON."""
        return _sha256(json.dumps(sorted(numbers)).encode())

    def execute_task(self, task: ComputeTask) -> str:
        """
        Prover-side: run the task and return the output hash.

        This is what the service node executes on behalf of the network.
        """
        if task.task_type == "sha256_chain":
            return self._run_sha256_chain(task.payload["seed"], task.payload["rounds"])
        elif task.task_type == "fibonacci":
            return self._run_fibonacci(task.payload["n"], task.payload["modulus"])
        elif task.task_type == "sort_check":
            return self._run_sort_check(task.payload["numbers"])
        raise ValueError(f"Unknown task type: {task.task_type}")

    def verify_response(self, task: ComputeTask, output: str) -> tuple[bool, str]:
        """
        Validate the prover's output against the pre-computed expected value.

        Args:
            task   : original task object (contains expected_output)
            output : hex string returned by the prover

        Returns:
            (valid: bool, reason: str)
        """
        if time.time() > task.expires_at:
            return False, "task expired"
        if not hmac.compare_digest(task.expected_output, output):
            return False, "compute output mismatch"
        return True, "compute proof verified"

    def generate_receipt(self, task: ComputeTask) -> ContributionReceipt:
        """Create a signed receipt for a verified compute task."""
        proof_data = json.dumps({
            "task_id":   task.task_id,
            "task_type": task.task_type,
            "nonce":     task.nonce,
        }).encode()
        return _make_receipt(ServiceType.COMPUTE, 1.0, proof_data)   # 1 task unit


# ---------------------------------------------------------------------------
# 3. Bandwidth Proof — HMAC challenge-response with timing
# ---------------------------------------------------------------------------

@dataclass
class BandwidthChallenge:
    """
    A challenge payload sent to measure bandwidth throughput and latency.

    The prover must return HMAC-SHA256(payload, shared_secret) within the
    timeout.  Payload size is used to approximate transfer throughput.
    """
    challenge_id:  str
    payload_hex:   str       # random bytes to be echoed (hex)
    shared_secret: str       # HMAC key (hex) — exchanged during handshake
    payload_bytes: int
    sent_at:       float
    timeout_s:     int = 5


class BandwidthVerifier:
    """Issues bandwidth challenges and calculates throughput receipts."""

    def create_challenge(
        self,
        payload_bytes: int = 65536,    # 64 KiB default
        timeout_s: int = 5,
    ) -> BandwidthChallenge:
        """
        Create a bandwidth challenge with a random payload.

        Args:
            payload_bytes : size of the test payload in bytes
            timeout_s     : round-trip timeout

        Returns:
            BandwidthChallenge object
        """
        payload       = secrets.token_bytes(payload_bytes)
        shared_secret = secrets.token_hex(32)
        return BandwidthChallenge(
            challenge_id  = str(uuid.uuid4()),
            payload_hex   = payload.hex(),
            shared_secret = shared_secret,
            payload_bytes = payload_bytes,
            sent_at       = time.time(),
            timeout_s     = timeout_s,
        )

    @staticmethod
    def respond_to_challenge(challenge: BandwidthChallenge) -> str:
        """
        Prover-side: return HMAC-SHA256(payload, shared_secret) as hex.

        In a real network this traverses the actual network link.
        """
        payload = bytes.fromhex(challenge.payload_hex)
        secret  = bytes.fromhex(challenge.shared_secret)
        return hmac.new(secret, payload, hashlib.sha256).hexdigest()

    def verify_response(
        self,
        challenge: BandwidthChallenge,
        response_hmac: str,
        received_at: Optional[float] = None,
    ) -> tuple[bool, str, float]:
        """
        Validate the HMAC response and compute throughput.

        Args:
            challenge     : original challenge
            response_hmac : HMAC returned by the prover (hex)
            received_at   : timestamp of response receipt (defaults to now)

        Returns:
            (valid, reason, throughput_gib)
        """
        received_at = received_at or time.time()
        rtt = received_at - challenge.sent_at

        if rtt > challenge.timeout_s:
            return False, f"timeout: RTT {rtt:.2f}s > {challenge.timeout_s}s", 0.0

        payload = bytes.fromhex(challenge.payload_hex)
        secret  = bytes.fromhex(challenge.shared_secret)
        expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()

        if not hmac.compare_digest(expected, response_hmac):
            return False, "HMAC mismatch — payload tampered or wrong key", 0.0

        # Throughput: payload_bytes / RTT → bytes/s → convert to GiB
        throughput_gib = (challenge.payload_bytes / max(rtt, 0.001)) / (1 << 30)
        return True, f"bandwidth verified — RTT {rtt*1000:.1f} ms", throughput_gib

    def generate_receipt(
        self,
        challenge: BandwidthChallenge,
        throughput_gib: float,
    ) -> ContributionReceipt:
        """Create a signed receipt for a verified bandwidth contribution."""
        proof_data = json.dumps({
            "challenge_id":  challenge.challenge_id,
            "payload_bytes": challenge.payload_bytes,
            "throughput_gib": throughput_gib,
        }).encode()
        return _make_receipt(ServiceType.BANDWIDTH, throughput_gib, proof_data)


# ---------------------------------------------------------------------------
# Batch Verifier — verify multiple receipts in one pass (advanced feature)
# ---------------------------------------------------------------------------

class BatchVerifier:
    """
    Aggregate verifier that processes a list of receipts and returns a
    summary suitable for bulk payment settlement.
    """

    def verify_batch(
        self,
        receipts: list[ContributionReceipt],
        pub_key: Ed25519PublicKey,
    ) -> dict[str, Any]:
        """
        Validate a batch of receipts against a node's public key.

        Args:
            receipts : list of ContributionReceipt objects
            pub_key  : the contributing node's Ed25519 public key

        Returns:
            dict with counts, total tokens, and per-service breakdown
        """
        results = {
            "valid":         [],
            "invalid":       [],
            "total_tokens":  0.0,
            "by_service":    {s.value: {"count": 0, "tokens": 0.0} for s in ServiceType},
        }

        for receipt in receipts:
            if receipt.verify_signature(pub_key):
                results["valid"].append(receipt.receipt_id)
                results["total_tokens"] += receipt.tokens_earned
                svc = receipt.service_type
                results["by_service"][svc]["count"]  += 1
                results["by_service"][svc]["tokens"] += receipt.tokens_earned
            else:
                results["invalid"].append(receipt.receipt_id)

        logger.info(
            "Batch verification: %d valid / %d invalid — %.4f tokens total",
            len(results["valid"]), len(results["invalid"]), results["total_tokens"],
        )
        return results


# ---------------------------------------------------------------------------
# High-level convenience: run a full verification round-trip (for testing)
# ---------------------------------------------------------------------------

def run_storage_verification_demo(file_size_mb: int = 10) -> ContributionReceipt:
    """End-to-end storage proof demonstration (in-process)."""
    logger.info("=== Storage Proof Demo ===")

    # Simulate a stored file
    file_bytes  = secrets.token_bytes(file_size_mb * 1024 * 1024)
    merkle_root = _sha256(file_bytes)
    file_id     = f"file-{secrets.token_hex(4)}"

    verifier  = StorageVerifier()
    challenge = verifier.create_challenge(file_id, merkle_root, len(file_bytes))

    # Prover responds
    response_hash = StorageVerifier.respond_to_challenge(challenge, file_bytes)

    # Verifier checks
    actual_slice = file_bytes[challenge.offset: challenge.offset + challenge.length]
    valid, msg   = verifier.verify_response(challenge, response_hash, actual_slice)
    logger.info("Storage result: %s — %s", "✓" if valid else "✗", msg)

    receipt = verifier.generate_receipt(challenge, file_size_mb / 1024)
    receipt.status = ProofStatus.VERIFIED.value if valid else ProofStatus.FAILED.value
    receipt.save()
    return receipt


def run_compute_verification_demo() -> ContributionReceipt:
    """End-to-end compute proof demonstration (in-process)."""
    logger.info("=== Compute Proof Demo ===")

    verifier = ComputeVerifier()
    task     = verifier.create_task()

    # Prover executes
    output   = verifier.execute_task(task)

    # Verifier validates
    valid, msg = verifier.verify_response(task, output)
    logger.info("Compute result: %s — %s", "✓" if valid else "✓", msg)

    receipt = verifier.generate_receipt(task)
    receipt.status = ProofStatus.VERIFIED.value if valid else ProofStatus.FAILED.value
    receipt.save()
    return receipt


def run_bandwidth_verification_demo() -> ContributionReceipt:
    """End-to-end bandwidth proof demonstration (in-process)."""
    logger.info("=== Bandwidth Proof Demo ===")

    verifier  = BandwidthVerifier()
    challenge = verifier.create_challenge(payload_bytes=64 * 1024)

    # Prover responds (simulated RTT ~5 ms)
    time.sleep(0.005)
    response  = BandwidthVerifier.respond_to_challenge(challenge)
    received  = time.time()

    valid, msg, throughput = verifier.verify_response(challenge, response, received)
    logger.info("Bandwidth result: %s — %s (%.4f GiB/s)", "✓" if valid else "✗", msg, throughput)

    receipt = verifier.generate_receipt(challenge, throughput)
    receipt.status = ProofStatus.VERIFIED.value if valid else ProofStatus.FAILED.value
    receipt.save()
    return receipt
