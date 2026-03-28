"""
payment.py — Proof-of-Service Token Ledger and Bitcoin/Lightning Payout Engine.

Responsibilities:
  - Maintain an in-process (SQLite-backed) PoS token ledger for each node.
  - Credit tokens when a verified ContributionReceipt is submitted.
  - Support three payment backends: simulated, LND REST, c-lightning RPC.
  - Optional multi-signature escrow for trust-minimised payouts.
  - Full balance history with per-service breakdown.
  - Batch settlement: aggregate many receipts into a single payout event.

Token lifecycle:
    1. Node completes proof-of-service  →  ContributionReceipt created
    2. receipt submitted to payment.py  →  pending_balance += tokens_earned
    3. node calls withdraw()            →  if balance ≥ threshold,
                                           triggers Lightning invoice / BTC tx
    4. on payment confirmation          →  pending → paid, balance zeroed
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import sqlite3
import time
import uuid
from dataclasses import dataclass, asdict
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import requests   # used for LND REST calls (stdlib-free alternative: http.client)

from config import (
    NODE_ID,
    DB_PATH,
    PAYMENT_CONFIG,
    TOKEN_ECONOMICS,
    logger,
)
from service_verification import ContributionReceipt, ProofStatus

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class PaymentStatus(str, Enum):
    PENDING   = "pending"
    CONFIRMED = "confirmed"
    FAILED    = "failed"
    ESCROW    = "escrow"


class PaymentMode(str, Enum):
    SIMULATED  = "simulated"
    LND        = "lnd"
    CLIGHTNING = "clightning"
    DIRECT     = "direct"


# ---------------------------------------------------------------------------
# Database bootstrap
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger (
    entry_id      TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL,
    receipt_id    TEXT UNIQUE NOT NULL,
    service_type  TEXT NOT NULL,
    quantity      REAL NOT NULL,
    tokens_earned REAL NOT NULL,
    timestamp     REAL NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending'
);

CREATE TABLE IF NOT EXISTS payments (
    payment_id    TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL,
    amount_tokens REAL NOT NULL,
    amount_btc    REAL,
    invoice       TEXT,
    destination   TEXT,
    status        TEXT NOT NULL DEFAULT 'pending',
    created_at    REAL NOT NULL,
    settled_at    REAL,
    tx_hash       TEXT,
    mode          TEXT NOT NULL DEFAULT 'simulated',
    note          TEXT
);

CREATE TABLE IF NOT EXISTS escrow (
    escrow_id     TEXT PRIMARY KEY,
    payment_id    TEXT NOT NULL,
    participants  TEXT NOT NULL,    -- JSON list of node IDs
    required_sigs INTEGER NOT NULL,
    total_sigs    INTEGER NOT NULL,
    signatures    TEXT NOT NULL DEFAULT '{}',  -- JSON {node_id: sig_hex}
    status        TEXT NOT NULL DEFAULT 'pending',
    created_at    REAL NOT NULL
);
"""


def _get_db() -> sqlite3.Connection:
    """Return a SQLite connection with row factory set."""
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(_SCHEMA)
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# Ledger helpers
# ---------------------------------------------------------------------------

@dataclass
class LedgerEntry:
    """One row in the token ledger, corresponding to a verified receipt."""
    entry_id:     str
    node_id:      str
    receipt_id:   str
    service_type: str
    quantity:     float
    tokens_earned: float
    timestamp:    float
    status:       str = "pending"


@dataclass
class PaymentRecord:
    """One row in the payments table."""
    payment_id:   str
    node_id:      str
    amount_tokens: float
    amount_btc:   Optional[float]
    invoice:      Optional[str]
    destination:  Optional[str]
    status:       str
    created_at:   float
    settled_at:   Optional[float]
    tx_hash:      Optional[str]
    mode:         str
    note:         Optional[str]


# ---------------------------------------------------------------------------
# Token conversion
# ---------------------------------------------------------------------------

# Exchange rate: tokens → satoshis (prototype rate: 1 token = 100 sats)
TOKENS_PER_SAT = 0.01           # 1 sat = 0.01 tokens  →  100 tokens = 1 sat? No:
SATS_PER_TOKEN = 100            # 1 PoS token = 100 satoshis
SAT_TO_BTC     = 1e-8


def tokens_to_btc(tokens: float) -> float:
    """Convert PoS tokens to BTC using the prototype rate."""
    sats = tokens * SATS_PER_TOKEN
    return round(sats * SAT_TO_BTC, 10)


def btc_to_tokens(btc: float) -> float:
    """Convert BTC amount back to tokens."""
    sats = btc / SAT_TO_BTC
    return round(sats / SATS_PER_TOKEN, 6)


# ---------------------------------------------------------------------------
# Lightning / Bitcoin payment backends
# ---------------------------------------------------------------------------

class _SimulatedPaymentBackend:
    """
    In-process payment backend for unit-testing and demos.
    All operations succeed immediately with a fake tx_hash.
    """

    def create_invoice(self, amount_tokens: float, memo: str = "") -> dict:
        fake_invoice = f"lntb{int(amount_tokens * SATS_PER_TOKEN)}u1ps_SIMULATED_{uuid.uuid4().hex[:8]}"
        return {
            "invoice":    fake_invoice,
            "amount_sat": int(amount_tokens * SATS_PER_TOKEN),
            "memo":       memo,
            "expires_at": time.time() + 3600,
        }

    def pay_invoice(self, invoice: str) -> dict:
        return {
            "status":   "settled",
            "tx_hash":  hashlib.sha256(invoice.encode()).hexdigest(),
            "fee_sat":  1,
            "settled_at": time.time(),
        }

    def get_invoice_status(self, tx_hash: str) -> str:
        return "settled"    # always settled in simulation

    def send_on_chain(self, address: str, amount_btc: float) -> dict:
        fake_hash = hashlib.sha256(f"{address}{amount_btc}{time.time()}".encode()).hexdigest()
        return {"txid": fake_hash, "status": "broadcast", "amount_btc": amount_btc}


class _LNDBackend:
    """
    Lightning Network Daemon (LND) REST API backend.

    Requires:
        - LND node running and reachable at lnd_rest_url
        - admin.macaroon hex-encoded in PAYMENT_CONFIG.lnd_macaroon
    """

    def __init__(self):
        self.base_url = PAYMENT_CONFIG.lnd_rest_url
        self.headers  = {
            "Grpc-Metadata-macaroon": PAYMENT_CONFIG.lnd_macaroon,
            "Content-Type": "application/json",
        }

    def _post(self, endpoint: str, data: dict) -> dict:
        url = f"{self.base_url}{endpoint}"
        resp = requests.post(url, json=data, headers=self.headers, verify=False, timeout=15)
        resp.raise_for_status()
        return resp.json()

    def _get(self, endpoint: str) -> dict:
        url = f"{self.base_url}{endpoint}"
        resp = requests.get(url, headers=self.headers, verify=False, timeout=15)
        resp.raise_for_status()
        return resp.json()

    def create_invoice(self, amount_tokens: float, memo: str = "") -> dict:
        """Create a BOLT11 Lightning invoice via LND REST."""
        amount_sat = int(amount_tokens * SATS_PER_TOKEN)
        data       = {"value": amount_sat, "memo": memo, "expiry": 3600}
        result     = self._post("/v1/invoices", data)
        return {
            "invoice":    result.get("payment_request", ""),
            "r_hash":     result.get("r_hash", ""),
            "amount_sat": amount_sat,
            "memo":       memo,
        }

    def pay_invoice(self, invoice: str) -> dict:
        """Pay a BOLT11 invoice (used when the node is paying out to itself or a user)."""
        data   = {"payment_request": invoice}
        result = self._post("/v1/channels/transactions", data)
        return {
            "status":     "settled" if not result.get("payment_error") else "failed",
            "tx_hash":    result.get("payment_hash", ""),
            "fee_sat":    result.get("payment_route", {}).get("total_fees", 0),
            "settled_at": time.time(),
        }

    def get_invoice_status(self, r_hash: str) -> str:
        result = self._get(f"/v1/invoice/{r_hash}")
        state  = result.get("state", "OPEN")
        return "settled" if state == "SETTLED" else "pending"

    def send_on_chain(self, address: str, amount_btc: float) -> dict:
        sat_amount = int(amount_btc / SAT_TO_BTC)
        data = {"addr": address, "amount": sat_amount}
        result = self._post("/v1/transactions", data)
        return {"txid": result.get("txid", ""), "status": "broadcast", "amount_btc": amount_btc}


class _CLightningBackend:
    """
    c-lightning (Core Lightning) backend via the unix socket RPC.
    Uses the pyln-client library if available, otherwise stubs.
    """

    def __init__(self):
        try:
            from pyln.client import LightningRpc   # type: ignore
            self.rpc = LightningRpc(PAYMENT_CONFIG.clightning_rpc)
        except ImportError:
            logger.warning("pyln-client not installed; c-lightning backend degraded to simulation")
            self.rpc = None

    def create_invoice(self, amount_tokens: float, memo: str = "") -> dict:
        amount_msat = int(amount_tokens * SATS_PER_TOKEN * 1000)
        if self.rpc:
            result = self.rpc.invoice(amount_msat, memo or "pos-payout", memo or "pos-payout")
            return {"invoice": result["bolt11"], "amount_sat": amount_msat // 1000}
        return _SimulatedPaymentBackend().create_invoice(amount_tokens, memo)

    def pay_invoice(self, invoice: str) -> dict:
        if self.rpc:
            result = self.rpc.pay(invoice)
            return {"status": result.get("status", "complete"), "tx_hash": result.get("payment_hash", "")}
        return _SimulatedPaymentBackend().pay_invoice(invoice)

    def get_invoice_status(self, tx_hash: str) -> str:
        return "settled"

    def send_on_chain(self, address: str, amount_btc: float) -> dict:
        return _SimulatedPaymentBackend().send_on_chain(address, amount_btc)


def _get_backend(mode: str):
    """Factory returning the correct payment backend instance."""
    if mode == PaymentMode.LND:
        return _LNDBackend()
    if mode == PaymentMode.CLIGHTNING:
        return _CLightningBackend()
    return _SimulatedPaymentBackend()   # default: simulated


# ---------------------------------------------------------------------------
# Multi-signature Escrow
# ---------------------------------------------------------------------------

class EscrowManager:
    """
    Manages m-of-n multi-signature escrow for payment trust minimisation.

    Flow:
      1. PaymentEngine creates an escrow before releasing tokens.
      2. Required signatories (e.g. 2 independent verifier nodes) call sign().
      3. Once threshold is met, release() pays out and marks CONFIRMED.
    """

    def create_escrow(
        self,
        payment_id: str,
        participants: list[str],   # list of node IDs
        required_sigs: int,
    ) -> str:
        """Open a new escrow record. Returns escrow_id."""
        escrow_id = str(uuid.uuid4())
        with _get_db() as db:
            db.execute(
                """INSERT INTO escrow
                   (escrow_id, payment_id, participants, required_sigs, total_sigs,
                    signatures, status, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    escrow_id,
                    payment_id,
                    json.dumps(participants),
                    required_sigs,
                    len(participants),
                    "{}",
                    PaymentStatus.ESCROW,
                    time.time(),
                ),
            )
        logger.info("Escrow %s created (requires %d/%d sigs)", escrow_id, required_sigs, len(participants))
        return escrow_id

    def sign(self, escrow_id: str, signer_node_id: str, signature_hex: str) -> bool:
        """
        Add a signature to an escrow.

        Returns True if the escrow is now fully signed (threshold met).
        """
        with _get_db() as db:
            row = db.execute("SELECT * FROM escrow WHERE escrow_id=?", (escrow_id,)).fetchone()
            if not row:
                raise ValueError(f"Escrow {escrow_id} not found")
            if row["status"] != PaymentStatus.ESCROW:
                raise ValueError(f"Escrow already in state: {row['status']}")

            participants = json.loads(row["participants"])
            if signer_node_id not in participants:
                raise PermissionError(f"{signer_node_id} is not an escrow participant")

            sigs = json.loads(row["signatures"])
            sigs[signer_node_id] = signature_hex

            fully_signed = len(sigs) >= row["required_sigs"]
            new_status   = PaymentStatus.CONFIRMED if fully_signed else PaymentStatus.ESCROW

            db.execute(
                "UPDATE escrow SET signatures=?, status=? WHERE escrow_id=?",
                (json.dumps(sigs), new_status, escrow_id),
            )
        logger.info(
            "Escrow %s: %d/%d sigs collected%s",
            escrow_id,
            len(sigs),
            row["required_sigs"],
            " — READY TO RELEASE" if fully_signed else "",
        )
        return fully_signed

    def get_status(self, escrow_id: str) -> Optional[dict]:
        with _get_db() as db:
            row = db.execute("SELECT * FROM escrow WHERE escrow_id=?", (escrow_id,)).fetchone()
            return dict(row) if row else None


# ---------------------------------------------------------------------------
# Core Payment Engine
# ---------------------------------------------------------------------------

class PaymentEngine:
    """
    Central payment processor for the PoS network node.

    Usage:
        engine = PaymentEngine()
        engine.credit_receipt(receipt)      # add tokens from a verified proof
        engine.get_balance()                # current pending balance
        engine.withdraw()                   # trigger payout if above threshold
        engine.history()                    # full transaction history
    """

    def __init__(self, node_id: str = NODE_ID, mode: Optional[str] = None):
        self.node_id = node_id
        self.mode    = mode or PAYMENT_CONFIG.mode
        self.backend = _get_backend(self.mode)
        self.escrow  = EscrowManager() if PAYMENT_CONFIG.escrow_enabled else None
        _get_db()    # ensure schema exists

    # ------------------------------------------------------------------ credit

    def credit_receipt(self, receipt: ContributionReceipt) -> LedgerEntry:
        """
        Credit a node's token balance from a verified ContributionReceipt.

        Idempotent: submitting the same receipt_id twice is a no-op.

        Args:
            receipt : a verified ContributionReceipt (signature already checked)

        Returns:
            LedgerEntry added to the database
        """
        if receipt.status != ProofStatus.VERIFIED:
            raise ValueError(f"Receipt {receipt.receipt_id} is not verified (status={receipt.status})")

        entry = LedgerEntry(
            entry_id      = str(uuid.uuid4()),
            node_id       = receipt.node_id,
            receipt_id    = receipt.receipt_id,
            service_type  = receipt.service_type,
            quantity      = receipt.quantity,
            tokens_earned = receipt.tokens_earned,
            timestamp     = receipt.timestamp,
            status        = "pending",
        )

        with _get_db() as db:
            try:
                db.execute(
                    """INSERT INTO ledger
                       (entry_id, node_id, receipt_id, service_type, quantity,
                        tokens_earned, timestamp, status)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (
                        entry.entry_id, entry.node_id, entry.receipt_id,
                        entry.service_type, entry.quantity,
                        entry.tokens_earned, entry.timestamp, entry.status,
                    ),
                )
            except sqlite3.IntegrityError:
                logger.warning("Duplicate receipt %s — ignoring", receipt.receipt_id)
                return entry

        logger.info(
            "Credited %.4f tokens for %s proof (receipt %s)",
            receipt.tokens_earned, receipt.service_type, receipt.receipt_id[:8],
        )
        return entry

    # ---------------------------------------------------------------- balances

    def get_balance(self, node_id: Optional[str] = None) -> dict:
        """
        Return current pending and total balance for a node.

        Returns:
            {
              "node_id": ...,
              "pending_tokens": ...,
              "paid_tokens": ...,
              "total_tokens": ...,
              "by_service": { "storage": ..., "compute": ..., "bandwidth": ... }
            }
        """
        nid = node_id or self.node_id
        with _get_db() as db:
            rows = db.execute(
                "SELECT service_type, status, SUM(tokens_earned) as total "
                "FROM ledger WHERE node_id=? GROUP BY service_type, status",
                (nid,),
            ).fetchall()

        pending  = 0.0
        paid     = 0.0
        by_svc   = {"storage": 0.0, "compute": 0.0, "bandwidth": 0.0}

        for row in rows:
            svc   = row["service_type"]
            total = row["total"] or 0.0
            if row["status"] == "pending":
                pending += total
                by_svc[svc] = by_svc.get(svc, 0.0) + total
            else:
                paid += total

        return {
            "node_id":       nid,
            "pending_tokens": round(pending, 6),
            "paid_tokens":    round(paid,    6),
            "total_tokens":   round(pending + paid, 6),
            "btc_equivalent": tokens_to_btc(pending),
            "by_service":     {k: round(v, 6) for k, v in by_svc.items()},
        }

    # ---------------------------------------------------------------- withdraw

    def withdraw(
        self,
        destination: Optional[str] = None,
        force: bool = False,
    ) -> Optional[PaymentRecord]:
        """
        Initiate a payout for the node's pending balance.

        Args:
            destination : Lightning invoice or BTC address (None → use config default)
            force       : bypass the minimum threshold check

        Returns:
            PaymentRecord on success, None if balance too low.
        """
        balance  = self.get_balance()
        pending  = balance["pending_tokens"]
        threshold = TOKEN_ECONOMICS.payout_threshold

        if pending < threshold and not force:
            logger.info(
                "Balance %.4f tokens < threshold %.4f — withdrawal deferred",
                pending, threshold,
            )
            return None

        amount_btc = tokens_to_btc(pending)
        dest       = destination or PAYMENT_CONFIG.btc_address
        payment_id = str(uuid.uuid4())

        # --- create invoice / prepare payment --------------------------------
        if self.mode in (PaymentMode.LND, PaymentMode.CLIGHTNING, PaymentMode.SIMULATED):
            inv_result = self.backend.create_invoice(
                pending, memo=f"PoS payout {payment_id[:8]}"
            )
            invoice = inv_result.get("invoice", "")
        else:
            invoice = ""

        # --- escrow (optional) -----------------------------------------------
        escrow_id = None
        if self.escrow and PAYMENT_CONFIG.escrow_enabled:
            escrow_id = self.escrow.create_escrow(
                payment_id   = payment_id,
                participants = [NODE_ID, "verifier-node-001", "verifier-node-002"],
                required_sigs = PAYMENT_CONFIG.multisig_required,
            )
            logger.info("Payment held in escrow %s — awaiting signatures", escrow_id)

        # --- record payment --------------------------------------------------
        record = PaymentRecord(
            payment_id    = payment_id,
            node_id       = self.node_id,
            amount_tokens = pending,
            amount_btc    = amount_btc,
            invoice       = invoice,
            destination   = dest,
            status        = PaymentStatus.ESCROW if escrow_id else PaymentStatus.PENDING,
            created_at    = time.time(),
            settled_at    = None,
            tx_hash       = None,
            mode          = self.mode,
            note          = f"escrow:{escrow_id}" if escrow_id else None,
        )

        with _get_db() as db:
            db.execute(
                """INSERT INTO payments
                   (payment_id, node_id, amount_tokens, amount_btc, invoice,
                    destination, status, created_at, settled_at, tx_hash, mode, note)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    record.payment_id, record.node_id, record.amount_tokens,
                    record.amount_btc, record.invoice, record.destination,
                    record.status, record.created_at, record.settled_at,
                    record.tx_hash, record.mode, record.note,
                ),
            )

        # --- if not escrowed: pay immediately --------------------------------
        if not escrow_id:
            record = self._settle_payment(record)

        return record

    def _settle_payment(self, record: PaymentRecord) -> PaymentRecord:
        """
        Execute the actual payment through the configured backend.
        Marks ledger entries as paid and updates the payment record.
        """
        try:
            if record.invoice:
                result = self.backend.pay_invoice(record.invoice)
            else:
                result = self.backend.send_on_chain(record.destination or "", record.amount_btc or 0)

            tx_hash    = result.get("tx_hash") or result.get("txid", "")
            settled_at = result.get("settled_at", time.time())
            status     = PaymentStatus.CONFIRMED if result.get("status") in ("settled", "broadcast", "complete") else PaymentStatus.FAILED

        except Exception as exc:
            logger.error("Payment failed: %s", exc)
            tx_hash    = ""
            settled_at = time.time()
            status     = PaymentStatus.FAILED

        with _get_db() as db:
            db.execute(
                "UPDATE payments SET status=?, settled_at=?, tx_hash=? WHERE payment_id=?",
                (status, settled_at, tx_hash, record.payment_id),
            )
            if status == PaymentStatus.CONFIRMED:
                db.execute(
                    "UPDATE ledger SET status='paid' WHERE node_id=? AND status='pending'",
                    (record.node_id,),
                )

        record.status     = status
        record.settled_at = settled_at
        record.tx_hash    = tx_hash

        logger.info(
            "Payment %s: %s — %.4f tokens (%.8f BTC) tx=%s",
            record.payment_id[:8], status, record.amount_tokens,
            record.amount_btc or 0, (tx_hash or "")[:12],
        )
        return record

    # ---------------------------------------------------------------- history

    def history(
        self,
        node_id: Optional[str] = None,
        limit: int = 50,
    ) -> dict:
        """
        Return full contribution and payment history for a node.

        Returns:
            { "contributions": [...], "payments": [...] }
        """
        nid = node_id or self.node_id
        with _get_db() as db:
            contributions = [
                dict(row) for row in db.execute(
                    "SELECT * FROM ledger WHERE node_id=? ORDER BY timestamp DESC LIMIT ?",
                    (nid, limit),
                ).fetchall()
            ]
            payments = [
                dict(row) for row in db.execute(
                    "SELECT * FROM payments WHERE node_id=? ORDER BY created_at DESC LIMIT ?",
                    (nid, limit),
                ).fetchall()
            ]
        return {"contributions": contributions, "payments": payments}

    # ---------------------------------------------------------------- batch settle

    def batch_settle(self, receipts: list[ContributionReceipt]) -> dict:
        """
        Credit multiple receipts and immediately attempt withdrawal.

        Useful for periodic settlement cycles in the network.

        Args:
            receipts : list of verified ContributionReceipts

        Returns:
            { "credited": int, "total_tokens": float, "payment": PaymentRecord }
        """
        total = 0.0
        for receipt in receipts:
            entry  = self.credit_receipt(receipt)
            total += entry.tokens_earned

        payment = self.withdraw(force=True)
        return {
            "credited":     len(receipts),
            "total_tokens": round(total, 6),
            "payment":      payment,
        }

    # ---------------------------------------------------------------- analytics

    def analytics(self, node_id: Optional[str] = None) -> dict:
        """
        Return historical analytics: daily earnings, service breakdown, trend.

        Returns a dict suitable for charting in the dashboard.
        """
        nid = node_id or self.node_id
        with _get_db() as db:
            rows = db.execute(
                """SELECT
                       date(timestamp, 'unixepoch') as day,
                       service_type,
                       SUM(tokens_earned) as tokens,
                       COUNT(*) as contributions
                   FROM ledger
                   WHERE node_id=?
                   GROUP BY day, service_type
                   ORDER BY day""",
                (nid,),
            ).fetchall()

        by_day: dict[str, dict] = {}
        for row in rows:
            day = row["day"]
            if day not in by_day:
                by_day[day] = {"storage": 0.0, "compute": 0.0, "bandwidth": 0.0, "total": 0.0}
            by_day[day][row["service_type"]] += row["tokens"]
            by_day[day]["total"] += row["tokens"]

        return {
            "node_id":      nid,
            "daily_data":   by_day,
            "balance":      self.get_balance(nid),
        }


# ---------------------------------------------------------------------------
# Module-level convenience instance
# ---------------------------------------------------------------------------

_default_engine: Optional[PaymentEngine] = None


def get_payment_engine() -> PaymentEngine:
    """Return the module-level PaymentEngine singleton."""
    global _default_engine
    if _default_engine is None:
        _default_engine = PaymentEngine()
    return _default_engine
