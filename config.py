"""
config.py — Global configuration for the Proof-of-Service (PoS) network.

Covers:
  - Cryptographic key generation & loading
  - Network topology settings (ports, peers, discovery)
  - Token economics (reward rates, escrow, payout thresholds)
  - Bitcoin / Lightning Network connection stubs
  - Logging and data-persistence paths
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BASE_DIR: Path = Path(__file__).parent.resolve()
DATA_DIR: Path = BASE_DIR / "data"
KEYS_DIR: Path = DATA_DIR / "keys"
RECEIPTS_DIR: Path = DATA_DIR / "receipts"
DB_PATH: Path = DATA_DIR / "node.db"

for _d in (DATA_DIR, KEYS_DIR, RECEIPTS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
logger = logging.getLogger("pos.config")


# ---------------------------------------------------------------------------
# Cryptographic Key Management
# ---------------------------------------------------------------------------

PRIVATE_KEY_FILE: Path = KEYS_DIR / "node_private.pem"
PUBLIC_KEY_FILE:  Path = KEYS_DIR / "node_public.pem"


def generate_node_keypair(overwrite: bool = False) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """
    Generate (or load) an Ed25519 keypair for this node.

    Ed25519 is used for:
      - Signing contribution receipts
      - Authenticating peer messages
      - Verifying proof-of-service challenges

    Returns:
        (private_key, public_key) tuple
    """
    if PRIVATE_KEY_FILE.exists() and not overwrite:
        logger.info("Loading existing node keypair from %s", KEYS_DIR)
        private_key = Ed25519PrivateKey.from_private_bytes(
            PRIVATE_KEY_FILE.read_bytes()
        )
    else:
        logger.info("Generating new Ed25519 keypair → %s", KEYS_DIR)
        private_key = Ed25519PrivateKey.generate()
        # Persist raw private key bytes (no encryption for prototype simplicity)
        PRIVATE_KEY_FILE.write_bytes(
            private_key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        )
        PUBLIC_KEY_FILE.write_bytes(
            private_key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        )
        logger.info("Keypair saved.")

    public_key = private_key.public_key()
    return private_key, public_key


def node_id_from_pubkey(pub: Ed25519PublicKey) -> str:
    """Derive a hex node ID from the raw public key bytes (first 16 bytes → 32 hex chars)."""
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw[:16].hex()


# ---------------------------------------------------------------------------
# Token Economics
# ---------------------------------------------------------------------------

@dataclass
class TokenEconomics:
    """
    Controls how many PoS tokens are minted per unit of verified service.

    Units:
      - storage  → tokens per GiB·hour
      - compute  → tokens per task completed
      - bandwidth→ tokens per GiB transferred

    Decay factor simulates diminishing returns as network grows.
    """
    storage_rate:   float = 10.0    # tokens / GiB·hour
    compute_rate:   float = 5.0     # tokens / verified task
    bandwidth_rate: float = 2.0     # tokens / GiB transferred
    payout_threshold: float = 50.0  # minimum balance before withdrawal
    decay_factor:   float = 0.995   # applied per epoch to control inflation
    epoch_seconds:  int   = 3600    # 1 hour per epoch


TOKEN_ECONOMICS = TokenEconomics()


# ---------------------------------------------------------------------------
# Network Parameters
# ---------------------------------------------------------------------------

@dataclass
class NetworkConfig:
    """
    P2P network topology and discovery settings.

    bootstrap_peers: well-known seed nodes (host, port) to connect on startup.
    listen_port    : UDP/TCP port this node listens on.
    max_peers      : soft cap on simultaneous peer connections.
    challenge_timeout_s: seconds before a proof challenge times out.
    """
    listen_host:         str       = "0.0.0.0"
    listen_port:         int       = 7777
    api_port:            int       = 8080         # REST/dashboard
    bootstrap_peers:     list      = field(default_factory=lambda: [
        ("127.0.0.1", 7778),   # local test peer
        ("127.0.0.1", 7779),
    ])
    max_peers:           int       = 50
    heartbeat_interval_s: int      = 30
    challenge_timeout_s: int       = 10
    message_ttl:         int       = 8            # hop limit for gossip


NETWORK_CONFIG = NetworkConfig()


# ---------------------------------------------------------------------------
# Payment / Lightning Settings
# ---------------------------------------------------------------------------

@dataclass
class PaymentConfig:
    """
    Bitcoin and Lightning Network connection settings.

    In production:
      - lnd_rest_url  → LND REST endpoint (e.g., https://127.0.0.1:8080)
      - lnd_macaroon  → hex-encoded admin.macaroon for authentication
      - clightning_rpc_path → path to c-lightning unix socket

    For this prototype, payments are simulated in-process but the
    integration hooks (lnd_create_invoice, clightning_pay) are provided.
    """
    mode:               str  = "simulated"         # "simulated" | "lnd" | "clightning" | "direct"
    lnd_rest_url:       str  = "https://127.0.0.1:8080"
    lnd_macaroon:       str  = ""                  # hex macaroon
    clightning_rpc:     str  = "/tmp/lightning-rpc"
    btc_address:        str  = "tb1qexampleaddress000000000000000000000"  # testnet
    multisig_required:  int  = 2                   # m-of-n
    multisig_total:     int  = 3
    escrow_enabled:     bool = True
    min_confirmations:  int  = 1


PAYMENT_CONFIG = PaymentConfig()


# ---------------------------------------------------------------------------
# Full Node Config (serialisable)
# ---------------------------------------------------------------------------

@dataclass
class NodeConfig:
    """Top-level configuration object, loadable from / saveable to JSON."""
    node_id:    str = ""
    alias:      str = "unnamed-node"
    service:    str = "storage"          # storage | compute | bandwidth
    capacity:   str = "10GB"
    network:    NetworkConfig  = field(default_factory=NetworkConfig)
    payment:    PaymentConfig  = field(default_factory=PaymentConfig)
    economics:  TokenEconomics = field(default_factory=TokenEconomics)

    # --- persistence helpers ------------------------------------------------

    def save(self, path: Path = DATA_DIR / "node_config.json") -> None:
        path.write_text(json.dumps(asdict(self), indent=2))
        logger.info("Node config saved → %s", path)

    @classmethod
    def load(cls, path: Path = DATA_DIR / "node_config.json") -> "NodeConfig":
        if not path.exists():
            return cls()
        data = json.loads(path.read_text())
        cfg = cls()
        cfg.node_id   = data.get("node_id", "")
        cfg.alias     = data.get("alias", "unnamed-node")
        cfg.service   = data.get("service", "storage")
        cfg.capacity  = data.get("capacity", "10GB")
        net = data.get("network", {})
        cfg.network   = NetworkConfig(**{k: v for k, v in net.items()
                                         if k in NetworkConfig.__dataclass_fields__})
        pay = data.get("payment", {})
        cfg.payment   = PaymentConfig(**{k: v for k, v in pay.items()
                                          if k in PaymentConfig.__dataclass_fields__})
        eco = data.get("economics", {})
        cfg.economics = TokenEconomics(**{k: v for k, v in eco.items()
                                           if k in TokenEconomics.__dataclass_fields__})
        return cfg


# ---------------------------------------------------------------------------
# Convenience: parse capacity strings like "10GB", "500MB"
# ---------------------------------------------------------------------------

def parse_capacity_bytes(cap: str) -> int:
    """Convert '10GB' → 10_737_418_240, '500MB' → 524_288_000, etc."""
    cap = cap.strip().upper()
    multipliers = {"TB": 1 << 40, "GB": 1 << 30, "MB": 1 << 20, "KB": 1 << 10, "B": 1}
    for suffix, mult in multipliers.items():
        if cap.endswith(suffix):
            return int(float(cap[: -len(suffix)]) * mult)
    return int(cap)


# ---------------------------------------------------------------------------
# Module-level initialisation
# ---------------------------------------------------------------------------

# Generate or load keys once at import time so every module can share them.
NODE_PRIVATE_KEY, NODE_PUBLIC_KEY = generate_node_keypair()
NODE_ID = node_id_from_pubkey(NODE_PUBLIC_KEY)

logger.info("Node ID: %s", NODE_ID)
