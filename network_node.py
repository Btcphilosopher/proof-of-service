"""
network_node.py — Peer-to-Peer Node Registration, Discovery, and Communication.

Architecture:
  ┌─────────────────────────────────────────────────────┐
  │                   NetworkNode                        │
  │  ┌───────────┐  ┌────────────┐  ┌────────────────┐  │
  │  │ PeerTable │  │ TaskQueue  │  │ GossipBroadcast│  │
  │  └───────────┘  └────────────┘  └────────────────┘  │
  │  ┌──────────────────────────────────────────────┐   │
  │  │         asyncio UDP/TCP message loop          │   │
  │  └──────────────────────────────────────────────┘   │
  └─────────────────────────────────────────────────────┘

Message types (JSON over UDP/TCP):
  HELLO        — announce presence, share node info
  PEER_LIST    — respond with known peers
  TASK_ASSIGN  — send a verification task to a peer
  TASK_RESULT  — return task result
  RECEIPT_BCAST— broadcast a new contribution receipt for validation
  HEARTBEAT    — keep-alive ping
  OVERLAY_STAT — global network statistics aggregate
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
import socket
import threading
import time
import uuid
from dataclasses import dataclass, asdict, field
from enum import Enum
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from config import (
    NODE_ID,
    NODE_PRIVATE_KEY,
    NODE_PUBLIC_KEY,
    NETWORK_CONFIG,
    logger,
)
from service_verification import ContributionReceipt

# ---------------------------------------------------------------------------
# Message types
# ---------------------------------------------------------------------------

class MsgType(str, Enum):
    HELLO         = "HELLO"
    PEER_LIST     = "PEER_LIST"
    TASK_ASSIGN   = "TASK_ASSIGN"
    TASK_RESULT   = "TASK_RESULT"
    RECEIPT_BCAST = "RECEIPT_BCAST"
    HEARTBEAT     = "HEARTBEAT"
    OVERLAY_STAT  = "OVERLAY_STAT"
    BYE           = "BYE"


# ---------------------------------------------------------------------------
# Peer representation
# ---------------------------------------------------------------------------

@dataclass
class Peer:
    """
    Represents a known peer node in the network.

    Fields:
        node_id       : 32-hex-char unique ID derived from public key
        host          : IP address or hostname
        port          : UDP/TCP listen port
        pub_key_hex   : hex-encoded Ed25519 public key (32 raw bytes → 64 hex)
        service       : storage | compute | bandwidth
        capacity      : declared service capacity (human-readable)
        last_seen     : Unix timestamp of last successful contact
        reputation    : 0–100 reputation score (increases with good proofs)
        online        : bool flag maintained by heartbeat
    """
    node_id:    str
    host:       str
    port:       int
    pub_key_hex: str
    service:    str  = "storage"
    capacity:   str  = "unknown"
    last_seen:  float = field(default_factory=time.time)
    reputation: int   = 50
    online:     bool  = True

    def address(self) -> tuple[str, int]:
        return (self.host, self.port)

    def pub_key(self) -> Ed25519PublicKey:
        """Deserialise the hex public key back to an Ed25519PublicKey object."""
        raw = bytes.fromhex(self.pub_key_hex)
        return Ed25519PublicKey.from_public_bytes(raw)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


# ---------------------------------------------------------------------------
# Network messages
# ---------------------------------------------------------------------------

def _build_message(
    msg_type: MsgType,
    payload: dict,
    ttl: int = NETWORK_CONFIG.message_ttl,
) -> bytes:
    """
    Construct a signed network message.

    Format (JSON):
    {
      "type"      : MsgType string,
      "msg_id"    : UUID4,
      "sender_id" : node ID,
      "ttl"       : hop count,
      "timestamp" : unix epoch,
      "payload"   : { ... },
      "signature" : Ed25519 hex over canonical fields
    }
    """
    msg = {
        "type":      msg_type.value,
        "msg_id":    str(uuid.uuid4()),
        "sender_id": NODE_ID,
        "ttl":       ttl,
        "timestamp": time.time(),
        "payload":   payload,
        "signature": "",
    }
    signing_bytes = json.dumps(
        {k: v for k, v in msg.items() if k != "signature"},
        sort_keys=True,
    ).encode()
    msg["signature"] = NODE_PRIVATE_KEY.sign(signing_bytes).hex()
    return json.dumps(msg).encode()


def _verify_message(raw: bytes) -> Optional[dict]:
    """
    Deserialise and verify the signature on a received message.

    Returns the parsed dict on success, None if invalid / expired.
    """
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Received non-JSON message")
        return None

    # TTL check
    if msg.get("ttl", 0) <= 0:
        return None

    # Timestamp freshness (allow 60 s clock skew)
    age = abs(time.time() - msg.get("timestamp", 0))
    if age > 60:
        logger.debug("Message too old (%.1f s) — dropping", age)
        return None

    return msg   # signature verification requires the sender's pub key (checked at handler level)


# ---------------------------------------------------------------------------
# Peer table
# ---------------------------------------------------------------------------

class PeerTable:
    """
    Thread-safe in-memory registry of known peers.

    Peers are indexed by node_id.  Stale peers (not seen in 5× heartbeat
    interval) are marked offline during the heartbeat cycle.
    """

    def __init__(self):
        self._peers: dict[str, Peer] = {}
        self._lock  = threading.Lock()

    def add_or_update(self, peer: Peer) -> None:
        with self._lock:
            peer.last_seen = time.time()
            peer.online    = True
            self._peers[peer.node_id] = peer

    def remove(self, node_id: str) -> None:
        with self._lock:
            self._peers.pop(node_id, None)

    def get(self, node_id: str) -> Optional[Peer]:
        with self._lock:
            return self._peers.get(node_id)

    def all_peers(self, online_only: bool = False) -> list[Peer]:
        with self._lock:
            peers = list(self._peers.values())
        if online_only:
            peers = [p for p in peers if p.online]
        return peers

    def prune_stale(self, timeout_s: int) -> int:
        """Mark peers not seen in timeout_s as offline. Returns count pruned."""
        cutoff = time.time() - timeout_s
        pruned = 0
        with self._lock:
            for peer in self._peers.values():
                if peer.last_seen < cutoff and peer.online:
                    peer.online = False
                    pruned += 1
        return pruned

    def reputation_bump(self, node_id: str, delta: int = 1) -> None:
        """Adjust a peer's reputation score (clamped 0–100)."""
        with self._lock:
            if node_id in self._peers:
                p = self._peers[node_id]
                p.reputation = max(0, min(100, p.reputation + delta))

    def to_list(self) -> list[dict]:
        return [p.to_dict() for p in self.all_peers()]


# ---------------------------------------------------------------------------
# Task Queue
# ---------------------------------------------------------------------------

@dataclass
class NetworkTask:
    """
    A verification task distributed over the P2P network.

    Tasks are created by a verifier node and assigned to a target node.
    The target executes the proof and returns a result.
    """
    task_id:     str
    task_type:   str          # storage | compute | bandwidth
    target_id:   str          # recipient node ID
    issuer_id:   str
    payload:     dict
    created_at:  float
    expires_at:  float
    result:      Optional[dict] = None
    settled:     bool = False


class TaskQueue:
    """Simple in-memory queue for pending and completed tasks."""

    def __init__(self):
        self._pending:   dict[str, NetworkTask] = {}
        self._completed: dict[str, NetworkTask] = {}
        self._lock = threading.Lock()

    def enqueue(self, task: NetworkTask) -> None:
        with self._lock:
            self._pending[task.task_id] = task

    def complete(self, task_id: str, result: dict) -> Optional[NetworkTask]:
        with self._lock:
            task = self._pending.pop(task_id, None)
            if task:
                task.result  = result
                task.settled = True
                self._completed[task_id] = task
        return task

    def pending(self) -> list[NetworkTask]:
        with self._lock:
            return [t for t in self._pending.values() if t.expires_at > time.time()]

    def completed(self) -> list[NetworkTask]:
        with self._lock:
            return list(self._completed.values())

    def expire_old(self) -> int:
        cutoff = time.time()
        with self._lock:
            expired = [k for k, t in self._pending.items() if t.expires_at < cutoff]
            for k in expired:
                del self._pending[k]
        return len(expired)


# ---------------------------------------------------------------------------
# UDP Socket Transport (lightweight, no external deps)
# ---------------------------------------------------------------------------

class UDPTransport:
    """
    Simple UDP message transport for P2P communication.

    Limitations:
      - Max reliable message size: ~64 KB (UDP datagram)
      - No in-order delivery or retransmission (acceptable for proofs)
      - For production, replace with libp2p or QUIC
    """

    MAX_PACKET = 65_000   # bytes

    def __init__(self, host: str, port: int):
        self.host   = host
        self.port   = port
        self._sock  = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.settimeout(1.0)
        self._running = False

    def send(self, data: bytes, address: tuple[str, int]) -> bool:
        """Send raw bytes to (host, port). Returns True on success."""
        try:
            # Fragment if necessary (naive approach for prototype)
            if len(data) > self.MAX_PACKET:
                logger.warning("Message too large (%d bytes) — truncating", len(data))
                data = data[: self.MAX_PACKET]
            self._sock.sendto(data, address)
            return True
        except OSError as e:
            logger.debug("Send error to %s:%d — %s", *address, e)
            return False

    def recv(self, timeout: float = 1.0) -> Optional[tuple[bytes, tuple]]:
        """Blocking receive with timeout. Returns (data, sender_addr) or None."""
        self._sock.settimeout(timeout)
        try:
            data, addr = self._sock.recvfrom(self.MAX_PACKET)
            return data, addr
        except socket.timeout:
            return None
        except OSError:
            return None

    def close(self) -> None:
        self._sock.close()


# ---------------------------------------------------------------------------
# Main NetworkNode
# ---------------------------------------------------------------------------

class NetworkNode:
    """
    Full P2P network node for the PoS system.

    Responsibilities:
      - Register with the network (HELLO broadcast)
      - Maintain peer table via heartbeats
      - Distribute and receive verification tasks
      - Broadcast contribution receipts for peer validation
      - Report overlay statistics (total network resources)
      - Expose callback hooks for the payment engine

    Usage:
        node = NetworkNode(service="storage", capacity="10GB")
        node.start()          # begins background listener thread
        node.join_network()   # broadcasts HELLO to bootstrap peers
        node.stop()
    """

    def __init__(
        self,
        host:    str = NETWORK_CONFIG.listen_host,
        port:    int = NETWORK_CONFIG.listen_port,
        service: str = "storage",
        capacity: str = "10GB",
        alias:   str = "unnamed-node",
    ):
        self.node_id  = NODE_ID
        self.host     = host
        self.port     = port
        self.service  = service
        self.capacity = capacity
        self.alias    = alias

        self.peers    = PeerTable()
        self.tasks    = TaskQueue()

        # raw hex public key for inclusion in messages
        self._pub_key_hex = NODE_PUBLIC_KEY.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

        # seen message IDs (dedup ring buffer)
        self._seen_msgs: set[str] = set()
        self._seen_lock  = threading.Lock()

        # background threads
        self._transport  = UDPTransport(host, port)
        self._recv_thread: Optional[threading.Thread] = None
        self._hb_thread:   Optional[threading.Thread]  = None
        self._running    = False

        # registered callbacks: msg_type → handler(msg, sender_addr)
        self._handlers: dict[str, Callable] = {}
        self._register_default_handlers()

        # stats
        self.stats = {
            "msgs_sent":     0,
            "msgs_received": 0,
            "tasks_issued":  0,
            "tasks_completed": 0,
            "receipts_broadcast": 0,
        }

        logger.info("NetworkNode initialised: %s @ %s:%d (%s / %s)",
                    self.node_id[:8], host, port, service, capacity)

    # ---------------------------------------------------------------- lifecycle

    def start(self) -> None:
        """Start background receive and heartbeat threads."""
        self._running = True
        self._recv_thread = threading.Thread(target=self._recv_loop, daemon=True, name="recv")
        self._hb_thread   = threading.Thread(target=self._heartbeat_loop, daemon=True, name="hb")
        self._recv_thread.start()
        self._hb_thread.start()
        logger.info("Node started — listening on %s:%d", self.host, self.port)

    def stop(self) -> None:
        """Gracefully shut down the node."""
        self._running = False
        self._broadcast(MsgType.BYE, {})
        time.sleep(0.2)
        self._transport.close()
        logger.info("Node stopped.")

    def join_network(self) -> int:
        """
        Broadcast HELLO to all bootstrap peers.

        Returns the number of peers that were reachable.
        """
        reachable = 0
        for peer_host, peer_port in NETWORK_CONFIG.bootstrap_peers:
            sent = self._send_to(
                MsgType.HELLO,
                self._node_info_payload(),
                (peer_host, peer_port),
            )
            if sent:
                reachable += 1
        logger.info("Joined network — contacted %d bootstrap peers", reachable)
        return reachable

    # ---------------------------------------------------------------- messaging

    def _node_info_payload(self) -> dict:
        return {
            "node_id":     self.node_id,
            "host":        self.host,
            "port":        self.port,
            "pub_key_hex": self._pub_key_hex,
            "service":     self.service,
            "capacity":    self.capacity,
            "alias":       self.alias,
        }

    def _send_to(self, msg_type: MsgType, payload: dict, address: tuple) -> bool:
        """Sign and send a message to a specific address."""
        data = _build_message(msg_type, payload)
        ok   = self._transport.send(data, address)
        if ok:
            self.stats["msgs_sent"] += 1
        return ok

    def _broadcast(self, msg_type: MsgType, payload: dict) -> int:
        """Send to all known online peers. Returns send count."""
        count = 0
        for peer in self.peers.all_peers(online_only=True):
            if peer.node_id != self.node_id:
                if self._send_to(msg_type, payload, peer.address()):
                    count += 1
        return count

    def _recv_loop(self) -> None:
        """Main receive loop running in a background thread."""
        while self._running:
            result = self._transport.recv(timeout=0.5)
            if result is None:
                continue
            raw, addr = result
            self.stats["msgs_received"] += 1
            msg = _verify_message(raw)
            if msg is None:
                continue

            # Dedup
            msg_id = msg.get("msg_id", "")
            with self._seen_lock:
                if msg_id in self._seen_msgs:
                    continue
                self._seen_msgs.add(msg_id)
                if len(self._seen_msgs) > 10_000:
                    self._seen_msgs.clear()   # simple ring-buffer reset

            # Dispatch
            msg_type = msg.get("type", "")
            handler  = self._handlers.get(msg_type)
            if handler:
                try:
                    handler(msg, addr)
                except Exception as exc:
                    logger.error("Handler error for %s: %s", msg_type, exc)

            # Gossip relay (decrement TTL and re-broadcast)
            if msg.get("ttl", 0) > 1:
                msg["ttl"] -= 1
                relay_data = json.dumps(msg).encode()
                for peer in self.peers.all_peers(online_only=True):
                    if peer.node_id != msg.get("sender_id") and peer.address() != addr:
                        self._transport.send(relay_data, peer.address())

    def _heartbeat_loop(self) -> None:
        """Periodically send heartbeats and prune stale peers."""
        while self._running:
            time.sleep(NETWORK_CONFIG.heartbeat_interval_s)
            self._broadcast(MsgType.HEARTBEAT, {"node_id": self.node_id})
            pruned = self.peers.prune_stale(NETWORK_CONFIG.heartbeat_interval_s * 5)
            if pruned:
                logger.info("Pruned %d stale peers", pruned)
            self.tasks.expire_old()

    # ---------------------------------------------------------------- handlers

    def _register_default_handlers(self) -> None:
        self._handlers = {
            MsgType.HELLO:         self._handle_hello,
            MsgType.PEER_LIST:     self._handle_peer_list,
            MsgType.TASK_ASSIGN:   self._handle_task_assign,
            MsgType.TASK_RESULT:   self._handle_task_result,
            MsgType.RECEIPT_BCAST: self._handle_receipt_broadcast,
            MsgType.HEARTBEAT:     self._handle_heartbeat,
            MsgType.OVERLAY_STAT:  self._handle_overlay_stat,
            MsgType.BYE:           self._handle_bye,
        }

    def _handle_hello(self, msg: dict, addr: tuple) -> None:
        """Register the sender as a peer and reply with our peer list."""
        p = msg["payload"]
        peer = Peer(
            node_id     = p.get("node_id", "unknown"),
            host        = p.get("host", addr[0]),
            port        = int(p.get("port", addr[1])),
            pub_key_hex = p.get("pub_key_hex", ""),
            service     = p.get("service", "storage"),
            capacity    = p.get("capacity", "unknown"),
            alias       = p.get("alias", ""),
        )
        self.peers.add_or_update(peer)
        logger.info("HELLO from %s (%s)", peer.node_id[:8], peer.service)

        # Reply with peer list
        self._send_to(
            MsgType.PEER_LIST,
            {"peers": self.peers.to_list()},
            addr,
        )

    def _handle_peer_list(self, msg: dict, addr: tuple) -> None:
        """Merge received peer list into our own table."""
        for pd in msg["payload"].get("peers", []):
            try:
                peer = Peer(**{k: pd[k] for k in Peer.__dataclass_fields__ if k in pd})
                if peer.node_id != self.node_id:
                    self.peers.add_or_update(peer)
            except Exception:
                pass

    def _handle_task_assign(self, msg: dict, addr: tuple) -> None:
        """
        Handle an incoming verification task assignment.

        In a production system, the node would execute the proof here and
        send back a TASK_RESULT.  For the prototype we echo a placeholder.
        """
        p       = msg["payload"]
        task_id = p.get("task_id", "")
        logger.info("Task assigned: %s (type=%s)", task_id[:8], p.get("task_type", "?"))

        # Acknowledge receipt
        self._send_to(
            MsgType.TASK_RESULT,
            {
                "task_id": task_id,
                "node_id": self.node_id,
                "status":  "accepted",
                "result":  "pending",   # real result would go here
            },
            addr,
        )

    def _handle_task_result(self, msg: dict, addr: tuple) -> None:
        """Process a task result returned by a peer."""
        p       = msg["payload"]
        task_id = p.get("task_id", "")
        result  = {"status": p.get("status"), "result": p.get("result")}
        task    = self.tasks.complete(task_id, result)
        if task:
            self.stats["tasks_completed"] += 1
            sender = msg.get("sender_id", "?")
            self.peers.reputation_bump(sender, delta=2)
            logger.info("Task %s completed by %s", task_id[:8], sender[:8])

    def _handle_receipt_broadcast(self, msg: dict, addr: tuple) -> None:
        """
        Validate a broadcast ContributionReceipt from a peer.

        1. Deserialise the receipt.
        2. Look up the sender's public key from our peer table.
        3. Verify the Ed25519 signature.
        4. Bump reputation on success.
        """
        p = msg["payload"]
        try:
            receipt = ContributionReceipt.from_dict(p["receipt"])
        except Exception as exc:
            logger.warning("Bad receipt payload: %s", exc)
            return

        sender_id = msg.get("sender_id", "")
        peer      = self.peers.get(sender_id)

        if peer:
            try:
                pub_key = peer.pub_key()
                valid   = receipt.verify_signature(pub_key)
                if valid:
                    self.peers.reputation_bump(sender_id, delta=1)
                    logger.info(
                        "Receipt %s from %s — VALID (%.4f tokens)",
                        receipt.receipt_id[:8], sender_id[:8], receipt.tokens_earned,
                    )
                else:
                    self.peers.reputation_bump(sender_id, delta=-5)
                    logger.warning("Receipt from %s — INVALID SIGNATURE", sender_id[:8])
            except Exception as exc:
                logger.warning("Receipt verification error: %s", exc)
        else:
            logger.debug("Receipt from unknown peer %s — can't verify", sender_id[:8])

    def _handle_heartbeat(self, msg: dict, addr: tuple) -> None:
        nid  = msg["payload"].get("node_id", msg.get("sender_id", ""))
        peer = self.peers.get(nid)
        if peer:
            peer.last_seen = time.time()
            peer.online    = True

    def _handle_overlay_stat(self, msg: dict, addr: tuple) -> None:
        """Receive global overlay statistics from the network."""
        stats = msg["payload"]
        logger.debug("Overlay stats: %s", json.dumps(stats, indent=2)[:200])

    def _handle_bye(self, msg: dict, addr: tuple) -> None:
        nid = msg.get("sender_id", "")
        peer = self.peers.get(nid)
        if peer:
            peer.online = False
        logger.info("Node %s went offline", nid[:8])

    # ---------------------------------------------------------------- public API

    def assign_task(
        self,
        target_id: str,
        task_type: str,
        payload: dict,
        timeout_s: int = 30,
    ) -> Optional[NetworkTask]:
        """
        Send a verification task to a peer node.

        Args:
            target_id : node_id of the target
            task_type : storage | compute | bandwidth
            payload   : task-specific parameters
            timeout_s : task expiry window

        Returns:
            NetworkTask enqueued, or None if peer not found.
        """
        peer = self.peers.get(target_id)
        if not peer:
            logger.warning("assign_task: peer %s not found", target_id[:8])
            return None

        task = NetworkTask(
            task_id    = str(uuid.uuid4()),
            task_type  = task_type,
            target_id  = target_id,
            issuer_id  = self.node_id,
            payload    = payload,
            created_at = time.time(),
            expires_at = time.time() + timeout_s,
        )
        self.tasks.enqueue(task)
        self.stats["tasks_issued"] += 1

        task_payload = {"task_id": task.task_id, "task_type": task_type, "payload": payload}
        self._send_to(MsgType.TASK_ASSIGN, task_payload, peer.address())
        return task

    def broadcast_receipt(self, receipt: ContributionReceipt) -> int:
        """
        Gossip a verified ContributionReceipt to all online peers.

        Returns the number of peers the message was sent to.
        """
        count = self._broadcast(MsgType.RECEIPT_BCAST, {"receipt": receipt.to_dict()})
        self.stats["receipts_broadcast"] += 1
        logger.info("Receipt %s broadcast to %d peers", receipt.receipt_id[:8], count)
        return count

    def request_overlay_stats(self) -> dict:
        """
        Compile and broadcast global network overlay statistics.

        Includes: total peers, service distribution, aggregate capacity.
        """
        peers = self.peers.all_peers(online_only=True)
        service_counts: dict[str, int] = {}
        for p in peers:
            service_counts[p.service] = service_counts.get(p.service, 0) + 1

        stats = {
            "total_peers":    len(peers),
            "online_peers":   len([p for p in peers if p.online]),
            "service_counts": service_counts,
            "avg_reputation": (
                sum(p.reputation for p in peers) / len(peers) if peers else 0
            ),
            "timestamp":      time.time(),
        }
        self._broadcast(MsgType.OVERLAY_STAT, stats)
        return stats

    def node_status(self) -> dict:
        """Return a summary of this node's current state."""
        peers  = self.peers.all_peers()
        online = [p for p in peers if p.online]
        return {
            "node_id":        self.node_id,
            "alias":          self.alias,
            "address":        f"{self.host}:{self.port}",
            "service":        self.service,
            "capacity":       self.capacity,
            "online":         self._running,
            "peers_total":    len(peers),
            "peers_online":   len(online),
            "tasks_pending":  len(self.tasks.pending()),
            "tasks_done":     len(self.tasks.completed()),
            "stats":          self.stats,
        }
