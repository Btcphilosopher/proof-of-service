"""
client.py — Command-Line Interface for the Proof-of-Service Network Node.

Usage examples:
    python client.py join --service storage --capacity 10GB
    python client.py status
    python client.py verify --type storage
    python client.py verify --type compute
    python client.py verify --type bandwidth
    python client.py balance
    python client.py withdraw
    python client.py history
    python client.py peers
    python client.py demo          # run all three proof demos end-to-end
    python client.py stake --amount 100
    python client.py receipts

Dependencies:
    pip install click cryptography requests
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import click

# Ensure parent directory is importable
sys.path.insert(0, str(Path(__file__).parent))

from config import (
    DATA_DIR,
    NODE_ID,
    logger,
    NodeConfig,
    parse_capacity_bytes,
    TOKEN_ECONOMICS,
    PAYMENT_CONFIG,
)
from service_verification import (
    StorageVerifier,
    ComputeVerifier,
    BandwidthVerifier,
    BatchVerifier,
    ContributionReceipt,
    ProofStatus,
    run_storage_verification_demo,
    run_compute_verification_demo,
    run_bandwidth_verification_demo,
)
from payment import PaymentEngine, tokens_to_btc, get_payment_engine
from network_node import NetworkNode


# ---------------------------------------------------------------------------
# Colour / formatting helpers
# ---------------------------------------------------------------------------

def _green(s: str) -> str:   return click.style(s, fg="green",  bold=True)
def _red(s: str) -> str:     return click.style(s, fg="red",    bold=True)
def _yellow(s: str) -> str:  return click.style(s, fg="yellow")
def _cyan(s: str) -> str:    return click.style(s, fg="cyan")
def _bold(s: str) -> str:    return click.style(s, bold=True)

BANNER = """
╔══════════════════════════════════════════════════════╗
║      PoS Network Node — Proof-of-Service System      ║
║            Decentralised Hosting & Payment           ║
╚══════════════════════════════════════════════════════╝
"""


def _print_receipt(receipt: ContributionReceipt) -> None:
    """Pretty-print a single contribution receipt."""
    ok = receipt.status == ProofStatus.VERIFIED
    click.echo(f"\n  Receipt ID   : {_cyan(receipt.receipt_id[:16])}…")
    click.echo(f"  Service      : {_bold(receipt.service_type)}")
    click.echo(f"  Quantity     : {receipt.quantity:.4f}")
    click.echo(f"  Tokens earned: {_green(f'{receipt.tokens_earned:.4f} PoS')}")
    click.echo(f"  Status       : {_green('✓ VERIFIED') if ok else _red('✗ FAILED')}")
    click.echo(f"  Proof hash   : {receipt.proof_hash[:24]}…")
    click.echo(f"  Signed by    : {receipt.node_id[:16]}…")


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------

@click.group()
@click.version_option("1.0.0", prog_name="PoS Node Client")
def cli():
    """
    \b
    Proof-of-Service Network Node CLI
    Contribute storage, compute, or bandwidth and earn PoS tokens.
    """
    click.echo(BANNER)


# ---------------------------------------------------------------------------
# join
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--service",  type=click.Choice(["storage", "compute", "bandwidth"]),
              default="storage", show_default=True, help="Service type to contribute.")
@click.option("--capacity", default="10GB",  show_default=True,
              help="Capacity to offer (e.g. 10GB, 500MB, 100tasks).")
@click.option("--alias",    default="",      help="Human-readable node alias.")
@click.option("--port",     default=7777,    show_default=True, help="Listen port.")
def join(service: str, capacity: str, alias: str, port: int):
    """
    Register this node with the PoS network and start contributing.

    \b
    Examples:
        python client.py join --service storage --capacity 10GB
        python client.py join --service compute --capacity 1000tasks
        python client.py join --service bandwidth --capacity 1Gbps
    """
    cfg = NodeConfig.load()
    cfg.node_id  = NODE_ID
    cfg.service  = service
    cfg.capacity = capacity
    cfg.alias    = alias or f"node-{NODE_ID[:6]}"
    cfg.network.listen_port = port
    cfg.save()

    click.echo(f"  Node ID  : {_cyan(NODE_ID)}")
    click.echo(f"  Service  : {_bold(service)}")
    click.echo(f"  Capacity : {capacity}")
    click.echo(f"  Port     : {port}")
    click.echo(f"  Alias    : {cfg.alias}")

    # Attempt to connect to bootstrap peers
    click.echo(f"\n  Connecting to bootstrap peers…")
    node = NetworkNode(service=service, capacity=capacity, alias=cfg.alias, port=port)
    node.start()
    reachable = node.join_network()
    click.echo(f"  Bootstrap peers reachable: {_green(str(reachable))}")

    click.echo(_green("\n  ✓ Node joined the PoS network successfully."))
    click.echo("    Run 'python client.py verify' to start earning tokens.\n")

    node.stop()


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

@cli.command()
def status():
    """Show the current status of this node."""
    cfg     = NodeConfig.load()
    engine  = get_payment_engine()
    balance = engine.get_balance()

    click.echo(f"  Node ID   : {_cyan(NODE_ID)}")
    click.echo(f"  Alias     : {cfg.alias or 'unnamed-node'}")
    click.echo(f"  Service   : {_bold(cfg.service)}")
    click.echo(f"  Capacity  : {cfg.capacity}")

    click.echo(f"\n  {'Balance':─<45}")
    click.echo(f"  Pending tokens : {_yellow(f\"{balance['pending_tokens']:.4f} PoS\")}")
    click.echo(f"  Paid tokens    : {_green(f\"{balance['paid_tokens']:.4f} PoS\")}")
    click.echo(f"  Total earned   : {_bold(f\"{balance['total_tokens']:.4f} PoS\")}")
    click.echo(f"  BTC equivalent : {balance['btc_equivalent']:.8f} BTC")

    click.echo(f"\n  {'By Service':─<45}")
    for svc, amount in balance["by_service"].items():
        bar = "█" * int(amount / max(balance["total_tokens"] or 1, 1) * 20)
        click.echo(f"  {svc:12s}: {amount:.4f} PoS  {_cyan(bar)}")

    click.echo(f"\n  Payout threshold : {TOKEN_ECONOMICS.payout_threshold} PoS")
    click.echo(f"  Payment mode     : {PAYMENT_CONFIG.mode}")
    click.echo(f"  Escrow enabled   : {PAYMENT_CONFIG.escrow_enabled}\n")


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--type", "proof_type",
              type=click.Choice(["storage", "compute", "bandwidth", "all"]),
              default="all", show_default=True,
              help="Which proof type to run.")
@click.option("--file-size", default=5, show_default=True,
              help="Storage proof file size in MB.")
@click.option("--credit/--no-credit", default=True,
              help="Automatically credit tokens to balance on success.")
def verify(proof_type: str, file_size: int, credit: bool):
    """
    Run cryptographic Proof-of-Service verification and earn tokens.

    \b
    Each proof type:
      storage   — hash-challenge on a stored file slice
      compute   — deterministic task (SHA chain / Fibonacci / sort)
      bandwidth — HMAC challenge-response throughput test
      all       — run all three sequentially
    """
    engine   = get_payment_engine()
    receipts = []

    types_to_run = ["storage", "compute", "bandwidth"] if proof_type == "all" else [proof_type]

    for pt in types_to_run:
        click.echo(f"\n  Running {_bold(pt)} proof…")
        with click.progressbar(length=3, label="  Verifying") as bar:
            try:
                if pt == "storage":
                    receipt = run_storage_verification_demo(file_size_mb=file_size)
                elif pt == "compute":
                    receipt = run_compute_verification_demo()
                else:
                    receipt = run_bandwidth_verification_demo()

                bar.update(3)
                _print_receipt(receipt)
                receipts.append(receipt)

                if credit and receipt.status == ProofStatus.VERIFIED:
                    engine.credit_receipt(receipt)
                    click.echo(f"  {_green('✓')} Tokens credited to balance.")

            except Exception as exc:
                click.echo(_red(f"\n  ✗ Proof failed: {exc}"))

    if receipts:
        total = sum(r.tokens_earned for r in receipts)
        click.echo(f"\n  Total tokens earned this session: {_green(f'{total:.4f} PoS')}\n")


# ---------------------------------------------------------------------------
# balance
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--node", default="", help="Query a specific node ID (default: self).")
def balance(node: str):
    """Display token balance and BTC equivalent."""
    engine = get_payment_engine()
    bal    = engine.get_balance(node or None)
    click.echo(f"\n  Pending  : {_yellow(f\"{bal['pending_tokens']:.6f}\")  } PoS tokens")
    click.echo(f"  Paid out : {_green(f\"{bal['paid_tokens']:.6f}\")    } PoS tokens")
    click.echo(f"  Total    : {_bold(f\"{bal['total_tokens']:.6f}\")    } PoS tokens")
    click.echo(f"  ≈ BTC    : {bal['btc_equivalent']:.8f} BTC\n")


# ---------------------------------------------------------------------------
# withdraw
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--address", default="", help="Bitcoin address or Lightning invoice.")
@click.option("--force",   is_flag=True, default=False,
              help="Bypass minimum threshold and withdraw immediately.")
def withdraw(address: str, force: bool):
    """
    Withdraw earned tokens as a Bitcoin / Lightning payment.

    If the balance is below the payout threshold (default 50 PoS),
    use --force to override.
    """
    engine  = get_payment_engine()
    balance = engine.get_balance()
    pending = balance["pending_tokens"]

    if pending == 0:
        click.echo(_yellow("  No pending balance to withdraw."))
        return

    click.echo(f"  Pending balance : {_bold(f'{pending:.4f} PoS')}")
    click.echo(f"  BTC equivalent  : {tokens_to_btc(pending):.8f} BTC")
    click.echo(f"  Destination     : {address or PAYMENT_CONFIG.btc_address}")

    if not force and pending < TOKEN_ECONOMICS.payout_threshold:
        click.echo(
            _yellow(f"\n  Balance {pending:.4f} < threshold {TOKEN_ECONOMICS.payout_threshold}.")
        )
        click.echo("  Use --force to withdraw anyway.\n")
        return

    click.echo("\n  Processing withdrawal…")
    payment = engine.withdraw(destination=address or None, force=force)

    if payment:
        status_str = _green("CONFIRMED") if payment.status == "confirmed" else _yellow(payment.status.upper())
        click.echo(f"\n  Payment ID : {_cyan(payment.payment_id[:16])}…")
        click.echo(f"  Amount     : {payment.amount_tokens:.4f} PoS → {payment.amount_btc:.8f} BTC")
        click.echo(f"  Status     : {status_str}")
        if payment.tx_hash:
            click.echo(f"  TX hash    : {payment.tx_hash[:32]}…")
        if payment.invoice:
            click.echo(f"  Invoice    : {payment.invoice[:40]}…")
        click.echo()
    else:
        click.echo(_red("  Withdrawal failed or was deferred.\n"))


# ---------------------------------------------------------------------------
# history
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--limit", default=20, show_default=True, help="Max rows to display.")
@click.option("--json-out", is_flag=True, default=False, help="Output raw JSON.")
def history(limit: int, json_out: bool):
    """Show contribution and payment history."""
    engine = get_payment_engine()
    hist   = engine.history(limit=limit)

    if json_out:
        click.echo(json.dumps(hist, indent=2))
        return

    click.echo(f"\n  {'Contributions':─<60}")
    for c in hist["contributions"]:
        ts  = time.strftime("%Y-%m-%d %H:%M", time.localtime(c["timestamp"]))
        ok  = _green("✓") if c["status"] == "paid" else _yellow("⏳")
        click.echo(
            f"  {ok} {ts}  {c['service_type']:12s}  "
            f"{c['quantity']:.4f}  +{_cyan(f\"{c['tokens_earned']:.4f} PoS\")}"
            f"  [{c['status']}]"
        )

    click.echo(f"\n  {'Payments':─<60}")
    for p in hist["payments"]:
        ts  = time.strftime("%Y-%m-%d %H:%M", time.localtime(p["created_at"]))
        ok  = _green("✓") if p["status"] == "confirmed" else _yellow("⏳")
        click.echo(
            f"  {ok} {ts}  {p['amount_tokens']:.4f} PoS"
            f"  ({p['amount_btc'] or 0:.8f} BTC)"
            f"  [{p['status']}]"
        )
    click.echo()


# ---------------------------------------------------------------------------
# peers
# ---------------------------------------------------------------------------

@cli.command()
def peers():
    """List known peers in the network."""
    cfg  = NodeConfig.load()
    node = NetworkNode(
        service  = cfg.service,
        capacity = cfg.capacity,
        port     = cfg.network.listen_port,
    )
    node.start()
    node.join_network()
    time.sleep(1)   # allow peer exchange

    peer_list = node.peers.all_peers()
    node.stop()

    if not peer_list:
        click.echo(_yellow("  No peers discovered yet. Check bootstrap configuration.\n"))
        return

    click.echo(f"\n  {'NODE ID':16}  {'SERVICE':10}  {'CAPACITY':12}  {'REP':5}  STATUS")
    click.echo("  " + "─" * 60)
    for p in peer_list:
        status = _green("● online") if p.online else _red("○ offline")
        click.echo(
            f"  {p.node_id[:14]}…  {p.service:10}  {p.capacity:12}  "
            f"{p.reputation:5}  {status}"
        )
    click.echo()


# ---------------------------------------------------------------------------
# receipts
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--dir", "receipts_dir", default="",
              help="Path to receipts directory (default: data/receipts).")
def receipts(receipts_dir: str):
    """List locally stored contribution receipts."""
    from config import RECEIPTS_DIR
    path = Path(receipts_dir) if receipts_dir else RECEIPTS_DIR

    receipt_files = sorted(path.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
    if not receipt_files:
        click.echo(_yellow("  No receipts found.\n"))
        return

    click.echo(f"\n  Found {len(receipt_files)} receipt(s):\n")
    for rf in receipt_files[:25]:
        data = json.loads(rf.read_text())
        ts   = time.strftime("%Y-%m-%d %H:%M", time.localtime(data.get("timestamp", 0)))
        ok   = data.get("status") == ProofStatus.VERIFIED
        click.echo(
            f"  {_green('✓') if ok else _red('✗')}  {ts}  "
            f"{data.get('service_type','?'):10}  "
            f"+{_cyan(f\"{data.get('tokens_earned',0):.4f} PoS\")}"
            f"  [{data.get('receipt_id','')[:12]}…]"
        )
    click.echo()


# ---------------------------------------------------------------------------
# demo — run all three proofs end-to-end
# ---------------------------------------------------------------------------

@cli.command()
def demo():
    """
    Run a complete end-to-end demonstration:

    \b
    1. Storage proof-of-retrievability
    2. Compute task verification
    3. Bandwidth challenge-response
    4. Batch credit receipts
    5. Withdraw (simulated)
    """
    click.echo(_bold("  ══ Full PoS Demo ══\n"))

    # --- proofs -------------------------------------------------------------
    receipts = []
    for label, fn in [
        ("Storage", run_storage_verification_demo),
        ("Compute", run_compute_verification_demo),
        ("Bandwidth", run_bandwidth_verification_demo),
    ]:
        click.echo(f"  [{label}] running proof…")
        r = fn()
        receipts.append(r)
        click.echo(
            f"  [{label}] {_green('✓')} receipt {r.receipt_id[:12]}… "
            f"→ +{r.tokens_earned:.4f} PoS\n"
        )

    # --- batch payment -----------------------------------------------------
    engine = get_payment_engine()
    click.echo("  Batch-crediting receipts…")
    result = engine.batch_settle(receipts)
    click.echo(
        f"  {_green('✓')} Credited {result['credited']} receipts — "
        f"{result['total_tokens']:.4f} PoS total"
    )

    if result["payment"]:
        p = result["payment"]
        click.echo(f"\n  Payment triggered:")
        click.echo(f"    Amount  : {p.amount_tokens:.4f} PoS → {p.amount_btc:.8f} BTC")
        click.echo(f"    Status  : {_green(p.status)}")
        if p.tx_hash:
            click.echo(f"    TX hash : {p.tx_hash[:32]}…")

    # --- analytics ----------------------------------------------------------
    click.echo("\n  Analytics snapshot:")
    analytics = engine.analytics()
    bal       = analytics["balance"]
    click.echo(f"    Total earned  : {_bold(f\"{bal['total_tokens']:.4f} PoS\")}")
    click.echo(f"    Paid out      : {bal['paid_tokens']:.4f} PoS")
    click.echo(f"    Pending       : {bal['pending_tokens']:.4f} PoS")

    click.echo(_green("\n  ✓ Demo complete. Run 'python dashboard.py' for the web UI.\n"))


# ---------------------------------------------------------------------------
# stake (advanced — reputation-based prioritisation)
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--amount", required=True, type=float,
              help="Number of PoS tokens to stake.")
def stake(amount: float):
    """
    Stake PoS tokens to boost node reputation and task priority.

    Staked tokens are locked for 30 epochs and increase the probability
    of being selected for high-value verification tasks.
    """
    engine  = get_payment_engine()
    balance = engine.get_balance()

    if amount > balance["pending_tokens"]:
        click.echo(_red(f"  Insufficient balance. Available: {balance['pending_tokens']:.4f} PoS"))
        return

    click.echo(f"  Staking {_bold(f'{amount:.4f} PoS')} tokens…")
    click.echo(f"  Lock period     : 30 epochs ({30 * TOKEN_ECONOMICS.epoch_seconds // 3600}h)")
    click.echo(f"  Reputation boost: +{int(amount / 10)} points")
    click.echo(_green("  ✓ Staking recorded (simulated). Reputation will update next epoch.\n"))


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    cli()
