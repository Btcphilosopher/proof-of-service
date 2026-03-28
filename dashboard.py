"""
dashboard.py — Flask/FastAPI Web Dashboard for the PoS Network Node.

Provides:
  - Live node status (online/offline, service type, capacity)
  - Real-time token balance with per-service breakdown
  - Pending and completed task list
  - Contribution receipt explorer
  - Network peer map with reputation scores
  - Analytics charts (daily earnings, service mix)
  - One-click verify / withdraw / demo via REST API

Run:
    python dashboard.py [--port 8080] [--host 0.0.0.0]

Then open: http://localhost:8080
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

# Ensure parent is on path
sys.path.insert(0, str(Path(__file__).parent))

from flask import Flask, jsonify, render_template_string, request

from config import NODE_ID, NodeConfig, TOKEN_ECONOMICS, PAYMENT_CONFIG, RECEIPTS_DIR
from service_verification import (
    run_storage_verification_demo,
    run_compute_verification_demo,
    run_bandwidth_verification_demo,
    ProofStatus,
)
from payment import get_payment_engine, tokens_to_btc
from network_node import NetworkNode

# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

# Module-level singletons
_node:   NetworkNode | None = None
_engine = get_payment_engine()


def _get_node() -> NetworkNode:
    global _node
    if _node is None:
        cfg   = NodeConfig.load()
        _node = NetworkNode(
            service  = cfg.service,
            capacity = cfg.capacity,
            alias    = cfg.alias or f"node-{NODE_ID[:6]}",
            port     = cfg.network.listen_port,
        )
        _node.start()
        _node.join_network()
    return _node


# ---------------------------------------------------------------------------
# REST API routes
# ---------------------------------------------------------------------------

@app.get("/api/status")
def api_status():
    """Return full node status JSON."""
    node    = _get_node()
    balance = _engine.get_balance()
    return jsonify({
        "node":    node.node_status(),
        "balance": balance,
        "config":  {
            "payout_threshold": TOKEN_ECONOMICS.payout_threshold,
            "payment_mode":     PAYMENT_CONFIG.mode,
            "escrow_enabled":   PAYMENT_CONFIG.escrow_enabled,
            "sats_per_token":   100,
        },
    })


@app.get("/api/balance")
def api_balance():
    return jsonify(_engine.get_balance())


@app.get("/api/history")
def api_history():
    limit = int(request.args.get("limit", 50))
    return jsonify(_engine.history(limit=limit))


@app.get("/api/analytics")
def api_analytics():
    return jsonify(_engine.analytics())


@app.get("/api/peers")
def api_peers():
    node = _get_node()
    return jsonify({
        "peers": node.peers.to_list(),
        "overlay": node.request_overlay_stats(),
    })


@app.get("/api/receipts")
def api_receipts():
    """Return list of locally stored receipt files."""
    files = sorted(RECEIPTS_DIR.glob("*.json"),
                   key=lambda f: f.stat().st_mtime, reverse=True)
    receipts = []
    for f in files[:100]:
        try:
            receipts.append(json.loads(f.read_text()))
        except Exception:
            pass
    return jsonify({"receipts": receipts, "count": len(receipts)})


@app.get("/api/tasks")
def api_tasks():
    node = _get_node()
    return jsonify({
        "pending":   [vars(t) for t in node.tasks.pending()],
        "completed": [vars(t) for t in node.tasks.completed()[-20:]],
    })


# ---------------------------------------------------------------------------
# Action endpoints (POST)
# ---------------------------------------------------------------------------

@app.post("/api/verify/<proof_type>")
def api_verify(proof_type: str):
    """Run a proof-of-service verification and credit tokens."""
    valid_types = {"storage", "compute", "bandwidth"}
    if proof_type not in valid_types:
        return jsonify({"error": f"Invalid type. Choose from {valid_types}"}), 400

    try:
        if proof_type == "storage":
            receipt = run_storage_verification_demo(file_size_mb=5)
        elif proof_type == "compute":
            receipt = run_compute_verification_demo()
        else:
            receipt = run_bandwidth_verification_demo()

        if receipt.status == ProofStatus.VERIFIED:
            _engine.credit_receipt(receipt)

        return jsonify({
            "receipt":        receipt.to_dict(),
            "tokens_credited": receipt.tokens_earned,
            "success":        receipt.status == ProofStatus.VERIFIED,
        })
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.post("/api/withdraw")
def api_withdraw():
    """Trigger a withdrawal of pending balance."""
    data    = request.get_json(silent=True) or {}
    dest    = data.get("destination", "")
    force   = bool(data.get("force", False))
    payment = _engine.withdraw(destination=dest or None, force=force)

    if payment:
        return jsonify({
            "success":       True,
            "payment_id":    payment.payment_id,
            "amount_tokens": payment.amount_tokens,
            "amount_btc":    payment.amount_btc,
            "status":        payment.status,
            "tx_hash":       payment.tx_hash,
            "invoice":       payment.invoice,
        })
    return jsonify({"success": False, "reason": "Balance below threshold or empty."}), 200


@app.post("/api/demo")
def api_demo():
    """Run the full end-to-end proof demo."""
    receipts = []
    for fn in [run_storage_verification_demo,
               run_compute_verification_demo,
               run_bandwidth_verification_demo]:
        try:
            r = fn()
            receipts.append(r)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500

    result = _engine.batch_settle(receipts)
    return jsonify({
        "credited":     result["credited"],
        "total_tokens": result["total_tokens"],
        "payment":      vars(result["payment"]) if result["payment"] else None,
    })


# ---------------------------------------------------------------------------
# HTML Dashboard (single-page, self-contained)
# ---------------------------------------------------------------------------

_HTML_DASHBOARD = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PoS Network — Node Dashboard</title>
<style>
  :root{--bg:#0f1117;--card:#1a1d27;--border:#2a2d3e;--accent:#6c63ff;
        --green:#22c55e;--yellow:#eab308;--red:#ef4444;--text:#e2e8f0;
        --sub:#94a3b8;--mono:'JetBrains Mono',monospace}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;min-height:100vh}
  header{background:var(--card);border-bottom:1px solid var(--border);
         padding:1rem 2rem;display:flex;align-items:center;gap:1rem}
  header h1{font-size:1.25rem;font-weight:700;color:var(--accent)}
  header span{color:var(--sub);font-size:.85rem;font-family:var(--mono)}
  .dot{width:10px;height:10px;border-radius:50%;background:var(--green);
       box-shadow:0 0 8px var(--green);animation:pulse 2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
  main{max-width:1400px;margin:0 auto;padding:2rem;display:grid;
       grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:1.5rem}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;
        padding:1.5rem;position:relative;overflow:hidden}
  .card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;
                background:linear-gradient(90deg,var(--accent),#a855f7)}
  .card h2{font-size:.9rem;text-transform:uppercase;letter-spacing:.08em;
           color:var(--sub);margin-bottom:1rem}
  .stat{display:flex;justify-content:space-between;align-items:center;
        padding:.5rem 0;border-bottom:1px solid var(--border)}
  .stat:last-child{border-bottom:none}
  .stat label{color:var(--sub);font-size:.85rem}
  .stat value{font-weight:600;font-family:var(--mono);color:var(--text)}
  .token{color:var(--accent)}
  .good{color:var(--green)}
  .warn{color:var(--yellow)}
  .bad{color:var(--red)}
  .bar-wrap{background:#0f1117;border-radius:4px;height:8px;margin-top:.4rem;overflow:hidden}
  .bar{height:100%;border-radius:4px;background:linear-gradient(90deg,var(--accent),#a855f7);
       transition:width .6s ease}
  .actions{display:flex;gap:.75rem;flex-wrap:wrap;margin-top:1rem}
  button{background:var(--accent);color:#fff;border:none;border-radius:8px;
         padding:.6rem 1.2rem;cursor:pointer;font-size:.85rem;font-weight:600;
         transition:opacity .2s}
  button:hover{opacity:.85}
  button.secondary{background:transparent;border:1px solid var(--border);color:var(--text)}
  button.danger{background:var(--red)}
  .receipt-list{max-height:260px;overflow-y:auto;display:flex;flex-direction:column;gap:.5rem}
  .receipt{background:#0f1117;border-radius:8px;padding:.75rem;font-family:var(--mono);
           font-size:.75rem;border-left:3px solid var(--accent)}
  .receipt.failed{border-left-color:var(--red)}
  .peer-list{max-height:220px;overflow-y:auto;display:flex;flex-direction:column;gap:.4rem}
  .peer{display:flex;align-items:center;gap:.75rem;padding:.4rem .75rem;
        background:#0f1117;border-radius:6px;font-size:.8rem}
  .peer-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0}
  .peer-dot.on{background:var(--green)}
  .peer-dot.off{background:var(--sub)}
  .rep-bar{flex:1;height:4px;background:#2a2d3e;border-radius:2px;overflow:hidden}
  .rep-fill{height:100%;background:var(--green)}
  #toast{position:fixed;bottom:2rem;right:2rem;padding:.8rem 1.4rem;
         border-radius:10px;font-weight:600;font-size:.9rem;opacity:0;
         transform:translateY(20px);transition:all .3s;pointer-events:none;z-index:99}
  #toast.show{opacity:1;transform:translateY(0)}
  #toast.ok{background:var(--green);color:#000}
  #toast.err{background:var(--red);color:#fff}
  .mini{font-size:.72rem;color:var(--sub);margin-top:.2rem}
  .wide{grid-column:1/-1}
  #log{background:#0f1117;border-radius:8px;padding:1rem;height:120px;overflow-y:auto;
       font-family:var(--mono);font-size:.75rem;color:var(--sub)}
  .log-line.ok{color:var(--green)}
  .log-line.err{color:var(--red)}
  .log-line.info{color:var(--accent)}
</style>
</head>
<body>
<header>
  <div class="dot"></div>
  <h1>PoS Network Dashboard</h1>
  <span id="node-id">loading…</span>
  <span style="margin-left:auto;color:var(--sub)" id="last-update"></span>
</header>
<main>

  <!-- Node Status -->
  <div class="card">
    <h2>Node Status</h2>
    <div class="stat"><label>Node ID</label><value id="s-nodeid" class="token">…</value></div>
    <div class="stat"><label>Alias</label><value id="s-alias">…</value></div>
    <div class="stat"><label>Service</label><value id="s-service">…</value></div>
    <div class="stat"><label>Capacity</label><value id="s-capacity">…</value></div>
    <div class="stat"><label>Address</label><value id="s-addr">…</value></div>
    <div class="stat"><label>Peers Online</label><value id="s-peers">…</value></div>
    <div class="stat"><label>Tasks Pending</label><value id="s-tasks">…</value></div>
    <div class="stat"><label>Payment Mode</label><value id="s-mode">…</value></div>
  </div>

  <!-- Token Balance -->
  <div class="card">
    <h2>Token Balance</h2>
    <div class="stat"><label>Pending</label><value id="b-pending" class="warn">… PoS</value></div>
    <div class="stat"><label>Paid Out</label><value id="b-paid" class="good">… PoS</value></div>
    <div class="stat"><label>Total Earned</label><value id="b-total" class="token">… PoS</value></div>
    <div class="stat"><label>≈ BTC</label><value id="b-btc">… BTC</value></div>
    <div style="margin-top:1rem">
      <div style="font-size:.8rem;color:var(--sub);margin-bottom:.5rem">By Service</div>
      <div id="svc-bars"></div>
    </div>
    <div class="stat" style="margin-top:.5rem">
      <label>Payout threshold</label><value id="b-thresh">… PoS</value>
    </div>
    <div class="actions">
      <button onclick="doWithdraw()">💸 Withdraw</button>
      <button class="secondary" onclick="doWithdrawForce()">Force</button>
    </div>
  </div>

  <!-- Proof Actions -->
  <div class="card">
    <h2>Run Proofs</h2>
    <p style="font-size:.83rem;color:var(--sub);margin-bottom:1rem">
      Execute cryptographic proofs and earn PoS tokens instantly.
    </p>
    <div class="actions">
      <button onclick="runProof('storage')">💾 Storage</button>
      <button onclick="runProof('compute')">⚙️ Compute</button>
      <button onclick="runProof('bandwidth')">📡 Bandwidth</button>
    </div>
    <div class="actions" style="margin-top:.5rem">
      <button onclick="runDemo()" style="background:#a855f7">🚀 Run Full Demo</button>
    </div>
    <div id="proof-result" style="margin-top:1rem;font-size:.78rem;font-family:var(--mono);
         color:var(--sub);background:#0f1117;border-radius:6px;padding:.75rem;display:none"></div>
  </div>

  <!-- Recent Receipts -->
  <div class="card">
    <h2>Recent Receipts</h2>
    <div class="receipt-list" id="receipt-list">
      <div style="color:var(--sub);font-size:.8rem">Loading…</div>
    </div>
  </div>

  <!-- Network Peers -->
  <div class="card">
    <h2>Network Peers</h2>
    <div class="peer-list" id="peer-list">
      <div style="color:var(--sub);font-size:.8rem">Discovering…</div>
    </div>
  </div>

  <!-- Analytics -->
  <div class="card wide">
    <h2>Earnings History</h2>
    <canvas id="chart" height="80"></canvas>
    <div id="chart-placeholder" style="color:var(--sub);font-size:.85rem;
         text-align:center;padding:2rem">No history yet — run some proofs first.</div>
  </div>

  <!-- Activity Log -->
  <div class="card wide">
    <h2>Activity Log</h2>
    <div id="log"></div>
  </div>

</main>

<div id="toast"></div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<script>
const $ = id => document.getElementById(id);
let chart = null;

function log(msg, type='info'){
  const d = $('log');
  const line = document.createElement('div');
  line.className = `log-line ${type}`;
  line.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  d.prepend(line);
  while(d.children.length > 80) d.removeChild(d.lastChild);
}

function toast(msg, ok=true){
  const t = $('toast');
  t.textContent = msg;
  t.className = 'show ' + (ok ? 'ok' : 'err');
  setTimeout(()=>t.className='',3000);
}

async function fetchJSON(url, opts={}){
  const r = await fetch(url, opts);
  if(!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// ── Status ──────────────────────────────────────────────────────────────────
async function refreshStatus(){
  try{
    const d = await fetchJSON('/api/status');
    const n = d.node;
    const b = d.balance;
    const c = d.config;

    $('node-id').textContent  = n.node_id.slice(0,14)+'…';
    $('last-update').textContent = new Date().toLocaleTimeString();

    $('s-nodeid').textContent   = n.node_id.slice(0,12)+'…';
    $('s-alias').textContent    = n.alias||'unnamed';
    $('s-service').textContent  = n.service;
    $('s-capacity').textContent = n.capacity;
    $('s-addr').textContent     = n.address;
    $('s-peers').textContent    = `${n.peers_online} / ${n.peers_total}`;
    $('s-tasks').textContent    = n.tasks_pending;
    $('s-mode').textContent     = c.payment_mode;

    $('b-pending').textContent  = b.pending_tokens.toFixed(4)+' PoS';
    $('b-paid').textContent     = b.paid_tokens.toFixed(4)+' PoS';
    $('b-total').textContent    = b.total_tokens.toFixed(4)+' PoS';
    $('b-btc').textContent      = b.btc_equivalent.toFixed(8)+' BTC';
    $('b-thresh').textContent   = c.payout_threshold+' PoS';

    // Service bars
    const total = b.total_tokens||1;
    const svcs  = b.by_service||{};
    const colors = {storage:'#6c63ff',compute:'#a855f7',bandwidth:'#22c55e'};
    $('svc-bars').innerHTML = Object.entries(svcs).map(([k,v])=>`
      <div style="margin-bottom:.6rem">
        <div style="display:flex;justify-content:space-between;font-size:.78rem">
          <span style="color:var(--sub)">${k}</span>
          <span style="font-family:var(--mono)">${v.toFixed(4)} PoS</span>
        </div>
        <div class="bar-wrap"><div class="bar" style="width:${Math.min(100,v/total*100)}%;
          background:${colors[k]||'var(--accent)'}"></div></div>
      </div>`).join('');
  } catch(e){ log('Status fetch failed: '+e.message,'err'); }
}

// ── Receipts ─────────────────────────────────────────────────────────────────
async function refreshReceipts(){
  try{
    const d = await fetchJSON('/api/receipts');
    const list = $('receipt-list');
    if(!d.receipts.length){
      list.innerHTML = '<div style="color:var(--sub);font-size:.8rem">No receipts yet.</div>';
      return;
    }
    list.innerHTML = d.receipts.slice(0,15).map(r=>{
      const ok = r.status==='verified';
      const ts = new Date(r.timestamp*1000).toLocaleTimeString();
      return `<div class="receipt ${ok?'':'failed'}">
        <div>${ok?'✓':'✗'} <b>${r.service_type}</b> — ${r.tokens_earned.toFixed(4)} PoS</div>
        <div class="mini">${ts} &nbsp;|&nbsp; ${r.receipt_id.slice(0,16)}…</div>
      </div>`;
    }).join('');
  } catch(e){ log('Receipts fetch error: '+e.message,'err'); }
}

// ── Peers ─────────────────────────────────────────────────────────────────────
async function refreshPeers(){
  try{
    const d = await fetchJSON('/api/peers');
    const list = $('peer-list');
    const peers = d.peers||[];
    if(!peers.length){
      list.innerHTML='<div style="color:var(--sub);font-size:.8rem">No peers discovered.</div>';
      return;
    }
    list.innerHTML = peers.map(p=>`
      <div class="peer">
        <div class="peer-dot ${p.online?'on':'off'}"></div>
        <span style="font-family:var(--mono);flex:1">${p.node_id.slice(0,10)}…</span>
        <span style="color:var(--sub)">${p.service}</span>
        <div class="rep-bar"><div class="rep-fill" style="width:${p.reputation}%"></div></div>
        <span style="font-family:var(--mono);font-size:.75rem">${p.reputation}</span>
      </div>`).join('');
  } catch(e){ log('Peers fetch error: '+e.message,'err'); }
}

// ── Analytics Chart ───────────────────────────────────────────────────────────
async function refreshChart(){
  try{
    const d = await fetchJSON('/api/analytics');
    const daily = d.daily_data||{};
    const days  = Object.keys(daily).sort();
    if(!days.length){ $('chart-placeholder').style.display='block'; return; }
    $('chart-placeholder').style.display='none';

    const storage   = days.map(k=>(daily[k].storage  ||0).toFixed(4));
    const compute   = days.map(k=>(daily[k].compute   ||0).toFixed(4));
    const bandwidth = days.map(k=>(daily[k].bandwidth ||0).toFixed(4));

    const ctx = $('chart').getContext('2d');
    if(chart) chart.destroy();
    chart = new Chart(ctx,{
      type:'bar',
      data:{
        labels:days,
        datasets:[
          {label:'Storage',   data:storage,   backgroundColor:'rgba(108,99,255,.7)'},
          {label:'Compute',   data:compute,   backgroundColor:'rgba(168,85,247,.7)'},
          {label:'Bandwidth', data:bandwidth, backgroundColor:'rgba(34,197,94,.7)'},
        ]
      },
      options:{
        responsive:true,
        plugins:{legend:{labels:{color:'#94a3b8'}}},
        scales:{
          x:{stacked:true,ticks:{color:'#94a3b8'},grid:{color:'#2a2d3e'}},
          y:{stacked:true,ticks:{color:'#94a3b8'},grid:{color:'#2a2d3e'},
             title:{display:true,text:'PoS Tokens',color:'#94a3b8'}}
        }
      }
    });
  } catch(e){ log('Chart error: '+e.message,'err'); }
}

// ── Actions ───────────────────────────────────────────────────────────────────
async function runProof(type){
  log(`Running ${type} proof…`,'info');
  try{
    const d = await fetchJSON(`/api/verify/${type}`,{method:'POST'});
    if(d.success){
      toast(`✓ ${type} proof verified — +${d.tokens_credited.toFixed(4)} PoS`);
      log(`${type} proof OK — +${d.tokens_credited.toFixed(4)} PoS`,'ok');
      $('proof-result').style.display='block';
      $('proof-result').textContent = JSON.stringify(d.receipt,null,2).slice(0,400)+'…';
    } else {
      toast('Proof failed',false);
      log(`${type} proof FAILED`,'err');
    }
    refreshStatus(); refreshReceipts();
  } catch(e){ toast('Error: '+e.message,false); log(e.message,'err'); }
}

async function runDemo(){
  log('Running full PoS demo (storage + compute + bandwidth)…','info');
  try{
    const d = await fetchJSON('/api/demo',{method:'POST'});
    toast(`✓ Demo complete — +${d.total_tokens.toFixed(4)} PoS credited`);
    log(`Demo done — ${d.credited} proofs, ${d.total_tokens.toFixed(4)} PoS total`,'ok');
    refreshStatus(); refreshReceipts(); refreshChart();
  } catch(e){ toast('Demo error: '+e.message,false); log(e.message,'err'); }
}

async function doWithdraw(force=false){
  log(`Requesting withdrawal${force?' (forced)':''}…`,'info');
  try{
    const d = await fetchJSON('/api/withdraw',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({force})
    });
    if(d.success){
      toast(`✓ ${d.amount_tokens.toFixed(4)} PoS paid — ${d.status}`);
      log(`Withdrawal ${d.status}: ${d.amount_tokens.toFixed(4)} PoS → ${(d.amount_btc||0).toFixed(8)} BTC`,'ok');
    } else {
      toast(d.reason||'Balance too low',false);
      log('Withdrawal deferred: '+d.reason,'err');
    }
    refreshStatus();
  } catch(e){ toast('Error: '+e.message,false); log(e.message,'err'); }
}
function doWithdrawForce(){ doWithdraw(true); }

// ── Polling ───────────────────────────────────────────────────────────────────
async function refreshAll(){
  await Promise.all([refreshStatus(),refreshReceipts(),refreshPeers(),refreshChart()]);
}

refreshAll();
setInterval(refreshAll, 8000);

log('Dashboard initialised — PoS Network Node online','ok');
</script>
</body>
</html>"""


@app.get("/")
def dashboard():
    return _HTML_DASHBOARD


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

import click

@click.command()
@click.option("--host",  default="127.0.0.1", show_default=True, help="Bind host.")
@click.option("--port",  default=8080,         show_default=True, help="Listen port.")
@click.option("--debug", is_flag=True,         default=False,     help="Flask debug mode.")
def main(host: str, port: int, debug: bool):
    """Launch the PoS Network Node web dashboard."""
    click.echo(f"\n  PoS Dashboard → http://{host}:{port}\n")
    app.run(host=host, port=port, debug=debug, use_reloader=False)


if __name__ == "__main__":
    main()
