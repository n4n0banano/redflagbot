#!/usr/bin/env python3
"""
redflag - a first-pass red-flag scanner for EVM smart contracts.

Point it at a verified contract address (or a local .sol file) and it surfaces
risky patterns worth a human's attention: selfdestruct, delegatecall, owner-only
mint, adjustable taxes, blacklists, pausable transfers, trading toggles,
upgradeable logic, and more. Each flag comes with a one-line "why it matters".

This is TRIAGE, not a verdict. It tells you WHERE to look, not whether a
contract is safe or malicious. A human still does the real analysis.

Usage:
    python3 redflag.py 0xCONTRACT --chain ethereum
    python3 redflag.py --file Token.sol
    python3 redflag.py 0xCONTRACT --json

Needs a free Etherscan API key for address mode (works across chains on the v2 API):
    export ETHERSCAN_API_KEY=yourkey
"""

import argparse
import json
import os
import re
import sys

ETHERSCAN_V2 = "https://api.etherscan.io/v2/api"

CHAINS = {
    "ethereum": 1, "eth": 1, "mainnet": 1,
    "bsc": 56, "bnb": 56,
    "base": 8453,
    "arbitrum": 42161, "arb": 42161,
    "polygon": 137, "matic": 137,
    "optimism": 10, "op": 10,
    "avalanche": 43114, "avax": 43114,
    "fantom": 250, "ftm": 250,
}

# severity ranking (lower = more severe, sorts first)
SEV_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

ANSI = {
    "HIGH": "\033[1;31m",    # bold red
    "MEDIUM": "\033[1;33m",  # bold yellow
    "LOW": "\033[1;36m",     # bold cyan
    "INFO": "\033[0;90m",    # grey
    "head": "\033[1;37m",    # bold white
    "dim": "\033[0;90m",
    "reset": "\033[0m",
}

# (id, severity, title, why, regex, flags)
PATTERNS = [
    ("selfdestruct", "HIGH", "selfdestruct present",
     "Contract can be destroyed, which can lock or remove funds and logic.",
     r"\bselfdestruct\s*\(|\bsuicide\s*\(", 0),
    ("delegatecall", "HIGH", "delegatecall present",
     "Runs external code in this contract's storage context; a core ingredient in many proxy and takeover exploits.",
     r"\.delegatecall\s*\(", 0),
    ("blacklist", "HIGH", "blacklist / freeze controls",
     "Owner can block specific wallets from transferring. Classic centralization and honeypot vector.",
     r"\b(blacklist|blocklist|_isBlacklisted|isBlacklisted|setBlacklist|_isBlocked|isBanned|_banned)\b", re.I),
    ("fee_setter", "HIGH", "adjustable fees / taxes",
     "Owner can change transfer tax, sometimes up to 100%, which can trap sellers (honeypot).",
     r"\b(setFee|setFees|setTax|setTaxes|_taxFee|_sellTax|_buyTax|setSellTax|setBuyTax|updateFees?)\b", re.I),
    ("tx_origin", "MEDIUM", "tx.origin used",
     "Using tx.origin for authorization is phishing-prone and can be bypassed.",
     r"\btx\.origin\b", 0),
    ("low_level_call", "MEDIUM", "low-level call with value",
     "Low-level calls can move value to arbitrary targets; verify access control.",
     r"\.call\s*\{\s*value\s*:", 0),
    ("upgradeable", "MEDIUM", "upgradeable / proxy pattern",
     "Logic can be swapped after deployment; today's code is not necessarily tomorrow's.",
     r"\b(upgradeTo|_upgradeTo|UUPSUpgradeable|TransparentUpgradeableProxy|setImplementation)\b", 0),
    ("mint", "MEDIUM", "mint function present",
     "Supply can be increased. Check who is allowed to call it and whether it is capped.",
     r"function\s+mint\s*\(", 0),
    ("trading_toggle", "MEDIUM", "trading limits / toggle",
     "Owner can cap or disable trades, a common way to lock holders out of selling.",
     r"\b(maxTxAmount|_maxTxAmount|setMaxTx|maxWallet|setMaxWallet|tradingEnabled|enableTrading|setTrading|cooldownEnabled)\b", re.I),
    ("pausable", "MEDIUM", "pausable transfers",
     "Owner can halt all transfers.",
     r"\bwhenNotPaused\b|\b_pause\s*\(|function\s+pause\s*\(|\bPausable\b", 0),
    ("assembly", "LOW", "inline assembly",
     "Inline assembly bypasses Solidity safety checks; warrants closer review.",
     r"\bassembly\s*\{", 0),
    ("unchecked", "LOW", "unchecked arithmetic block",
     "Arithmetic inside unchecked blocks can overflow or underflow.",
     r"\bunchecked\s*\{", 0),
    ("ownership", "LOW", "privileged owner role",
     "A privileged owner exists; verify if ownership is renounced or behind a multisig/timelock.",
     r"\bonlyOwner\b|\btransferOwnership\b|\bOwnable\b", 0),
    ("hardcoded_address", "INFO", "hardcoded address(es)",
     "Hardcoded addresses (fee receivers, routers, etc.) are worth verifying.",
     r"0x[a-fA-F0-9]{40}", 0),
]

# ABI function-name fragments that usually mean a privileged action exists.
ABI_DANGER = [
    ("blacklist", "HIGH"), ("setfee", "HIGH"), ("settax", "HIGH"),
    ("mint", "MEDIUM"), ("burnfrom", "MEDIUM"), ("setmaxtx", "MEDIUM"),
    ("setmaxwallet", "MEDIUM"), ("pause", "MEDIUM"), ("unpause", "MEDIUM"),
    ("enabletrading", "MEDIUM"), ("settrading", "MEDIUM"), ("setrouter", "MEDIUM"),
    ("setpair", "MEDIUM"), ("withdraw", "MEDIUM"), ("rescue", "MEDIUM"),
    ("sweep", "MEDIUM"), ("upgradeto", "MEDIUM"), ("setimplementation", "MEDIUM"),
    ("setowner", "LOW"),
]


def color(text, key, enabled):
    if not enabled:
        return text
    return f"{ANSI.get(key, '')}{text}{ANSI['reset']}"


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def scan_source(text):
    findings = []
    for pid, sev, title, why, rx, flags in PATTERNS:
        matches = list(re.finditer(rx, text, flags))
        if not matches:
            continue
        lines = sorted({line_of(text, m.start()) for m in matches})
        findings.append({
            "id": pid, "severity": sev, "title": title, "why": why,
            "count": len(matches), "lines": lines[:3],
        })
    return findings


def scan_abi(abi):
    findings = []
    try:
        items = json.loads(abi) if isinstance(abi, str) else abi
    except Exception:
        return findings
    if not isinstance(items, list):
        return findings
    seen = set()
    for entry in items:
        if not isinstance(entry, dict) or entry.get("type") != "function":
            continue
        name = (entry.get("name") or "").lower()
        if not name or name in seen:
            continue
        for frag, sev in ABI_DANGER:
            if frag in name:
                seen.add(name)
                findings.append({
                    "id": "abi:" + name, "severity": sev,
                    "title": f"privileged function: {entry.get('name')}()",
                    "why": "Exposed in the ABI as a state-changing function; confirm who can call it.",
                    "count": 1, "lines": [],
                })
                break
    return findings


def extract_sources(item):
    """Return (combined_source_text, [filenames]). Empty text => unverified."""
    sc = (item.get("SourceCode") or "").strip()
    if not sc:
        return "", []
    if sc.startswith("{"):
        txt = sc
        if txt.startswith("{{") and txt.endswith("}}"):
            txt = txt[1:-1]
        try:
            obj = json.loads(txt)
            sources = {}
            if isinstance(obj, dict) and isinstance(obj.get("sources"), dict):
                for fn, v in obj["sources"].items():
                    sources[fn] = v.get("content", "") if isinstance(v, dict) else str(v)
            elif isinstance(obj, dict):
                for fn, v in obj.items():
                    if isinstance(v, dict) and "content" in v:
                        sources[fn] = v["content"]
            if sources:
                combined = "\n".join(f"// FILE: {fn}\n{c}" for fn, c in sources.items())
                return combined, list(sources.keys())
        except Exception:
            pass
    return sc, ["(flat)"]


def fetch_source(address, chainid, api_key):
    import requests
    params = {
        "chainid": chainid, "module": "contract", "action": "getsourcecode",
        "address": address, "apikey": api_key,
    }
    r = requests.get(ETHERSCAN_V2, params=params, timeout=30)
    r.raise_for_status()
    data = r.json()
    if data.get("status") == "0" and not data.get("result"):
        raise RuntimeError(data.get("result") or data.get("message") or "API error")
    result = data.get("result")
    if isinstance(result, list) and result:
        return result[0]
    raise RuntimeError("Unexpected API response")


def render_report(meta, findings, use_color):
    out = []
    bar = "=" * 64
    rule = "-" * 64
    out.append(color(bar, "head", use_color))
    out.append(color(" redflag  ", "head", use_color) + color("first-pass contract red-flag scan", "dim", use_color))
    out.append(color(bar, "head", use_color))
    out.append(f" Target   : {meta['target']}")
    if meta.get("chain"):
        out.append(f" Chain    : {meta['chain']} (chainid {meta['chainid']})")
    if meta.get("name"):
        out.append(f" Name     : {meta['name']}")
    if meta.get("verified") is not None:
        v = "yes" if meta["verified"] else "NO"
        comp = f" ({meta['compiler']})" if meta.get("compiler") else ""
        out.append(f" Verified : {v}{comp}")
    out.append(rule)

    if not findings:
        out.append(color(" No red-flag patterns matched.", "LOW", use_color))
        out.append(color(" (Absence of flags is not a safety guarantee.)", "dim", use_color))
        out.append(color(bar, "head", use_color))
        return "\n".join(out)

    findings = sorted(findings, key=lambda f: (SEV_RANK[f["severity"]], f["title"]))
    for f in findings:
        loc = ""
        if f["lines"]:
            shown = ", ".join(f"line {n}" for n in f["lines"])
            more = f" +{f['count'] - len(f['lines'])} more" if f["count"] > len(f["lines"]) else ""
            loc = color(f"   ({shown}{more})", "dim", use_color)
        elif f["count"] > 1:
            loc = color(f"   (x{f['count']})", "dim", use_color)
        tag = color(f" {f['severity']:<6}", f["severity"], use_color)
        out.append(f"{tag} {f['title']}{loc}")
        out.append(color(f"        {f['why']}", "dim", use_color))

    counts = {s: 0 for s in SEV_RANK}
    for f in findings:
        counts[f["severity"]] += 1
    out.append(rule)
    summary = "  ".join(
        color(f"{counts[s]} {s}", s, use_color) for s in ("HIGH", "MEDIUM", "LOW", "INFO") if counts[s]
    )
    out.append(" Summary : " + (summary or "none"))
    out.append(color(" Note    : red flags are leads for manual review, not verdicts.", "dim", use_color))
    out.append(color(bar, "head", use_color))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(
        description="First-pass red-flag scanner for EVM smart contracts (triage, not a verdict)."
    )
    ap.add_argument("address", nargs="?", help="contract address (address mode)")
    ap.add_argument("--file", help="scan a local .sol file instead of an on-chain address")
    ap.add_argument("--chain", default="ethereum", help="chain name (default: ethereum)")
    ap.add_argument("--api-key", default=os.environ.get("ETHERSCAN_API_KEY"),
                    help="Etherscan API key (or set ETHERSCAN_API_KEY)")
    ap.add_argument("--json", action="store_true", help="output JSON")
    ap.add_argument("--no-color", action="store_true", help="disable colored output")
    args = ap.parse_args()

    use_color = (not args.no_color) and sys.stdout.isatty()

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
        except OSError as e:
            print(f"error: cannot read {args.file}: {e}", file=sys.stderr)
            return 2
        findings = scan_source(src)
        meta = {"target": args.file, "name": None, "verified": None}
    else:
        if not args.address:
            ap.error("provide a contract address or --file")
        if not args.api_key:
            print("error: address mode needs an Etherscan API key. "
                  "Get a free one at etherscan.io and set ETHERSCAN_API_KEY.", file=sys.stderr)
            return 2
        chain = args.chain.lower()
        if chain not in CHAINS:
            print(f"error: unknown chain '{args.chain}'. Known: {', '.join(sorted(set(CHAINS)))}", file=sys.stderr)
            return 2
        chainid = CHAINS[chain]
        try:
            item = fetch_source(args.address, chainid, args.api_key)
        except Exception as e:
            print(f"error: fetch failed: {e}", file=sys.stderr)
            return 1
        src, _files = extract_sources(item)
        meta = {
            "target": args.address, "chain": chain, "chainid": chainid,
            "name": item.get("ContractName") or None,
            "compiler": item.get("CompilerVersion") or None,
            "verified": bool(src),
        }
        if not src:
            findings = [{
                "id": "unverified", "severity": "HIGH",
                "title": "source code not verified",
                "why": "No public source to review. Treat with elevated caution.",
                "count": 1, "lines": [],
            }]
        else:
            findings = scan_source(src) + scan_abi(item.get("ABI", ""))

    if args.json:
        print(json.dumps({"meta": meta, "findings": findings}, indent=2))
    else:
        print(render_report(meta, findings, use_color))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # output was piped to a reader that closed early (e.g. `head`); exit quietly
        try:
            sys.stdout.close()
        except Exception:
            pass
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
