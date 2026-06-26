# redflag

A first-pass red-flag scanner for EVM smart contracts.

Point it at a verified contract address (or a local `.sol` file) and it surfaces
risky patterns worth a human's attention, each with a one-line note on **why it
matters**:

- `selfdestruct` / `delegatecall`
- owner-only `mint`
- adjustable fees / taxes
- blacklist / freeze controls
- pausable transfers
- trading limits and toggles
- upgradeable / proxy logic
- `tx.origin` auth, inline assembly, `unchecked` blocks, hardcoded addresses, and more

It also reads the contract ABI and flags privileged owner functions exposed there.

## What this is (and isn't)

`redflag` is **triage, not a verdict.** It tells you *where to look*, not whether
a contract is safe or malicious. The absence of flags is **not** a safety
guarantee, and a flag is not proof of intent. A human still does the real
analysis. The point is to turn a manual checklist into a fast, repeatable first
pass so you spend your attention where it matters.

## Install

```bash
git clone https://github.com/n4n0banano/redflag.git
cd redflag
pip3 install requests
```

Runs on anything with Python 3.8+, including a Raspberry Pi. One dependency.

## Usage

### Scan an on-chain contract

Address mode needs a free Etherscan API key (the v2 API works across many chains
with a single key):

```bash
export ETHERSCAN_API_KEY=yourkey
python3 redflag.py 0xCONTRACT --chain ethereum
```

Supported chains: `ethereum`, `bsc`, `base`, `arbitrum`, `polygon`, `optimism`,
`avalanche`, `fantom`.

### Scan a local file

No key needed. Useful for reviewing source you already have:

```bash
python3 redflag.py --file Token.sol
```

### Options

```
--chain NAME     chain to query in address mode (default: ethereum)
--api-key KEY    Etherscan key (or set ETHERSCAN_API_KEY)
--json           machine-readable output
--no-color       plain output
```

## Example output

```
================================================================
 redflag  first-pass contract red-flag scan
================================================================
 Target   : sample_vulnerable.sol
----------------------------------------------------------------
 HIGH   adjustable fees / taxes   (line 26)
        Owner can change transfer tax, sometimes up to 100%, which can trap sellers (honeypot).
 HIGH   blacklist / freeze controls   (line 7, line 30, line 31)
        Owner can block specific wallets from transferring. Classic centralization and honeypot vector.
 HIGH   delegatecall present   (line 54)
        Runs external code in this contract's storage context; a core ingredient in many proxy and takeover exploits.
 HIGH   selfdestruct present   (line 50)
        Contract can be destroyed, which can lock or remove funds and logic.
 MEDIUM mint function present   (line 22)
        Supply can be increased. Check who is allowed to call it and whether it is capped.
 ...
----------------------------------------------------------------
 Summary : 4 HIGH  4 MEDIUM  2 LOW  1 INFO
 Note    : red flags are leads for manual review, not verdicts.
================================================================
```

A sample contract (`sample_vulnerable.sol`) is included so you can try it
immediately:

```bash
python3 redflag.py --file sample_vulnerable.sol
```

## Limitations

- Pattern-based, so it can miss things that are obfuscated or expressed in an
  unusual way, and it can flag patterns that are perfectly fine in context.
- It does not execute or simulate the contract; it reads source and ABI.
- It does not check on-chain state such as whether ownership has been renounced,
  liquidity is locked, or a proxy currently points somewhere benign. Those are
  follow-ups a human does after the triage.

## License

MIT
