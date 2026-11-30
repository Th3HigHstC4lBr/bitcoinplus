# Bitcoin+ (BPLUS)

**Bitcoin+ (`BPLUS`)** is a decentralized multi-algorithm Proof-of-Work Layer-1 cryptocurrency forked from Bitcoin Cash (`BCH`) / Bitcoin Cash Node.

- **Website & Direct-SOLO Pool:** https://stratumplus.org
- **Public Block Explorer:** https://stratumplus.org/explorer.html
- **Tokenomics & Supply Transparency:** https://stratumplus.org/tokenomics.html
- **Source Code & Releases:** https://github.com/Th3HigHstC4lBr/bitcoinplus
- **Support:** https://stratumplus.org/support.html (`support@stratumplus.org`)

---

## Key Features

- **3 Independent Proof-of-Work Tracks (with LWMA-1 & Baseline Floors at Block #600):**
  - **ASIC (`SHA-256d`)** — Baseline ~`14.0M` diff (~10 min at 100 TH/s) · `stratum+tcp://mine.stratumplus.org:4444`
  - **CPU (`Yespower`)** — Baseline ~`0.00020` diff (~7–14 min per ~1–2 kH/s CPU) · `stratum+tcp://mine.stratumplus.org:4448`
  - **GPU (`SHA-256t`)** — Baseline ~`150.0` diff (~10–15 min per ~0.7–1 GH/s GPU) · `stratum+tcp://mine.stratumplus.org:4449`
  - Starting at Block `#600` (`v2.5.0`), each track runs completely isolated **per-algorithm LWMA-1** (15-block window) anchored at its solo baseline floor with a **45s/track (~15s combined) P2P safety valve** — so CPU, GPU, and ASIC never crowd each other out, block production scales naturally with miners, and surges stay protected against orphan storms.
- **Built-In Desktop CPU & GPU Mining:** `bitcoin-qt.exe` includes an integrated **Mining** tab supporting both Pool Direct-SOLO mode and Solo Local Node mode with selectable CPU threads and OpenCL GPU utilization.
- **Deterministic Probabilistic Block Rewards & Running Daily Emission Lottery:**
  - Base per-block reward drawn deterministically from block height via SplitMix64 (`GetBlockSubsidy` in `src/validation.cpp`): `5.0 BPLUS` (55%), `3.0 BPLUS` (20%), `2.0 BPLUS` (10%), `1.0 BPLUS` (8%), `0.5 BPLUS` (7%) — mean `3.665 BPLUS`/block.
  - Starting at Block `#600` (`v2.5.0`), each UTC day rolls a deterministic emission regime from committed parent MTP (`35%` Unlimited, `25%` `2,500 BPLUS` High cap, `25%` `1,000 BPLUS` Moderate cap, `15%` `300 BPLUS` Low cap). Once a capped day reaches its daily limit, block rewards switch cleanly to `0.10 BPLUS` until the next UTC day (`GetDailyEmissionInfo`).
- **Wallet Backup & Restore + Fixed One-Click Windows Auto-Updater:** Built-in `File -> Backup Wallet...`, `File -> Load / Restore Wallet Backup...`, and SHA-256 verified update checks against `https://stratumplus.org/updates/manifest.json` using UAC-compatible `ShellExecuteW` launch in `v2.5.0`.

---

## Network Parameters

| Parameter | Value |
|---|---|
| Name / Ticker | Bitcoin+ (`BPLUS`) |
| Genesis Hash | `000000009ca959248fdc2d3ce0c5b6e781a021905b4954341e7afd1904d96218` |
| Genesis Timestamp | `2026-11-29 00:00:00 UTC` (`1795824000`) |
| Block 1 Founder Allocation | `1,000,000 BPLUS` (`BQLR5jNQtjapuqqppX289DEp2AkW2XVHQG`) |
| Coinbase Maturity | `100` blocks |
| Default Block Size Limit | `32 MB` (with ABLA adjustable block limit) |
| P2P Port / RPC Port | `4445` / `4446` |
| Network Wire Magic | `BPLS` (`0x42504c53`) |
| Address Prefixes | Base58 `B...` (v25 / P2SH v26) & CashAddr `bplus:...` |
| DNS Seed | `seed.stratumplus.org` |

---

## Public Tracker & Exchange APIs

- **Total Supply (plain text):** `https://stratumplus.org/api/supply/total`
- **Circulating Supply (plain text):** `https://stratumplus.org/api/supply/circulating`
- **Supply & Network JSON:** `https://stratumplus.org/api/supply`
- **Explorer Summary JSON:** `https://stratumplus.org/api/explorer/summary`
- **Pool Stats JSON:** `https://stratumplus.org/api/pools`

---

## Downloads & Quick Start

Prebuilt 64-bit Windows installers and portable archives are published on:
- **Website:** https://stratumplus.org/#downloads
- **GitHub Releases:** https://github.com/Th3HigHstC4lBr/bitcoinplus/releases/latest

---

## Building Headless Node from Source (Linux)

```bash
mkdir -p build && cd build
cmake -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_BITCOIN_QT=OFF \
  -DBUILD_BITCOIN_WALLET=OFF \
  -DENABLE_TEST=OFF \
  -DENABLE_MAN=OFF \
  ..
ninja bitcoind bitcoin-cli
```

---

## License

Bitcoin+ (`BPLUS`) is released under the terms of the MIT license. See [COPYING](COPYING) for details. Derived from [Bitcoin Cash Node](https://www.bitcoincashnode.org) and [Bitcoin Core](https://bitcoincore.org).
