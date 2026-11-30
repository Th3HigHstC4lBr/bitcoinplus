// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2022 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <primitives/blockhash.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <string>
#include <utility>

/**
 * Bitcoin+ (BPLUS) multi-algorithm Proof-of-Work identifiers.
 * Encoded into block nVersion bits 8..11 (mask 0x00000F00), which does not
 * collide with BIP310 ASICBoost version-rolling mask 0x1fffe000.
 */
enum BPlusAlgo : uint8_t {
    ALGO_SHA256D  = 0, // ASIC (version bits 0x00000000)
    ALGO_YESPOWER = 1, // CPU  (version bits 0x00000100)
    ALGO_SHA256T  = 2, // GPU  (version bits 0x00000200)
    NUM_ALGOS     = 3,
};

inline constexpr int32_t BPLUS_ALGO_MASK  = 0x00000F00;
inline constexpr int32_t BPLUS_ALGO_SHIFT = 8;

inline constexpr bool IsValidBlockAlgo(int32_t nVersion) noexcept {
    const int32_t raw = (nVersion & BPLUS_ALGO_MASK) >> BPLUS_ALGO_SHIFT;
    return raw >= 0 && raw < static_cast<int32_t>(NUM_ALGOS);
}

inline constexpr BPlusAlgo GetBlockAlgo(int32_t nVersion) noexcept {
    const int32_t raw = (nVersion & BPLUS_ALGO_MASK) >> BPLUS_ALGO_SHIFT;
    if (raw >= 0 && raw < static_cast<int32_t>(NUM_ALGOS)) {
        return static_cast<BPlusAlgo>(raw);
    }
    return ALGO_SHA256D;
}

inline constexpr int32_t AlgoToVersionBits(BPlusAlgo algo) noexcept {
    return (static_cast<int32_t>(algo) << BPLUS_ALGO_SHIFT) & BPLUS_ALGO_MASK;
}

inline const char *AlgoName(BPlusAlgo algo) noexcept {
    switch (algo) {
        case ALGO_SHA256D:  return "sha256d";
        case ALGO_YESPOWER: return "yespower";
        case ALGO_SHA256T:  return "sha256t";
        default:            return "unknown";
    }
}

inline bool ParseAlgoName(const std::string &name, BPlusAlgo &out) noexcept {
    if (name == "sha256d" || name == "sha256" || name == "asic") {
        out = ALGO_SHA256D;
        return true;
    }
    if (name == "yespower" || name == "cpu") {
        out = ALGO_YESPOWER;
        return true;
    }
    if (name == "sha256t" || name == "gpu") {
        out = ALGO_SHA256T;
        return true;
    }
    return false;
}

/**
 * Nodes collect new transactions into a block, hash them into a hash tree, and
 * scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements. When they solve the proof-of-work, they broadcast the block to
 * everyone and the block is added to the block chain. The first transaction in
 * the block is a special one that creates a new coin owned by the creator of
 * the block.
 */
class CBlockHeader {
public:
    // header
    int32_t nVersion{};
    BlockHash hashPrevBlock{};
    uint256 hashMerkleRoot{};
    uint32_t nTime{};
    uint32_t nBits{};
    uint32_t nNonce{};

    constexpr CBlockHeader() noexcept = default;

    SERIALIZE_METHODS(CBlockHeader, obj) {
        READWRITE(obj.nVersion, obj.hashPrevBlock, obj.hashMerkleRoot, obj.nTime, obj.nBits, obj.nNonce);
    }

    void SetNull() { *this = CBlockHeader{}; }

    bool IsNull() const { return nBits == 0u; }

    BlockHash GetHash() const;

    BPlusAlgo GetAlgo() const noexcept { return GetBlockAlgo(nVersion); }

    uint256 GetPoWHash() const;

    int64_t GetBlockTime() const { return nTime; }
};

/// Block headers are 80 bytes. Some code depends on this constant (see: validation.cpp).
inline constexpr size_t BLOCK_HEADER_SIZE = 80u;

class CBlock : public CBlockHeader {
public:
    // network and disk
    std::vector<CTransactionRef> vtx;

    // memory only
    mutable bool fChecked = false;

    CBlock() noexcept = default;

    CBlock(const CBlockHeader &header) : CBlockHeader(header) {}

    SERIALIZE_METHODS(CBlock, obj) {
        READWRITEAS(CBlockHeader, obj);
        READWRITE(obj.vtx);
    }

    void SetNull() {
        CBlockHeader::SetNull();
        vtx.clear();
        fChecked = false;
    }

    CBlockHeader GetBlockHeader() const { return *this; }

    std::string ToString() const;
};

/**
 * Describes a place in the block chain to another node such that if the other
 * node doesn't have the same branch, it can find a recent common trunk.  The
 * further back it is, the further before the fork it may be.
 */
struct CBlockLocator {
    std::vector<BlockHash> vHave;

    CBlockLocator() noexcept = default;

    explicit CBlockLocator(std::vector<BlockHash> &&vHaveIn) noexcept : vHave(std::move(vHaveIn)) {}

    SERIALIZE_METHODS(CBlockLocator, obj) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH)) {
            READWRITE(nVersion);
        }
        READWRITE(obj.vHave);
    }

    void SetNull() { vHave.clear(); }

    bool IsNull() const { return vHave.empty(); }
};
