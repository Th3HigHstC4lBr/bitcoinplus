// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-present The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <consensus/abla.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <uint256.h>

#include <array>
#include <limits>
#include <optional>

namespace Consensus {

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    BlockHash hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /** Block height at which BIP16 becomes active */
    int BIP16Height;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    BlockHash BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which UAHF kicks in */
    int uahfHeight;
    /** Block height at which the new DAA becomes active */
    int daaHeight;
    /** Block height at which the magnetic anomaly activation becomes active */
    int magneticAnomalyHeight;
    /** Block height at which the graviton activation becomes active */
    int gravitonHeight;
    /** Block height at which the phonon activation becomes active */
    int phononHeight;
    /** Unix time used for MTP activation of 15 Nov 2020 12:00:00 UTC upgrade */
    int axionActivationTime;

    /** Note: Unix time used for MTP activation of the 15 May 2021 12:00:00 UTC upgrade was 1621080000, but since
     *  it was a relay-rules-only upgrade, so we no longer track this time for blockchain consensus. */
    /** Note: The 15 May 2022 upgrade, aka "Upgrade8" is now "always on" for the historical chain, so it lacks an
     *  activation height here. */
    /** Block height at which the May 15, 2023 rules became active (this is one less than the upgrade block itself) */
    int upgrade9Height;
    /** Block height at which the May 15, 2024 rules became active (this is one less than the upgrade block itself) */
    int upgrade10Height;
    /** Block height at which the May 15, 2025 rules became active (this is one less than the upgrade block itself) */
    int upgrade11Height;
    /** Block height at which the May 15, 2026 rules became active (this is one less than the upgrade block itself) */
    int upgrade12Height;
    /** (Tentative) Unix time used for MTP activation of 15 May 2027 12:00:00 UTC upgrade */
    int64_t upgrade2027ActivationTime;

    /** Default blocksize limit for this chain. After activation of upgrade 10, this is the max block size floor, since
     *  the ABLA algorithm allows for growing the limit based on demand. */
    uint64_t nDefaultConsensusBlockSize;
    /**
     * Chain-specific default for -percentblockmaxsize, which controls the maximum size of blocks that the
     * mining code will create. This value is stored as a double precision percentage to support scalenet's
     * 16 MB default which is 6.25% of 256 MB. Valid values [0.0, 100.0].
     */
    double nDefaultGeneratedBlockSizePercent;

    uint64_t GetDefaultGeneratedBlockSizeBytes() const {
        return nDefaultConsensusBlockSize * (nDefaultGeneratedBlockSizePercent / 100.0);
    }

    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nASERTHalfLife;
    int64_t nPowTargetTimespan;
    int64_t DifficultyAdjustmentInterval() const {
        return nPowTargetTimespan / nPowTargetSpacing;
    }
    uint256 nMinimumChainWork;
    BlockHash defaultAssumeValid;

    /** Multi-algorithm Proof-of-Work parameters (Bitcoin+ v2.0.0) */
    bool fMultiAlgo{false};
    std::array<uint256, NUM_ALGOS> algoPowLimit{};
    std::array<uint32_t, NUM_ALGOS> algoInitialPowBits{};
    std::array<int64_t, NUM_ALGOS> algoTargetSpacing{};
    std::array<int64_t, NUM_ALGOS> algoASERTHalfLife{};
    std::array<uint8_t, NUM_ALGOS> algoWorkShift{};

    /** Per-algorithm LWMA-1 difficulty upgrade & baseline floor (Bitcoin+ v2.5.0) */
    int lwmaHeight{std::numeric_limits<int>::max()};
    int64_t lwmaAveragingWindow{15};
    std::array<int64_t, NUM_ALGOS> lwmaTargetSpacing{};
    std::array<uint32_t, NUM_ALGOS> algoBaselinePowBits{};
    int64_t lwmaIdleGraceSeconds{10 * 60};
    int64_t lwmaIdleHalfLife{30 * 60};

    /** Running daily emission lottery regime (Bitcoin+ v2.5.0) */
    int dailyLotteryHeight{std::numeric_limits<int>::max()};

    /** Smooth hashrate-scaled wave pacing regime (Bitcoin+ v2.6.0) */
    int wavePacingHeight{std::numeric_limits<int>::max()};

    /** Used by the ASERT DAA activated after Nov. 15, 2020 */
    struct ASERTAnchor {
        int nHeight;
        uint32_t nBits;
        int64_t nPrevBlockTime;
    };

    /** For chains with a checkpoint after the ASERT anchor block, this is always defined */
    std::optional<ASERTAnchor> asertAnchorParams;

    /** For upgrade10 -- the ABLA config (adjustable block limit algorithm) */
    abla::Config ablaConfig;
};
} // namespace Consensus
