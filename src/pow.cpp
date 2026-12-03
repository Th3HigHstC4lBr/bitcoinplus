// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/activation.h>
#include <consensus/params.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <uint256.h>
#include <util/system.h>

#include <algorithm>
#include <atomic>
#include <vector>

static std::atomic<const CBlockIndex *> cachedAnchor{nullptr};

void ResetASERTAnchorBlockCache() noexcept {
    cachedAnchor = nullptr;
}

const CBlockIndex *GetASERTAnchorBlockCache() noexcept {
    return cachedAnchor.load();
}

/**
 * Returns a pointer to the anchor block used for ASERT.
 * As anchor we use the first block for which IsAxionEnabled() returns true.
 * This block happens to be the last block which was mined under the old DAA
 * rules.
 *
 * This function is meant to be removed some time after the upgrade, once
 * the anchor block is deeply buried, and behind a hard-coded checkpoint.
 *
 * Preconditions: - pindex must not be nullptr
 *                - pindex must satisfy: IsAxionEnabled(params, pindex) == true
 * Postcondition: Returns a pointer to the first (lowest) block for which
 *                IsAxionEnabled is true, and for which IsAxionEnabled(pprev)
 *                is false (or for which pprev is nullptr). The return value may
 *                be pindex itself.
 */
static const CBlockIndex *GetASERTAnchorBlock(const CBlockIndex *const pindex,
                                              const Consensus::Params &params) {
    assert(pindex);

    // - We check if we have a cached result, and if we do and it is really the
    //   ancestor of pindex, then we return it.
    //
    // - If we do not or if the cached result is not the ancestor of pindex,
    //   then we proceed with the more expensive walk back to find the ASERT
    //   anchor block.
    //
    // CBlockIndex::GetAncestor() is reasonably efficient; it uses CBlockIndex::pskip
    // Note that if pindex == cachedAnchor, GetAncestor() here will return cachedAnchor,
    // which is what we want.
    const CBlockIndex *lastCached = cachedAnchor.load();
    if (lastCached && pindex->GetAncestor(lastCached->nHeight) == lastCached)
        return lastCached;

    // Slow path: walk back until we find the first ancestor for which IsAxionEnabled() == true.
    const CBlockIndex *anchor = pindex;

    while (anchor->pprev) {
        // first, skip backwards testing IsAxionEnabled
        // The below code leverages CBlockIndex::pskip to walk back efficiently.
        if (IsAxionEnabled(params, anchor->pskip)) {
            // skip backward
            anchor = anchor->pskip;
            continue; // continue skipping
        }
        // cannot skip here, walk back by 1
        if (!IsAxionEnabled(params, anchor->pprev)) {
            // found it -- highest block where Axion is not enabled is anchor->pprev, and
            // anchor points to the first block for which IsAxionEnabled() == true
            break;
        }
        anchor = anchor->pprev;
    }

    // Overwrite the cache with the anchor we found. More likely than not, the next
    // time we are asked to validate a header it will be part of same / similar chain, not
    // some other unrelated chain with a totally different anchor.
    cachedAnchor = anchor;

    return anchor;
}


/**
 * Compute the next required proof of work using an absolutely scheduled
 * exponentially weighted target (ASERT).
 *
 * With ASERT, we define an ideal schedule for block issuance (e.g. 1 block every 600 seconds), and we calculate the
 * difficulty based on how far the most recent block's timestamp is ahead of or behind that schedule.
 * We set our targets (difficulty) exponentially. For every [nHalfLife] seconds ahead of or behind schedule we get, we
 * double or halve the difficulty.
 */
static uint32_t GetNextASERTWorkRequired(const CBlockIndex *pindexPrev,
                                         const CBlockHeader *pblock,
                                         const Consensus::Params &params,
                                         const Consensus::Params::ASERTAnchor &anchorParams) noexcept {
    // This cannot handle the genesis block and early blocks in general.
    assert(pindexPrev != nullptr);

    // We make no further assumptions other than the height of the prev block must be >= that of the anchor block.
    assert(pindexPrev->nHeight >= anchorParams.nHeight);

    // Special difficulty rule for testnet
    // If the new block's timestamp is more than 2 * 10 minutes then allow
    // mining of a min-difficulty block.
    if (params.fPowAllowMinDifficultyBlocks &&
        (pblock->GetBlockTime() >
         pindexPrev->GetBlockTime() + 2 * params.nPowTargetSpacing)) {
        return UintToArith256(params.powLimit).GetCompact();
    }

    const BPlusAlgo algo = pblock ? pblock->GetAlgo() : ALGO_SHA256D;
    const arith_uint256 powLimit = UintToArith256(
        params.fMultiAlgo ? params.algoPowLimit[algo] : params.powLimit);

    const uint32_t refBits =
        params.fMultiAlgo ? params.algoInitialPowBits[algo] : anchorParams.nBits;
    const arith_uint256 refBlockTarget = arith_uint256().SetCompact(refBits);

    // Time difference is from anchor block's parent block's timestamp
    const int64_t nTimeDiff = pindexPrev->GetBlockTime() - anchorParams.nPrevBlockTime;
    // Height difference is per-algorithm when multi-algo is active
    const int nHeightDiff = params.fMultiAlgo
                                ? pindexPrev->nAlgoHeight[algo]
                                : (pindexPrev->nHeight - anchorParams.nHeight);
    const int64_t nTargetSpacing =
        params.fMultiAlgo ? params.algoTargetSpacing[algo] : params.nPowTargetSpacing;
    const int64_t nHalfLife =
        params.fMultiAlgo ? params.algoASERTHalfLife[algo] : params.nASERTHalfLife;

    // Do the actual target adaptation calculation in separate
    // CalculateASERT() function
    arith_uint256 nextTarget = CalculateASERT(refBlockTarget,
                                              nTargetSpacing,
                                              nTimeDiff,
                                              nHeightDiff,
                                              powLimit,
                                              nHalfLife);

    // CalculateASERT() already clamps to powLimit.
    return nextTarget.GetCompact();
}

uint32_t GetNextASERTWorkRequired(const CBlockIndex *pindexPrev,
                                  const CBlockHeader *pblock,
                                  const Consensus::Params &params,
                                  const CBlockIndex *pindexAnchorBlock) noexcept {

    // If hard-coded params exist for this chain, we use those
    if (params.asertAnchorParams) {
        return GetNextASERTWorkRequired(pindexPrev, pblock, params, *params.asertAnchorParams);
    }

    // Otherwise, caller should have specified the anchor block (chain where it has not yet
    // activated such as ScaleNet).
    //
    // Anchor block is the block on which all ASERT scheduling calculations are based.
    // It too must exist, and it must have a valid parent.
    assert(pindexAnchorBlock != nullptr);


    // Note: time difference is to parent of anchor block (or to anchor block itself iff anchor is genesis).
    //       (according to absolute formulation of ASERT)
    const auto anchorTime = pindexAnchorBlock->pprev
                                    ? pindexAnchorBlock->pprev->GetBlockTime()
                                    : pindexAnchorBlock->GetBlockTime();

    const Consensus::Params::ASERTAnchor anchorParams{
        pindexAnchorBlock->nHeight,
        pindexAnchorBlock->nBits,
        anchorTime
    };

    // Call the overloaded function that does the actual calculation using anchorParams
    return GetNextASERTWorkRequired(pindexPrev, pblock, params, anchorParams);
}


// ASERT calculation function.
// Clamps to powLimit.
arith_uint256 CalculateASERT(const arith_uint256 &refTarget,
                             const int64_t nPowTargetSpacing,
                             const int64_t nTimeDiff,
                             const int64_t nHeightDiff,
                             const arith_uint256 &powLimit,
                             const int64_t nHalfLife) noexcept {

    // Input target must never be zero nor exceed powLimit.
    assert(refTarget > 0 && refTarget <= powLimit);

    // We need enough leading zero bits in powLimit to avoid overflow when
    // multiplying by the 17-bit fractional factor (< 2^17) in CalculateASERT.
    assert((powLimit >> 238) == 0);

    // Height diff should NOT be negative.
    assert(nHeightDiff >= 0);

    // It will be helpful when reading what follows, to remember that
    // nextTarget is adapted from anchor block target value.

    // Ultimately, we want to approximate the following ASERT formula, using only integer (fixed-point) math:
    //     new_target = old_target * 2^((blocks_time - IDEAL_BLOCK_TIME * (height_diff + 1)) / nHalfLife)

    // First, we'll calculate the exponent:
    assert( llabs(nTimeDiff - nPowTargetSpacing * nHeightDiff) < (1ll << (63 - 16)) );
    const int64_t exponent = ((nTimeDiff - nPowTargetSpacing * (nHeightDiff + 1)) * 65536) / nHalfLife;

    // Next, we use the 2^x = 2 * 2^(x-1) identity to shift our exponent into the [0, 1) interval.
    // The truncated exponent tells us how many shifts we need to do
    // Note1: This needs to be a right shift. Right shift rounds downward (floored division),
    //        whereas integer division in C++ rounds towards zero (truncated division).
    // Note2: This algorithm uses arithmetic shifts of negative numbers. This
    //        is unpecified but very common behavior for C++ compilers before
    //        C++20, and standard with C++20. We must check this behavior e.g.
    //        using static_assert.
    static_assert(int64_t(-1) >> 1 == int64_t(-1),
                  "ASERT algorithm needs arithmetic shift support");

    // Now we compute an approximated target * 2^(exponent/65536.0)

    // First decompose exponent into 'integer' and 'fractional' parts:
    int64_t shifts = exponent >> 16;
    const auto frac = uint16_t(exponent);
    assert(exponent == (shifts * 65536) + frac);

    // multiply target by 65536 * 2^(fractional part)
    // 2^x ~= (1 + 0.695502049*x + 0.2262698*x**2 + 0.0782318*x**3) for 0 <= x < 1
    // Error versus actual 2^x is less than 0.013%.
    const uint32_t factor = 65536 + ((
        + 195766423245049ull * frac
        + 971821376ull * frac * frac
        + 5127ull * frac * frac * frac
        + (1ull << 47)
        ) >> 48);
    // this is always < 2^241 since refTarget < 2^224
    arith_uint256 nextTarget = refTarget * factor;

    // multiply by 2^(integer part) / 65536
    shifts -= 16;
    if (shifts <= 0) {
        nextTarget >>= -shifts;
    } else {
        // Detect overflow that would discard high bits
        const auto nextTargetShifted = nextTarget << shifts;
        if ((nextTargetShifted >> shifts) != nextTarget) {
            // If we had wider integers, the final value of nextTarget would
            // be >= 2^256 so it would have just ended up as powLimit anyway.
            nextTarget = powLimit;
        } else {
            // Shifting produced no overflow, can assign value
            nextTarget = nextTargetShifted;
        }
    }

    if (nextTarget == 0) {
        // 0 is not a valid target, but 1 is.
        nextTarget = arith_uint256(1);
    } else if (nextTarget > powLimit) {
        nextTarget = powLimit;
    }

    // we return from only 1 place for copy elision
    return nextTarget;
}

/**
 * Compute the next required proof of work using the legacy Bitcoin difficulty
 * adjustment + Emergency Difficulty Adjustment (EDA).
 */
static uint32_t GetNextEDAWorkRequired(const CBlockIndex *pindexPrev,
                                       const CBlockHeader *pblock,
                                       const Consensus::Params &params) {
    // Only change once per difficulty adjustment interval
    uint32_t nHeight = pindexPrev->nHeight + 1;
    if (nHeight % params.DifficultyAdjustmentInterval() == 0) {
        // Go back by what we want to be 14 days worth of blocks
        assert(nHeight >= params.DifficultyAdjustmentInterval());
        uint32_t nHeightFirst = nHeight - params.DifficultyAdjustmentInterval();
        const CBlockIndex *pindexFirst = pindexPrev->GetAncestor(nHeightFirst);
        assert(pindexFirst);

        return CalculateNextWorkRequired(pindexPrev,
                                         pindexFirst->GetBlockTime(), params);
    }

    const uint32_t nProofOfWorkLimit =
        UintToArith256(params.powLimit).GetCompact();

    if (params.fPowAllowMinDifficultyBlocks) {
        // Special difficulty rule for testnet:
        // If the new block's timestamp is more than 2* 10 minutes then allow
        // mining of a min-difficulty block.
        if (pblock->GetBlockTime() >
            pindexPrev->GetBlockTime() + 2 * params.nPowTargetSpacing) {
            return nProofOfWorkLimit;
        }

        // Return the last non-special-min-difficulty-rules-block
        const CBlockIndex *pindex = pindexPrev;
        while (pindex->pprev &&
               pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 &&
               pindex->nBits == nProofOfWorkLimit) {
            pindex = pindex->pprev;
        }

        return pindex->nBits;
    }

    // We can't go below the minimum, so bail early.
    uint32_t nBits = pindexPrev->nBits;
    if (nBits == nProofOfWorkLimit) {
        return nProofOfWorkLimit;
    }

    // If producing the last 6 blocks took less than 12h, we keep the same
    // difficulty.
    const CBlockIndex *pindex6 = pindexPrev->GetAncestor(nHeight - 7);
    assert(pindex6);
    int64_t mtp6blocks =
        pindexPrev->GetMedianTimePast() - pindex6->GetMedianTimePast();
    if (mtp6blocks < 12 * 3600) {
        return nBits;
    }

    // If producing the last 6 blocks took more than 12h, increase the
    // difficulty target by 1/4 (which reduces the difficulty by 20%).
    // This ensures that the chain does not get stuck in case we lose
    // hashrate abruptly.
    arith_uint256 nPow;
    nPow.SetCompact(nBits);
    nPow += (nPow >> 2);

    // Make sure we do not go below allowed values.
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    if (nPow > bnPowLimit) {
        nPow = bnPowLimit;
    }

    return nPow.GetCompact();
}

namespace {

struct WaveTierInfo {
    const char *name;
    int speedBps;
};

struct WaveEventInfo {
    const char *name;
    int peakBps;
};

WaveTierInfo RollWaveTier(int64_t dayIndex) noexcept {
    uint64_t x = static_cast<uint64_t>(dayIndex) ^ 0x42504C5553574156ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31);
    const uint32_t draw = static_cast<uint32_t>(x % 10000);
    if (draw < 3200) {
        return {"unlimited", 10000};
    }
    if (draw < 6200) {
        return {"high", 8000};
    }
    if (draw < 8800) {
        return {"moderate", 6000};
    }
    return {"moderate_low", 4000};
}

WaveEventInfo RollWaveEvent(int64_t slotIndex) noexcept {
    // 3-hour stochastic bursts/dips blended smoothly over each slot window.
    uint64_t x = static_cast<uint64_t>(slotIndex) ^ 0x42504C5553455654ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31);
    const uint32_t draw = static_cast<uint32_t>(x % 10000);
    if (draw < 1800) {
        return {"lucky_streak", 2000};
    }
    if (draw < 3200) {
        return {"brief_drought", -2200};
    }
    return {"normal", 0};
}

int64_t SmoothstepBps(int64_t u) noexcept {
    u = std::clamp<int64_t>(u, 0, 10000);
    return (u * u * (30000 - 2 * u)) / 100000000LL;
}

// 64-step round(1000 * sin(2 * pi * i / 64)).
static constexpr int kSin64[64] = {
       0,   98,  195,  290,  383,  471,  556,  634,
     707,  773,  831,  882,  924,  957,  981,  995,
    1000,  995,  981,  957,  924,  882,  831,  773,
     707,  634,  556,  471,  383,  290,  195,   98,
       0,  -98, -195, -290, -383, -471, -556, -634,
    -707, -773, -831, -882, -924, -957, -981, -995,
   -1000, -995, -981, -957, -924, -882, -831, -773,
    -707, -634, -556, -471, -383, -290, -195,  -98,
};

int IntraDayWaveBps(int64_t secInDay) noexcept {
    const int64_t clampedSec = std::clamp<int64_t>(secInDay, 0, 86400);
    const int64_t phaseFixed = (clampedSec * 4 * 64 * 256) / 86400;
    const int idx0 = static_cast<int>((phaseFixed >> 8) % 64);
    const int idx1 = (idx0 + 1) % 64;
    const int frac = static_cast<int>(phaseFixed & 255);
    return kSin64[idx0] + ((kSin64[idx1] - kSin64[idx0]) * frac) / 256;
}

int RaisedCosineBell1000(int64_t secInSlot, int64_t slotDuration) noexcept {
    const int64_t clampedSec = std::clamp<int64_t>(secInSlot, 0, slotDuration);
    const int64_t phaseFixed = (clampedSec * 64 * 256) / slotDuration;
    // cos(theta) = sin(theta + pi/2), i.e., +16 entries in the 64-step LUT.
    const int idx0 = static_cast<int>(((phaseFixed >> 8) + 16) % 64);
    const int idx1 = (idx0 + 1) % 64;
    const int frac = static_cast<int>(phaseFixed & 255);
    const int cosVal = kSin64[idx0] + ((kSin64[idx1] - kSin64[idx0]) * frac) / 256;
    return std::clamp((1000 - cosVal) / 2, 0, 1000);
}

} // namespace

WavePacingInfo GetWavePacingInfo(int64_t medianTimePast,
                                 int nHeight,
                                 const Consensus::Params &params) noexcept {
    WavePacingInfo info;
    if (nHeight < params.wavePacingHeight || nHeight <= 1) {
        return info;
    }

    const int64_t dayIndex = (medianTimePast >= 0)
                                 ? (medianTimePast / 86400)
                                 : ((medianTimePast - 86399) / 86400);
    int64_t secInDay = medianTimePast - dayIndex * 86400;
    secInDay = std::clamp<int64_t>(secInDay, 0, 86399);

    const WaveTierInfo prev = RollWaveTier(dayIndex - 1);
    const WaveTierInfo curr = RollWaveTier(dayIndex);
    const WaveTierInfo next = RollWaveTier(dayIndex + 1);

    int64_t blended = curr.speedBps;
    static constexpr int64_t kBlendWindow = 6 * 3600; // 21,600 seconds
    if (secInDay < kBlendWindow) {
        const int64_t startBps = (prev.speedBps + curr.speedBps) / 2;
        const int64_t u = (secInDay * 10000) / kBlendWindow;
        const int64_t w = SmoothstepBps(u);
        blended = startBps + ((curr.speedBps - startBps) * w) / 10000;
    } else if (secInDay >= 86400 - kBlendWindow) {
        const int64_t endBps = (curr.speedBps + next.speedBps) / 2;
        const int64_t u = ((secInDay - (86400 - kBlendWindow)) * 10000) / kBlendWindow;
        const int64_t w = SmoothstepBps(u);
        blended = curr.speedBps + ((endBps - curr.speedBps) * w) / 10000;
    }

    const int waveModBps = IntraDayWaveBps(secInDay);

    static constexpr int64_t kEventSlotSeconds = 3 * 3600; // 10,800 seconds
    const int64_t slotIndex = (medianTimePast >= 0)
                                  ? (medianTimePast / kEventSlotSeconds)
                                  : ((medianTimePast - (kEventSlotSeconds - 1)) / kEventSlotSeconds);
    const int64_t secInSlot = std::clamp<int64_t>(
        medianTimePast - slotIndex * kEventSlotSeconds, 0, kEventSlotSeconds - 1);
    const WaveEventInfo ev = RollWaveEvent(slotIndex);
    const int bell1000 = RaisedCosineBell1000(secInSlot, kEventSlotSeconds);
    const int eventModBps = (ev.peakBps * bell1000) / 1000;

    const int totalModBps = waveModBps + eventModBps;
    const int effective = std::clamp<int>(
        static_cast<int>((blended * (10000 + totalModBps)) / 10000),
        2800,
        11500);

    info.active = true;
    info.dayIndex = dayIndex;
    info.secInDay = secInDay;
    info.tier = curr.name;
    info.prevTier = prev.name;
    info.nextTier = next.name;
    info.waveEvent = ev.name;
    info.baseSpeedBps = curr.speedBps;
    info.blendedSpeedBps = static_cast<int>(blended);
    info.eventModBps = eventModBps;
    info.effectiveSpeedBps = effective;
    return info;
}

uint32_t GetNextLWMAWorkRequired(const CBlockIndex *pindexPrev,
                                 const CBlockHeader *pblock,
                                 const Consensus::Params &params) noexcept {
    assert(pindexPrev != nullptr);

    const BPlusAlgo algo = pblock ? pblock->GetAlgo() : ALGO_SHA256D;
    const arith_uint256 powLimit = UintToArith256(
        params.fMultiAlgo ? params.algoPowLimit[algo] : params.powLimit);
    arith_uint256 maxTarget = powLimit;
    if (params.fMultiAlgo && params.algoBaselinePowBits[algo] != 0) {
        arith_uint256 baselineTarget;
        baselineTarget.SetCompact(params.algoBaselinePowBits[algo]);
        if (baselineTarget > 0 && baselineTarget < maxTarget) {
            maxTarget = baselineTarget;
        }
    }
    if (params.fMultiAlgo && params.algoBaselinePowBits[algo] != 0 &&
        params.lwmaTargetSpacing[algo] <= 0) {
        const int nextHeight = pindexPrev->nHeight + 1;
        if (nextHeight >= params.wavePacingHeight) {
            const WavePacingInfo wave = GetWavePacingInfo(
                pindexPrev->GetMedianTimePast(), nextHeight, params);
            if (wave.active && wave.effectiveSpeedBps != 10000) {
                arith_uint256 pacedTarget =
                    (maxTarget / 10000) * static_cast<uint64_t>(wave.effectiveSpeedBps);
                if (pacedTarget == 0) {
                    pacedTarget = arith_uint256(1);
                } else if (pacedTarget > powLimit) {
                    pacedTarget = powLimit;
                }
                return pacedTarget.GetCompact();
            }
        }
        return maxTarget.GetCompact();
    }
    const int64_t T = (params.fMultiAlgo && params.lwmaTargetSpacing[algo] > 0)
                          ? params.lwmaTargetSpacing[algo]
                          : (params.fMultiAlgo ? params.algoTargetSpacing[algo] : params.nPowTargetSpacing);
    const int64_t N = std::max<int64_t>(2, params.lwmaAveragingWindow);

    std::vector<const CBlockIndex *> algoBlocks;
    algoBlocks.reserve(static_cast<size_t>(N + 1));
    for (const CBlockIndex *p = pindexPrev;
         p && p->nHeight > 0 && static_cast<int64_t>(algoBlocks.size()) < N + 1;
         p = p->pprev) {
        if (!params.fMultiAlgo || GetBlockAlgo(p->nVersion) == algo) {
            algoBlocks.push_back(p);
        }
    }

    if (algoBlocks.size() < 2) {
        if (params.fMultiAlgo && params.algoBaselinePowBits[algo] != 0) {
            return maxTarget.GetCompact();
        }
        return params.fMultiAlgo ? params.algoInitialPowBits[algo] : powLimit.GetCompact();
    }

    std::reverse(algoBlocks.begin(), algoBlocks.end());
    const int64_t M = static_cast<int64_t>(algoBlocks.size() - 1);
    const int64_t kDenom = (M * (M + 1)) / 2;
    const uint64_t targetDivisor = static_cast<uint64_t>(M * kDenom * T);

    int64_t sumWeightedSolvetimes = 0;
    arith_uint256 sumTarget;
    int64_t prevTime = algoBlocks[0]->GetBlockTime();

    for (int64_t i = 1; i <= M; ++i) {
        int64_t thisTime = algoBlocks[static_cast<size_t>(i)]->GetBlockTime();
        if (thisTime <= prevTime) {
            thisTime = prevTime + 1;
        }
        const int64_t solvetime = std::clamp<int64_t>(thisTime - prevTime, 1, 6 * T);
        prevTime = thisTime;

        sumWeightedSolvetimes += i * solvetime;

        arith_uint256 t;
        t.SetCompact(algoBlocks[static_cast<size_t>(i)]->nBits);
        sumTarget += t / targetDivisor;
    }

    const int64_t minWeightedSolvetime = std::max<int64_t>(1, (kDenom * T) / 10);
    if (sumWeightedSolvetimes < minWeightedSolvetime) {
        sumWeightedSolvetimes = minWeightedSolvetime;
    }

    arith_uint256 nextTarget = sumTarget * static_cast<uint64_t>(sumWeightedSolvetimes);
    if (nextTarget == 0) {
        nextTarget = arith_uint256(1);
    } else if (nextTarget > maxTarget) {
        nextTarget = maxTarget;
    }

    // Gentle idle-track relaxation computed strictly from committed chain timestamps.
    // Decays back down to maxTarget (the solo baseline floor) if a large farm leaves.
    const int64_t idleTime = pindexPrev->GetBlockTime() - algoBlocks.back()->GetBlockTime();
    const int64_t idleGrace = params.lwmaIdleGraceSeconds;
    if (idleTime > idleGrace && params.lwmaIdleHalfLife > 0 && nextTarget < maxTarget) {
        nextTarget = CalculateASERT(nextTarget, 0, idleTime - idleGrace, 0, maxTarget, params.lwmaIdleHalfLife);
    }

    return nextTarget.GetCompact();
}

uint32_t GetNextWorkRequired(const CBlockIndex *pindexPrev,
                             const CBlockHeader *pblock,
                             const Consensus::Params &params) {
    // GetNextWorkRequired should never be called on the genesis block
    assert(pindexPrev != nullptr);

    // Special rule for regtest: we never retarget.
    if (params.fPowNoRetargeting) {
        if (params.fMultiAlgo) {
            const BPlusAlgo algo = pblock ? pblock->GetAlgo() : ALGO_SHA256D;
            return UintToArith256(params.algoPowLimit[algo]).GetCompact();
        }
        return pindexPrev->nBits;
    }

    if (params.fMultiAlgo && pindexPrev->nHeight + 1 >= params.lwmaHeight) {
        return GetNextLWMAWorkRequired(pindexPrev, pblock, params);
    }

    if (IsAxionEnabled(params, pindexPrev)) {
        const CBlockIndex *panchorBlock = nullptr;
        if (!params.asertAnchorParams) {
            // No hard-coded anchor params -- find the anchor block dynamically
            panchorBlock = GetASERTAnchorBlock(pindexPrev, params);
        }

        return GetNextASERTWorkRequired(pindexPrev, pblock, params, panchorBlock);
    }

    if (IsDAAEnabled(params, pindexPrev)) {
        return GetNextCashWorkRequired(pindexPrev, pblock, params);
    }

    return GetNextEDAWorkRequired(pindexPrev, pblock, params);
}

uint32_t CalculateNextWorkRequired(const CBlockIndex *pindexPrev,
                                   int64_t nFirstBlockTime,
                                   const Consensus::Params &params) {
    if (params.fPowNoRetargeting) {
        return pindexPrev->nBits;
    }

    // Limit adjustment step
    int64_t nActualTimespan = pindexPrev->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan / 4) {
        nActualTimespan = params.nPowTargetTimespan / 4;
    }

    if (nActualTimespan > params.nPowTargetTimespan * 4) {
        nActualTimespan = params.nPowTargetTimespan * 4;
    }

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;
    bnNew.SetCompact(pindexPrev->nBits);
    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit) {
        bnNew = bnPowLimit;
    }

    return bnNew.GetCompact();
}

bool CheckProofOfWork(const uint256 &hash, uint32_t nBits,
                      const Consensus::Params &params,
                      BPlusAlgo algo) {
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    const arith_uint256 limit = UintToArith256(
        params.fMultiAlgo ? params.algoPowLimit[algo] : params.powLimit);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > limit) {
        return false;
    }

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget) {
        return false;
    }

    return true;
}

/**
 * Compute a target based on the work done between 2 blocks and the time
 * required to produce that work.
 */
static arith_uint256 ComputeTarget(const CBlockIndex *pindexFirst,
                                   const CBlockIndex *pindexLast,
                                   const Consensus::Params &params) {
    assert(pindexLast->nHeight > pindexFirst->nHeight);

    /**
     * From the total work done and the time it took to produce that much work,
     * we can deduce how much work we expect to be produced in the targeted time
     * between blocks.
     */
    arith_uint256 work = pindexLast->nChainWork - pindexFirst->nChainWork;
    work *= params.nPowTargetSpacing;

    // In order to avoid difficulty cliffs, we bound the amplitude of the
    // adjustment we are going to do to a factor in [0.5, 2].
    int64_t nActualTimespan =
        int64_t(pindexLast->nTime) - int64_t(pindexFirst->nTime);
    if (nActualTimespan > 288 * params.nPowTargetSpacing) {
        nActualTimespan = 288 * params.nPowTargetSpacing;
    } else if (nActualTimespan < 72 * params.nPowTargetSpacing) {
        nActualTimespan = 72 * params.nPowTargetSpacing;
    }

    work /= nActualTimespan;

    /**
     * We need to compute T = (2^256 / W) - 1 but 2^256 doesn't fit in 256 bits.
     * By expressing 1 as W / W, we get (2^256 - W) / W, and we can compute
     * 2^256 - W as the complement of W.
     */
    return (-work) / work;
}

/**
 * To reduce the impact of timestamp manipulation, we select the block we are
 * basing our computation on via a median of 3.
 */
static const CBlockIndex *GetSuitableBlock(const CBlockIndex *pindex) {
    assert(pindex->nHeight >= 3);

    /**
     * In order to avoid a block with a very skewed timestamp having too much
     * influence, we select the median of the 3 top most blocks as a starting
     * point.
     */
    const CBlockIndex *blocks[3];
    blocks[2] = pindex;
    blocks[1] = pindex->pprev;
    blocks[0] = blocks[1]->pprev;

    // Sorting network.
    if (blocks[0]->nTime > blocks[2]->nTime) {
        std::swap(blocks[0], blocks[2]);
    }

    if (blocks[0]->nTime > blocks[1]->nTime) {
        std::swap(blocks[0], blocks[1]);
    }

    if (blocks[1]->nTime > blocks[2]->nTime) {
        std::swap(blocks[1], blocks[2]);
    }

    // We should have our candidate in the middle now.
    return blocks[1];
}

/**
 * Compute the next required proof of work using a weighted average of the
 * estimated hashrate per block.
 *
 * Using a weighted average ensure that the timestamp parameter cancels out in
 * most of the calculation - except for the timestamp of the first and last
 * block. Because timestamps are the least trustworthy information we have as
 * input, this ensures the algorithm is more resistant to malicious inputs.
 */
uint32_t GetNextCashWorkRequired(const CBlockIndex *pindexPrev,
                                 const CBlockHeader *pblock,
                                 const Consensus::Params &params) {
    // This cannot handle the genesis block and early blocks in general.
    assert(pindexPrev);

    // Special difficulty rule for testnet:
    // If the new block's timestamp is more than 2* 10 minutes then allow
    // mining of a min-difficulty block.
    if (params.fPowAllowMinDifficultyBlocks &&
        (pblock->GetBlockTime() >
         pindexPrev->GetBlockTime() + 2 * params.nPowTargetSpacing)) {
        return UintToArith256(params.powLimit).GetCompact();
    }

    // Compute the difficulty based on the full adjustment interval.
    const uint32_t nHeight = pindexPrev->nHeight;
    assert(nHeight >= params.DifficultyAdjustmentInterval());

    // Get the last suitable block of the difficulty interval.
    const CBlockIndex *pindexLast = GetSuitableBlock(pindexPrev);
    assert(pindexLast);

    // Get the first suitable block of the difficulty interval.
    uint32_t nHeightFirst = nHeight - 144;
    const CBlockIndex *pindexFirst =
        GetSuitableBlock(pindexPrev->GetAncestor(nHeightFirst));
    assert(pindexFirst);

    // Compute the target based on time and work done during the interval.
    const arith_uint256 nextTarget =
        ComputeTarget(pindexFirst, pindexLast, params);

    const arith_uint256 powLimit = UintToArith256(params.powLimit);
    if (nextTarget > powLimit) {
        return powLimit.GetCompact();
    }

    return nextTarget.GetCompact();
}

