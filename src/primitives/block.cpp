// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/block.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/yespower/yespower.h>
#include <hash.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <version.h>

BlockHash CBlockHeader::GetHash() const {
    return BlockHash(SerializeHash(*this));
}

uint256 CBlockHeader::GetPoWHash() const {
    const BPlusAlgo algo = GetAlgo();
    if (algo == ALGO_SHA256D) {
        return SerializeHash(*this);
    }

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << *this;
    assert(ss.size() == BLOCK_HEADER_SIZE);

    uint256 out;
    if (algo == ALGO_YESPOWER) {
        yespower_hash(ss.data(), reinterpret_cast<char *>(out.begin()), BLOCK_HEADER_SIZE);
        return out;
    }

    if (algo == ALGO_SHA256T) {
        uint8_t buf[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(reinterpret_cast<const uint8_t *>(ss.data()), BLOCK_HEADER_SIZE).Finalize(buf);
        CSHA256().Write(buf, CSHA256::OUTPUT_SIZE).Finalize(buf);
        CSHA256().Write(buf, CSHA256::OUTPUT_SIZE).Finalize(out.begin());
        return out;
    }

    return SerializeHash(*this);
}

std::string CBlock::ToString() const {
    std::stringstream s;
    s << strprintf("CBlock(hash=%s, ver=0x%08x, hashPrevBlock=%s, "
                   "hashMerkleRoot=%s, nTime=%u, nBits=%08x, nNonce=%u, "
                   "vtx=%u)\n",
                   GetHash().ToString(), nVersion, hashPrevBlock.ToString(),
                   hashMerkleRoot.ToString(), nTime, nBits, nNonce, vtx.size());
    for (const auto &tx : vtx) {
        s << "  " << tx->ToString() << "\n";
    }
    return s.str();
}
