// Copyright (c) 2026 The Bitcoin+ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/miningengine.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <clientversion.h>
#include <config.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <crypto/yespower/yespower.h>
#include <hash.h>
#include <key_io.h>
#include <miner.h>
#include <pow.h>
#include <shutdown.h>
#include <streams.h>
#include <txmempool.h>
#include <util/strencodings.h>
#include <validation.h>
#include <version.h>

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QTcpSocket>
#include <QTimer>

#include <algorithm>
#include <chrono>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

extern CTxMemPool g_mempool;

namespace {

std::vector<uint8_t> HexToBytes(const QString &hex) {
    QByteArray raw = QByteArray::fromHex(hex.toLatin1());
    return std::vector<uint8_t>(raw.begin(), raw.end());
}

uint256 ComputeDoubleSha256(const uint8_t *data, size_t len) {
    uint256 out;
    uint8_t tmp[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data, len).Finalize(tmp);
    CSHA256().Write(tmp, CSHA256::OUTPUT_SIZE).Finalize(out.begin());
    return out;
}

uint256 ComputeTripleSha256(const uint8_t *data80) {
    uint256 out;
    uint8_t tmp[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data80, 80).Finalize(tmp);
    CSHA256().Write(tmp, CSHA256::OUTPUT_SIZE).Finalize(tmp);
    CSHA256().Write(tmp, CSHA256::OUTPUT_SIZE).Finalize(out.begin());
    return out;
}

uint32_t RotR32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

void ComputeSha256Midstate(const uint8_t block64[64], uint32_t state[8]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    state[0] = 0x6a09e667u; state[1] = 0xbb67ae85u; state[2] = 0x3c6ef372u; state[3] = 0xa54ff53au;
    state[4] = 0x510e527fu; state[5] = 0x9b05688cu; state[6] = 0x1f83d9abu; state[7] = 0x5be0cd19u;

    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ReadBE32(block64 + i * 4);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = RotR32(w[i - 15], 7) ^ RotR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = RotR32(w[i - 2], 17) ^ RotR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = RotR32(e, 6) ^ RotR32(e, 11) ^ RotR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = RotR32(a, 2) ^ RotR32(a, 13) ^ RotR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

bool IsLoopbackHost(const QString &h) {
    const QString t = h.trimmed();
    return t == QLatin1String("127.0.0.1") ||
           t.compare(QLatin1String("localhost"), Qt::CaseInsensitive) == 0 ||
           t == QLatin1String("::1");
}

QString ExtractStratumError(const QJsonValue &errVal, const QString &fallback) {
    if (errVal.isString()) {
        const QString s = errVal.toString().trimmed();
        if (!s.isEmpty()) return s;
    } else if (errVal.isArray()) {
        const QJsonArray arr = errVal.toArray();
        if (arr.size() >= 2 && arr.at(1).isString()) {
            return arr.at(1).toString();
        }
        if (!arr.isEmpty() && arr.at(0).isString()) {
            return arr.at(0).toString();
        }
    }
    return fallback;
}

arith_uint256 ComputeShareTarget(double difficulty, double shareMultiplier) {
    if (difficulty <= 0.0) {
        difficulty = 1.0;
    }
    // Diff1 = 0x00000000ffff << 208
    static const arith_uint256 kDiff1 =
        UintToArith256(uint256S("00000000ffff0000000000000000000000000000000000000000000000000000"));
    const double scaled = difficulty / std::max(1.0, shareMultiplier);
    if (scaled <= 1e-12) {
        return ~arith_uint256(0);
    }
    // Multiply kDiff1 by 2^32 / floor_scaled using fixed-point 64-bit factor
    constexpr uint64_t kScale = 1ULL << 24;
    const double inv = static_cast<double>(kScale) / scaled;
    if (inv >= static_cast<double>(UINT64_MAX)) {
        return ~arith_uint256(0);
    }
    const uint64_t num = std::max<uint64_t>(1ULL, static_cast<uint64_t>(inv));
    // Check overflow on left shift by 24 after multiplication
    const arith_uint256 maxSafe = (~arith_uint256(0)) >> 24;
    arith_uint256 prod = kDiff1;
    // Scale down first by 2^24, then multiply by num
    prod >>= 24;
    if (num > 1 && prod > (~arith_uint256(0)) / arith_uint256(num)) {
        return ~arith_uint256(0);
    }
    prod *= arith_uint256(num);
    (void)maxSafe;
    return prod;
}

void BuildStratumHeader80(const std::vector<uint8_t> &coinb1,
                          const std::vector<uint8_t> &extraNonce1,
                          const std::vector<uint8_t> &extraNonce2,
                          const std::vector<uint8_t> &coinb2,
                          const std::vector<uint256> &merkleBranch,
                          const uint8_t prevHashWire[32],
                          uint32_t version,
                          uint32_t nBits,
                          uint32_t nTime,
                          uint32_t nonce,
                          uint8_t outHeader[80]) {
    std::vector<uint8_t> coinbase;
    coinbase.reserve(coinb1.size() + extraNonce1.size() + extraNonce2.size() + coinb2.size());
    coinbase.insert(coinbase.end(), coinb1.begin(), coinb1.end());
    coinbase.insert(coinbase.end(), extraNonce1.begin(), extraNonce1.end());
    coinbase.insert(coinbase.end(), extraNonce2.begin(), extraNonce2.end());
    coinbase.insert(coinbase.end(), coinb2.begin(), coinb2.end());

    uint256 merkle = ComputeDoubleSha256(coinbase.data(), coinbase.size());
    for (const uint256 &branch : merkleBranch) {
        uint8_t concat[64];
        std::memcpy(concat, merkle.begin(), 32);
        std::memcpy(concat + 32, branch.begin(), 32);
        merkle = ComputeDoubleSha256(concat, 64);
    }

    WriteLE32(outHeader + 0, version);
    std::memcpy(outHeader + 4, prevHashWire, 32);
    std::memcpy(outHeader + 36, merkle.begin(), 32);
    WriteLE32(outHeader + 68, nTime);
    WriteLE32(outHeader + 72, nBits);
    WriteLE32(outHeader + 76, nonce);
}

#ifdef _WIN32
// Minimal dynamic OpenCL 1.2 bindings (no compile-time OpenCL SDK needed)
using cl_int_t = int32_t;
using cl_uint_t = uint32_t;
using cl_ulong_t = uint64_t;
using cl_bitfield_t = uint64_t;
using cl_platform_id_t = void *;
using cl_device_id_t = void *;
using cl_context_t = void *;
using cl_command_queue_t = void *;
using cl_program_t = void *;
using cl_kernel_t = void *;
using cl_mem_t = void *;

constexpr cl_bitfield_t CL_DEVICE_TYPE_GPU_VAL = (1ULL << 2);
constexpr cl_uint_t CL_DEVICE_NAME_VAL = 0x102B;
constexpr cl_uint_t CL_DEVICE_VENDOR_VAL = 0x102C;
constexpr cl_uint_t CL_DEVICE_MAX_COMPUTE_UNITS_VAL = 0x1002;
constexpr cl_uint_t CL_PROGRAM_BUILD_LOG_VAL = 0x1183;
constexpr cl_bitfield_t CL_MEM_READ_ONLY_VAL = (1ULL << 2);
constexpr cl_bitfield_t CL_MEM_WRITE_ONLY_VAL = (1ULL << 1);
constexpr cl_bitfield_t CL_MEM_READ_WRITE_VAL = (1ULL << 0);
constexpr cl_bitfield_t CL_MEM_COPY_HOST_PTR_VAL = (1ULL << 5);

struct OpenCLApi {
    HMODULE dll{nullptr};
    cl_int_t(__stdcall *clGetPlatformIDs)(cl_uint_t, cl_platform_id_t *, cl_uint_t *) = nullptr;
    cl_int_t(__stdcall *clGetDeviceIDs)(cl_platform_id_t, cl_bitfield_t, cl_uint_t, cl_device_id_t *, cl_uint_t *) = nullptr;
    cl_int_t(__stdcall *clGetDeviceInfo)(cl_device_id_t, cl_uint_t, size_t, void *, size_t *) = nullptr;
    cl_context_t(__stdcall *clCreateContext)(const intptr_t *, cl_uint_t, const cl_device_id_t *, void *, void *, cl_int_t *) = nullptr;
    cl_command_queue_t(__stdcall *clCreateCommandQueue)(cl_context_t, cl_device_id_t, cl_bitfield_t, cl_int_t *) = nullptr;
    cl_program_t(__stdcall *clCreateProgramWithSource)(cl_context_t, cl_uint_t, const char **, const size_t *, cl_int_t *) = nullptr;
    cl_int_t(__stdcall *clBuildProgram)(cl_program_t, cl_uint_t, const cl_device_id_t *, const char *, void *, void *) = nullptr;
    cl_int_t(__stdcall *clGetProgramBuildInfo)(cl_program_t, cl_device_id_t, cl_uint_t, size_t, void *, size_t *) = nullptr;
    cl_kernel_t(__stdcall *clCreateKernel)(cl_program_t, const char *, cl_int_t *) = nullptr;
    cl_mem_t(__stdcall *clCreateBuffer)(cl_context_t, cl_bitfield_t, size_t, void *, cl_int_t *) = nullptr;
    cl_int_t(__stdcall *clSetKernelArg)(cl_kernel_t, cl_uint_t, size_t, const void *) = nullptr;
    cl_int_t(__stdcall *clEnqueueWriteBuffer)(cl_command_queue_t, cl_mem_t, cl_uint_t, size_t, size_t, const void *, cl_uint_t, const void *, void *) = nullptr;
    cl_int_t(__stdcall *clEnqueueNDRangeKernel)(cl_command_queue_t, cl_kernel_t, cl_uint_t, const size_t *, const size_t *, const size_t *, cl_uint_t, const void *, void *) = nullptr;
    cl_int_t(__stdcall *clEnqueueReadBuffer)(cl_command_queue_t, cl_mem_t, cl_uint_t, size_t, size_t, void *, cl_uint_t, const void *, void *) = nullptr;
    cl_int_t(__stdcall *clFinish)(cl_command_queue_t) = nullptr;
    cl_int_t(__stdcall *clReleaseMemObject)(cl_mem_t) = nullptr;
    cl_int_t(__stdcall *clReleaseKernel)(cl_kernel_t) = nullptr;
    cl_int_t(__stdcall *clReleaseProgram)(cl_program_t) = nullptr;
    cl_int_t(__stdcall *clReleaseCommandQueue)(cl_command_queue_t) = nullptr;
    cl_int_t(__stdcall *clReleaseContext)(cl_context_t) = nullptr;

    bool load() {
        dll = LoadLibraryA("OpenCL.dll");
        if (!dll) {
            return false;
        }
        auto sym = [this](const char *name) -> void * {
            return reinterpret_cast<void *>(GetProcAddress(dll, name));
        };
        clGetPlatformIDs = reinterpret_cast<decltype(clGetPlatformIDs)>(sym("clGetPlatformIDs"));
        clGetDeviceIDs = reinterpret_cast<decltype(clGetDeviceIDs)>(sym("clGetDeviceIDs"));
        clGetDeviceInfo = reinterpret_cast<decltype(clGetDeviceInfo)>(sym("clGetDeviceInfo"));
        clCreateContext = reinterpret_cast<decltype(clCreateContext)>(sym("clCreateContext"));
        clCreateCommandQueue = reinterpret_cast<decltype(clCreateCommandQueue)>(sym("clCreateCommandQueue"));
        clCreateProgramWithSource = reinterpret_cast<decltype(clCreateProgramWithSource)>(sym("clCreateProgramWithSource"));
        clBuildProgram = reinterpret_cast<decltype(clBuildProgram)>(sym("clBuildProgram"));
        clGetProgramBuildInfo = reinterpret_cast<decltype(clGetProgramBuildInfo)>(sym("clGetProgramBuildInfo"));
        clCreateKernel = reinterpret_cast<decltype(clCreateKernel)>(sym("clCreateKernel"));
        clCreateBuffer = reinterpret_cast<decltype(clCreateBuffer)>(sym("clCreateBuffer"));
        clSetKernelArg = reinterpret_cast<decltype(clSetKernelArg)>(sym("clSetKernelArg"));
        clEnqueueWriteBuffer = reinterpret_cast<decltype(clEnqueueWriteBuffer)>(sym("clEnqueueWriteBuffer"));
        clEnqueueNDRangeKernel = reinterpret_cast<decltype(clEnqueueNDRangeKernel)>(sym("clEnqueueNDRangeKernel"));
        clEnqueueReadBuffer = reinterpret_cast<decltype(clEnqueueReadBuffer)>(sym("clEnqueueReadBuffer"));
        clFinish = reinterpret_cast<decltype(clFinish)>(sym("clFinish"));
        clReleaseMemObject = reinterpret_cast<decltype(clReleaseMemObject)>(sym("clReleaseMemObject"));
        clReleaseKernel = reinterpret_cast<decltype(clReleaseKernel)>(sym("clReleaseKernel"));
        clReleaseProgram = reinterpret_cast<decltype(clReleaseProgram)>(sym("clReleaseProgram"));
        clReleaseCommandQueue = reinterpret_cast<decltype(clReleaseCommandQueue)>(sym("clReleaseCommandQueue"));
        clReleaseContext = reinterpret_cast<decltype(clReleaseContext)>(sym("clReleaseContext"));

        return clGetPlatformIDs && clGetDeviceIDs && clGetDeviceInfo && clCreateContext &&
               clCreateCommandQueue && clCreateProgramWithSource && clBuildProgram &&
               clCreateKernel && clCreateBuffer && clSetKernelArg &&
               clEnqueueWriteBuffer && clEnqueueNDRangeKernel && clEnqueueReadBuffer &&
               clFinish && clReleaseMemObject && clReleaseKernel && clReleaseProgram &&
               clReleaseCommandQueue && clReleaseContext;
    }

    ~OpenCLApi() {
        if (dll) {
            FreeLibrary(dll);
        }
    }
};

const char *kSha256tOpenCLSource = R"CL(
__constant uint K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint rotr(uint x, uint n) { return (x >> n) | (x << (32u - n)); }

void sha256_compress(uint state[8], const uint w_in[16]) {
    uint w[64];
    for (int i = 0; i < 16; ++i) w[i] = w_in[i];
    for (int i = 16; i < 64; ++i) {
        uint s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint a = state[0], b = state[1], c = state[2], d = state[3];
    uint e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint ch = (e & f) ^ ((~e) & g);
        uint temp1 = h + S1 + ch + K[i] + w[i];
        uint S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

inline void sha256_init(uint s[8]) {
    s[0] = 0x6a09e667u; s[1] = 0xbb67ae85u; s[2] = 0x3c6ef372u; s[3] = 0xa54ff53au;
    s[4] = 0x510e527fu; s[5] = 0x9b05688cu; s[6] = 0x1f83d9abu; s[7] = 0x5be0cd19u;
}

inline uint bswap32(uint v) {
    return ((v & 0xffu) << 24) | ((v & 0xff00u) << 8) | ((v & 0xff0000u) >> 8) | ((v >> 24) & 0xffu);
}

__kernel void search_sha256t(__global const uint *midstateBE,
                               __global const uint *tailWordsBE,
                               __global const uint *targetWordsLE,
                               uint startNonce,
                               __global volatile uint *outNonce) {
    uint gid = get_global_id(0);
    uint nonce = startNonce + gid;

    // Round 1 block 1 using precomputed CPU midstate for header bytes 0..63
    uint s1[8];
    for (int i = 0; i < 8; ++i) s1[i] = midstateBE[i];

    uint b1[16];
    b1[0] = tailWordsBE[0];
    b1[1] = tailWordsBE[1];
    b1[2] = tailWordsBE[2];
    b1[3] = bswap32(nonce);
    b1[4] = 0x80000000u;
    for (int i = 5; i < 15; ++i) b1[i] = 0u;
    b1[15] = 640u;
    sha256_compress(s1, b1);

    // Round 2: 32 bytes (s1[0..7])
    uint s2[8];
    sha256_init(s2);
    uint b2[16];
    for (int i = 0; i < 8; ++i) b2[i] = s1[i];
    b2[8] = 0x80000000u;
    for (int i = 9; i < 15; ++i) b2[i] = 0u;
    b2[15] = 256u;
    sha256_compress(s2, b2);

    // Round 3: 32 bytes (s2[0..7])
    uint s3[8];
    sha256_init(s3);
    for (int i = 0; i < 8; ++i) b2[i] = s2[i];
    b2[8] = 0x80000000u;
    for (int i = 9; i < 15; ++i) b2[i] = 0u;
    b2[15] = 256u;
    sha256_compress(s3, b2);

    // Compare hash (little-endian uint256: bswap32(s3[w]) is LE word w)
    for (int w = 7; w >= 0; --w) {
        uint hw = bswap32(s3[w]);
        uint tw = targetWordsLE[w];
        if (hw < tw) {
            atomic_cmpxchg(outNonce, 0xffffffffu, nonce);
            return;
        }
        if (hw > tw) {
            return;
        }
    }
    atomic_cmpxchg(outNonce, 0xffffffffu, nonce);
}
)CL";

struct WinmmTimerGuard {
    HMODULE winmm{nullptr};
    using PeriodFn = UINT(__stdcall *)(UINT);
    PeriodFn endFn{nullptr};
    WinmmTimerGuard() {
        winmm = LoadLibraryA("winmm.dll");
        if (winmm) {
            auto beginFn = reinterpret_cast<PeriodFn>(GetProcAddress(winmm, "timeBeginPeriod"));
            endFn = reinterpret_cast<PeriodFn>(GetProcAddress(winmm, "timeEndPeriod"));
            if (beginFn) beginFn(1);
        }
    }
    ~WinmmTimerGuard() {
        if (endFn) endFn(1);
        if (winmm) FreeLibrary(winmm);
    }
};
#endif

} // namespace

// --- StratumClient ---

void MiningEngine::StratumClient::triggerReconnectOrFallback(const QString &reason) {
    if (!active) return;
    if (connectTimer) {
        connectTimer->stop();
    }
    if (!usingLocalFallback && !authorized && !IsLoopbackHost(host)) {
        usingLocalFallback = true;
        primaryError = reason;
        activeHost = QStringLiteral("127.0.0.1");
        const QString msg = QStringLiteral("Pool %1:%2 unreachable (%3); trying local pool 127.0.0.1:%2...")
                                .arg(host)
                                .arg(port)
                                .arg(reason);
        if (algo == ALGO_YESPOWER) {
            owner->setCpuStatus(msg);
        } else {
            owner->setGpuStatus(msg);
        }
        rxBuf.clear();
        authorized = false;
        if (socket) {
            socket->abort();
            if (connectTimer) {
                connectTimer->start(6000);
            }
            socket->connectToHost(activeHost, port);
        }
        return;
    }

    const QString displayReason = !primaryError.isEmpty() ? primaryError : reason;
    primaryError.clear();
    usingLocalFallback = false;
    activeHost = host;
    const QString msg = QStringLiteral("Pool %1:%2 unreachable (%3) — retrying...")
                            .arg(host)
                            .arg(port)
                            .arg(displayReason);
    if (algo == ALGO_YESPOWER) {
        owner->setCpuStatus(msg);
    } else {
        owner->setGpuStatus(msg);
    }
    if (reconnectTimer && !reconnectTimer->isActive()) {
        reconnectTimer->start(4000);
    }
}

void MiningEngine::StratumClient::connectSocket() {
    if (!socket) {
        socket = new QTcpSocket(owner);
        QObject::connect(socket, &QTcpSocket::connected, owner, [this]() { onConnected(); });
        QObject::connect(socket, &QTcpSocket::readyRead, owner, [this]() { onReadyRead(); });
        QObject::connect(socket, &QTcpSocket::disconnected, owner, [this]() { onDisconnected(); });
        QObject::connect(socket, &QTcpSocket::errorOccurred, owner, [this](QAbstractSocket::SocketError) {
            if (active) {
                triggerReconnectOrFallback(socket ? socket->errorString() : QStringLiteral("Socket error"));
            }
        });
    }
    if (!connectTimer) {
        connectTimer = new QTimer(owner);
        connectTimer->setSingleShot(true);
        QObject::connect(connectTimer, &QTimer::timeout, owner, [this]() {
            if (active && socket && socket->state() != QAbstractSocket::ConnectedState) {
                socket->abort();
                triggerReconnectOrFallback(QStringLiteral("Connection timeout"));
            }
        });
    }
    if (!reconnectTimer) {
        reconnectTimer = new QTimer(owner);
        reconnectTimer->setSingleShot(true);
        QObject::connect(reconnectTimer, &QTimer::timeout, owner, [this]() {
            if (active && socket && socket->state() == QAbstractSocket::UnconnectedState) {
                rxBuf.clear();
                authorized = false;
                if (connectTimer) {
                    connectTimer->start(6000);
                }
                socket->connectToHost(activeHost.isEmpty() ? host : activeHost, port);
            }
        });
    }
    rxBuf.clear();
    authorized = false;
    usingLocalFallback = false;
    primaryError.clear();
    activeHost = host;
    subscribeId = -1;
    authorizeId = -1;
    lastRejectReason.clear();
    nextId = 1;
    socket->abort();
    connectTimer->start(6000);
    socket->connectToHost(activeHost, port);
}

void MiningEngine::StratumClient::disconnectSocket() {
    active = false;
    if (connectTimer) {
        connectTimer->stop();
    }
    if (reconnectTimer) {
        reconnectTimer->stop();
    }
    if (socket) {
        socket->abort();
    }
    std::lock_guard<std::mutex> lock(jobMutex);
    currentJob = StratumJob{};
}

void MiningEngine::StratumClient::sendLine(const QByteArray &jsonLine) {
    if (socket && socket->state() == QAbstractSocket::ConnectedState) {
        socket->write(jsonLine);
        socket->write("\n");
        socket->flush();
    }
}

void MiningEngine::StratumClient::onConnected() {
    if (!active) return;
    if (connectTimer) {
        connectTimer->stop();
    }
    rxBuf.clear();
    authorized = false;
    primaryError.clear();
    const QString shownHost = activeHost.isEmpty() ? host : activeHost;
    if (algo == ALGO_YESPOWER) {
        owner->setCpuStatus(QStringLiteral("Connected to %1:%2 (subscribing...)").arg(shownHost).arg(port));
    } else {
        owner->setGpuStatus(QStringLiteral("Connected to %1:%2 (subscribing...)").arg(shownHost).arg(port));
    }
    subscribeId = nextId++;
    QJsonObject sub;
    sub.insert(QStringLiteral("id"), subscribeId);
    sub.insert(QStringLiteral("method"), QStringLiteral("mining.subscribe"));
    sub.insert(QStringLiteral("params"),
               QJsonArray{QStringLiteral("BitcoinPlusQt/%1.%2.%3")
                              .arg(CLIENT_VERSION_MAJOR)
                              .arg(CLIENT_VERSION_MINOR)
                              .arg(CLIENT_VERSION_REVISION)});
    sendLine(QJsonDocument(sub).toJson(QJsonDocument::Compact));

    authorizeId = nextId++;
    QJsonObject auth;
    auth.insert(QStringLiteral("id"), authorizeId);
    auth.insert(QStringLiteral("method"), QStringLiteral("mining.authorize"));
    auth.insert(QStringLiteral("params"), QJsonArray{user, QStringLiteral("x")});
    sendLine(QJsonDocument(auth).toJson(QJsonDocument::Compact));
}

void MiningEngine::StratumClient::onDisconnected() {
    if (connectTimer) {
        connectTimer->stop();
    }
    authorized = false;
    {
        std::lock_guard<std::mutex> lock(jobMutex);
        currentJob.valid = false;
    }
    if (active) {
        triggerReconnectOrFallback(QStringLiteral("Disconnected from pool"));
    }
}

void MiningEngine::StratumClient::onReadyRead() {
    if (!socket) return;
    rxBuf.append(socket->readAll());
    int nlIdx = -1;
    while ((nlIdx = rxBuf.indexOf('\n')) >= 0) {
        QByteArray line = rxBuf.left(nlIdx).trimmed();
        rxBuf.remove(0, nlIdx + 1);
        if (!line.isEmpty()) {
            handleMessage(line);
        }
    }
}

void MiningEngine::StratumClient::handleMessage(const QByteArray &line) {
    QJsonParseError err{};
    QJsonDocument doc = QJsonDocument::fromJson(line, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return;
    }
    QJsonObject obj = doc.object();
    const QString method = obj.value(QStringLiteral("method")).toString();

    if (method == QStringLiteral("mining.set_difficulty")) {
        const QJsonArray params = obj.value(QStringLiteral("params")).toArray();
        if (!params.isEmpty()) {
            difficulty = params.at(0).toDouble(1.0);
            std::lock_guard<std::mutex> lock(jobMutex);
            currentJob.difficulty = difficulty;
        }
        return;
    }

    if (method == QStringLiteral("mining.notify")) {
        const QJsonArray params = obj.value(QStringLiteral("params")).toArray();
        if (params.size() < 8) return;

        StratumJob job;
        job.jobId = params.at(0).toString();
        std::vector<uint8_t> prevSwap = HexToBytes(params.at(1).toString());
        if (prevSwap.size() != 32) return;
        // Stratum prevhash consists of eight 32-bit words in block-wire order,
        // each serialized as big-endian hex; swap bytes within each 32-bit word only.
        for (int w = 0; w < 8; ++w) {
            job.prevHashWire[w * 4 + 0] = prevSwap[w * 4 + 3];
            job.prevHashWire[w * 4 + 1] = prevSwap[w * 4 + 2];
            job.prevHashWire[w * 4 + 2] = prevSwap[w * 4 + 1];
            job.prevHashWire[w * 4 + 3] = prevSwap[w * 4 + 0];
        }
        job.coinb1 = HexToBytes(params.at(2).toString());
        job.coinb2 = HexToBytes(params.at(3).toString());

        const QJsonArray merkleArr = params.at(4).toArray();
        job.merkleBranch.reserve(merkleArr.size());
        for (const QJsonValue &v : merkleArr) {
            std::vector<uint8_t> mb = HexToBytes(v.toString());
            if (mb.size() == 32) {
                uint256 u;
                std::memcpy(u.begin(), mb.data(), 32);
                job.merkleBranch.push_back(u);
            }
        }

        bool ok = false;
        job.version = params.at(5).toString().toUInt(&ok, 16);
        job.nBits = params.at(6).toString().toUInt(&ok, 16);
        job.nTime = params.at(7).toString().toUInt(&ok, 16);
        job.difficulty = difficulty;
        job.extraNonce1 = extraNonce1;
        job.extraNonce2Size = extraNonce2Size;
        job.seq = ++jobSeq;
        job.valid = !extraNonce1.empty();

        {
            std::lock_guard<std::mutex> lock(jobMutex);
            currentJob = std::move(job);
        }
        return;
    }

    // Response to subscribe / authorize / submit
    const int msgId = obj.value(QStringLiteral("id")).toInt(-1);
    const QJsonValue resVal = obj.value(QStringLiteral("result"));
    const QJsonValue errVal = obj.value(QStringLiteral("error"));

    if (msgId == subscribeId && resVal.isArray()) {
        const QJsonArray arr = resVal.toArray();
        if (arr.size() >= 3) {
            extraNonce1 = HexToBytes(arr.at(1).toString());
            extraNonce2Size = std::clamp(arr.at(2).toInt(4), 1, 8);
            std::lock_guard<std::mutex> lock(jobMutex);
            currentJob.extraNonce1 = extraNonce1;
            currentJob.extraNonce2Size = extraNonce2Size;
            if (!currentJob.jobId.isEmpty() && !extraNonce1.empty()) {
                currentJob.valid = true;
            }
        }
        return;
    }

    if (msgId == authorizeId) {
        const QString shownHost = activeHost.isEmpty() ? host : activeHost;
        if (resVal.toBool(false)) {
            authorized = true;
            const QString statusMsg = usingLocalFallback
                                          ? QStringLiteral("Mining local pool 127.0.0.1:%1 (Authorized · Live on stratumplus.org)").arg(port)
                                          : QStringLiteral("Mining %1:%2 (Authorized)").arg(shownHost).arg(port);
            if (algo == ALGO_YESPOWER) {
                owner->setCpuStatus(statusMsg);
            } else {
                owner->setGpuStatus(statusMsg);
            }
        } else {
            const QString reason = ExtractStratumError(errVal, QStringLiteral("Authorization rejected"));
            if (algo == ALGO_YESPOWER) {
                owner->setCpuStatus(QStringLiteral("Auth error: %1").arg(reason));
            } else {
                owner->setGpuStatus(QStringLiteral("Auth error: %1").arg(reason));
            }
        }
        return;
    }

    if (msgId > 0 && msgId != subscribeId && msgId != authorizeId) {
        if (resVal.toBool(false) && (errVal.isNull() || errVal.isUndefined())) {
            const bool hadReject = !lastRejectReason.isEmpty();
            lastRejectReason.clear();
            if (hadReject) {
                const QString shownHost = activeHost.isEmpty() ? host : activeHost;
                const QString okMsg = usingLocalFallback
                                          ? QStringLiteral("Mining local pool 127.0.0.1:%1 (Authorized · Live on stratumplus.org)").arg(port)
                                          : QStringLiteral("Mining %1:%2 (Authorized)").arg(shownHost).arg(port);
                if (algo == ALGO_YESPOWER) {
                    owner->setCpuStatus(okMsg);
                } else {
                    owner->setGpuStatus(okMsg);
                }
            }
            if (algo == ALGO_YESPOWER) {
                owner->m_cpuAccepted.fetch_add(1);
            } else {
                owner->m_gpuAccepted.fetch_add(1);
            }
        } else {
            lastRejectReason = ExtractStratumError(errVal, QStringLiteral("Share rejected"));
            const QString shownHost = activeHost.isEmpty() ? host : activeHost;
            const QString rejMsg = QStringLiteral("Mining %1:%2 (Last share rejected: %3)")
                                       .arg(shownHost)
                                       .arg(port)
                                       .arg(lastRejectReason);
            if (algo == ALGO_YESPOWER) {
                owner->m_cpuRejected.fetch_add(1);
                owner->setCpuStatus(rejMsg);
            } else {
                owner->m_gpuRejected.fetch_add(1);
                owner->setGpuStatus(rejMsg);
            }
        }
    }
}

void MiningEngine::StratumClient::submitShare(const QString &jobId,
                                              const QString &extraNonce2Hex,
                                              uint32_t nTime,
                                              uint32_t nonce) {
    if (!active || !socket || socket->state() != QAbstractSocket::ConnectedState) {
        return;
    }
    QJsonObject req;
    req.insert(QStringLiteral("id"), nextId++);
    req.insert(QStringLiteral("method"), QStringLiteral("mining.submit"));
    req.insert(QStringLiteral("params"), QJsonArray{
        user,
        jobId,
        extraNonce2Hex,
        QStringLiteral("%1").arg(nTime, 8, 16, QLatin1Char('0')),
        QStringLiteral("%1").arg(nonce, 8, 16, QLatin1Char('0')),
    });
    sendLine(QJsonDocument(req).toJson(QJsonDocument::Compact));
}

// --- MiningEngine ---

MiningEngine::MiningEngine(QObject *parent) : QObject(parent) {
    m_sampleTimer = new QTimer(this);
    connect(m_sampleTimer, &QTimer::timeout, this, &MiningEngine::sampleHashrates);
    m_sampleTimer->start(1000);
}

MiningEngine::~MiningEngine() {
    stopCpu();
    stopGpu();
}

int MiningEngine::maxCpuCores() {
    unsigned int hw = std::thread::hardware_concurrency();
    return hw == 0 ? 4 : static_cast<int>(hw);
}

std::vector<MiningEngine::OpenCLDeviceInfo> MiningEngine::enumerateOpenCLDevices() {
    std::vector<OpenCLDeviceInfo> result;
#ifdef _WIN32
    OpenCLApi api;
    if (!api.load()) {
        return result;
    }
    cl_uint_t numPlatforms = 0;
    if (api.clGetPlatformIDs(0, nullptr, &numPlatforms) != 0 || numPlatforms == 0) {
        return result;
    }
    std::vector<cl_platform_id_t> platforms(numPlatforms);
    if (api.clGetPlatformIDs(numPlatforms, platforms.data(), nullptr) != 0) {
        return result;
    }
    int globalIdx = 0;
    for (cl_platform_id_t pid : platforms) {
        cl_uint_t numDevices = 0;
        if (api.clGetDeviceIDs(pid, CL_DEVICE_TYPE_GPU_VAL, 0, nullptr, &numDevices) != 0 || numDevices == 0) {
            continue;
        }
        std::vector<cl_device_id_t> devices(numDevices);
        if (api.clGetDeviceIDs(pid, CL_DEVICE_TYPE_GPU_VAL, numDevices, devices.data(), nullptr) != 0) {
            continue;
        }
        for (cl_device_id_t did : devices) {
            char nameBuf[256]{};
            char vendorBuf[256]{};
            cl_uint_t cu = 0;
            api.clGetDeviceInfo(did, CL_DEVICE_NAME_VAL, sizeof(nameBuf) - 1, nameBuf, nullptr);
            api.clGetDeviceInfo(did, CL_DEVICE_VENDOR_VAL, sizeof(vendorBuf) - 1, vendorBuf, nullptr);
            api.clGetDeviceInfo(did, CL_DEVICE_MAX_COMPUTE_UNITS_VAL, sizeof(cu), &cu, nullptr);
            OpenCLDeviceInfo info;
            info.index = globalIdx++;
            info.name = QString::fromUtf8(nameBuf).trimmed();
            info.vendor = QString::fromUtf8(vendorBuf).trimmed();
            info.computeUnits = cu;
            result.push_back(std::move(info));
        }
    }
#endif
    return result;
}

void MiningEngine::setCpuCores(int cores) {
    m_cpuCores.store(std::clamp(cores, 1, maxCpuCores()));
}

void MiningEngine::setGpuUtilization(int percent) {
    m_gpuUtilPercent.store(std::clamp(percent, 10, 100));
}

void MiningEngine::setCpuStatus(const QString &status) {
    std::lock_guard<std::mutex> lock(m_cpuStatusMutex);
    m_cpuStatus = status;
}

void MiningEngine::setGpuStatus(const QString &status) {
    std::lock_guard<std::mutex> lock(m_gpuStatusMutex);
    m_gpuStatus = status;
}

MiningEngine::Stats MiningEngine::cpuStats() const {
    Stats s;
    s.running = m_cpuRunning.load();
    {
        std::lock_guard<std::mutex> lock(m_cpuStatusMutex);
        s.status = m_cpuStatus;
    }
    s.hashrate = m_cpuHashrate;
    s.acceptedShares = m_cpuAccepted.load();
    s.rejectedShares = m_cpuRejected.load();
    s.blocksFound = m_cpuBlocks.load();
    return s;
}

MiningEngine::Stats MiningEngine::gpuStats() const {
    Stats s;
    s.running = m_gpuRunning.load();
    {
        std::lock_guard<std::mutex> lock(m_gpuStatusMutex);
        s.status = m_gpuStatus;
    }
    s.hashrate = m_gpuHashrate;
    s.acceptedShares = m_gpuAccepted.load();
    s.rejectedShares = m_gpuRejected.load();
    s.blocksFound = m_gpuBlocks.load();
    return s;
}

void MiningEngine::sampleHashrates() {
    const int64_t nowMs = QDateTime::currentMSecsSinceEpoch();
    auto updateWindow = [nowMs](bool running,
                                std::atomic<uint64_t> &counter,
                                std::deque<HashSample> &samples,
                                double &outRate) {
        if (!running) {
            samples.clear();
            outRate = 0.0;
            return;
        }
        const uint64_t total = counter.load(std::memory_order_relaxed);
        samples.push_back(HashSample{nowMs, total});
        while (samples.size() > 2 && (nowMs - samples.front().timeMs) > 5000) {
            samples.pop_front();
        }
        if (samples.size() >= 2 && nowMs > samples.front().timeMs) {
            const double dt = static_cast<double>(nowMs - samples.front().timeMs) / 1000.0;
            const uint64_t delta = total >= samples.front().hashes ? (total - samples.front().hashes) : 0;
            outRate = static_cast<double>(delta) / dt;
        }
    };

    updateWindow(m_cpuRunning.load(), m_cpuHashes, m_cpuSamples, m_cpuHashrate);
    updateWindow(m_gpuRunning.load(), m_gpuHashes, m_gpuSamples, m_gpuHashrate);

    Q_EMIT statsUpdated();
}

bool MiningEngine::startCpu(TargetMode mode,
                            const QString &address,
                            const QString &worker,
                            const QString &poolHost,
                            quint16 poolPort,
                            int cores) {
    stopCpu();
    const CTxDestination dest = DecodeDestination(address.trimmed().toStdString(), GetConfig().GetChainParams());
    if (!IsValidDestination(dest)) {
        setCpuStatus(QStringLiteral("Invalid BPLUS payout address"));
        Q_EMIT statsUpdated();
        return false;
    }

    m_cpuMode = mode;
    m_cpuAddress = address.trimmed();
    m_cpuCores.store(std::clamp(cores, 1, maxCpuCores()));
    m_cpuHashes.store(0);
    m_cpuSamples.clear();
    m_cpuSamples.push_back(HashSample{QDateTime::currentMSecsSinceEpoch(), 0});
    m_cpuRunning.store(true);

    if (mode == TargetMode::PoolStratum) {
        m_cpuStratum = std::make_unique<StratumClient>();
        m_cpuStratum->owner = this;
        m_cpuStratum->algo = ALGO_YESPOWER;
        m_cpuStratum->host = poolHost.trimmed();
        m_cpuStratum->port = poolPort;
        m_cpuStratum->user = worker.trimmed().isEmpty()
                                 ? m_cpuAddress
                                 : QStringLiteral("%1.%2").arg(m_cpuAddress, worker.trimmed());
        m_cpuStratum->active = true;
        setCpuStatus(QStringLiteral("Connecting to %1:%2...").arg(m_cpuStratum->host).arg(poolPort));
        m_cpuStratum->connectSocket();
    } else {
        setCpuStatus(QStringLiteral("Solo CPU mining (Yespower) on local node"));
    }

    const int maxThreads = maxCpuCores();
    m_cpuThreads.reserve(maxThreads);
    for (int i = 0; i < maxThreads; ++i) {
        m_cpuThreads.emplace_back(&MiningEngine::cpuWorkerLoop, this, i);
    }

    Q_EMIT statsUpdated();
    return true;
}

void MiningEngine::stopCpu() {
    m_cpuRunning.store(false);
    for (std::thread &t : m_cpuThreads) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_cpuThreads.clear();
    if (m_cpuStratum) {
        m_cpuStratum->disconnectSocket();
        m_cpuStratum.reset();
    }
    m_cpuHashrate = 0.0;
    setCpuStatus(QStringLiteral("Stopped"));
    Q_EMIT statsUpdated();
}

void MiningEngine::cpuWorkerLoop(int threadIdx) {
    yespower_local_t ypLocal;
    yespower_bplus_mine_init(&ypLocal);

    const Config &config = GetConfig();
    const CChainParams &chainparams = config.GetChainParams();
    const CTxDestination dest = DecodeDestination(m_cpuAddress.toStdString(), chainparams);
    const CScript coinbaseScript = GetScriptForDestination(dest);

    uint32_t extraNonce2Counter = static_cast<uint32_t>(threadIdx) * 1000003U;
    unsigned int soloExtraNonce = static_cast<unsigned int>(threadIdx) * 10000U;

    while (m_cpuRunning.load() && !ShutdownRequested()) {
        if (threadIdx >= m_cpuCores.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            continue;
        }

        if (m_cpuMode == TargetMode::PoolStratum) {
            StratumJob job;
            if (m_cpuStratum) {
                std::lock_guard<std::mutex> lock(m_cpuStratum->jobMutex);
                job = m_cpuStratum->currentJob;
            }
            if (!job.valid) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }

            ++extraNonce2Counter;
            std::vector<uint8_t> en2(job.extraNonce2Size, 0);
            for (int b = 0; b < std::min<int>(4, job.extraNonce2Size); ++b) {
                en2[b] = static_cast<uint8_t>((extraNonce2Counter >> (b * 8)) & 0xffU);
            }
            const QString en2Hex = QByteArray(reinterpret_cast<const char *>(en2.data()),
                                              static_cast<int>(en2.size())).toHex();

            uint8_t hdr[80];
            BuildStratumHeader80(job.coinb1, job.extraNonce1, en2, job.coinb2, job.merkleBranch,
                                 job.prevHashWire, job.version, job.nBits, job.nTime, 0, hdr);

            const arith_uint256 shareTarget = ComputeShareTarget(job.difficulty, 65536.0);
            const arith_uint256 blockTarget = arith_uint256().SetCompact(job.nBits);

            uint32_t nonce = static_cast<uint32_t>(threadIdx) * 0x1000000U;
            for (int iter = 0; iter < 4096 && m_cpuRunning.load() && threadIdx < m_cpuCores.load() && !ShutdownRequested(); ++iter, ++nonce) {
                if ((iter & 0x0f) == 0 && m_cpuStratum) {
                    std::lock_guard<std::mutex> lock(m_cpuStratum->jobMutex);
                    if (m_cpuStratum->currentJob.seq != job.seq || !m_cpuStratum->currentJob.valid) {
                        break;
                    }
                }
                WriteLE32(hdr + 76, nonce);
                uint256 hashOut;
                if (yespower_bplus_mine_hash(&ypLocal, hdr, hashOut.begin()) != 0) {
                    continue;
                }
                m_cpuHashes.fetch_add(1, std::memory_order_relaxed);

                const arith_uint256 hv = UintToArith256(hashOut);
                if (hv <= shareTarget) {
                    if (hv <= blockTarget) {
                        m_cpuBlocks.fetch_add(1);
                    }
                    if (m_cpuStratum) {
                        QMetaObject::invokeMethod(this, [this, jid = job.jobId, en2Hex, nt = job.nTime, nonce]() {
                            if (m_cpuStratum && m_cpuStratum->active) {
                                m_cpuStratum->submitShare(jid, en2Hex, nt, nonce);
                            }
                        }, Qt::QueuedConnection);
                    }
                }
            }
        } else {
            // Solo to local node
            const CBlockIndex *pindexPrev = nullptr;
            std::unique_ptr<CBlockTemplate> tmpl;
            try {
                tmpl = BlockAssembler(config, g_mempool).CreateNewBlock(
                    coinbaseScript, 0.2, false, &pindexPrev, ALGO_YESPOWER);
            } catch (...) {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                continue;
            }
            if (!tmpl || !pindexPrev) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                continue;
            }
            CBlock *pblock = &tmpl->block;
            IncrementExtraNonce(pblock, pindexPrev, config, soloExtraNonce);

            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << static_cast<const CBlockHeader &>(*pblock);
            if (ss.size() != BLOCK_HEADER_SIZE) {
                continue;
            }
            uint8_t hdr[80];
            std::memcpy(hdr, ss.data(), 80);

            const arith_uint256 target = arith_uint256().SetCompact(pblock->nBits);
            const auto tmplStart = std::chrono::steady_clock::now();
            uint32_t nonce = static_cast<uint32_t>(threadIdx) * 0x1000000U;
            for (int iter = 0; iter < 65536 && m_cpuRunning.load() && threadIdx < m_cpuCores.load() && !ShutdownRequested(); ++iter, ++nonce) {
                if ((iter & 0x1f) == 0) {
                    {
                        LOCK(cs_main);
                        if (::ChainActive().Tip() != pindexPrev) {
                            break;
                        }
                    }
                    if (std::chrono::steady_clock::now() - tmplStart > std::chrono::seconds(30)) {
                        break;
                    }
                }
                WriteLE32(hdr + 76, nonce);
                uint256 hashOut;
                if (yespower_bplus_mine_hash(&ypLocal, hdr, hashOut.begin()) != 0) {
                    continue;
                }
                m_cpuHashes.fetch_add(1, std::memory_order_relaxed);
                if (UintToArith256(hashOut) <= target) {
                    pblock->nNonce = nonce;
                    std::shared_ptr<const CBlock> sharedBlock = std::make_shared<const CBlock>(*pblock);
                    if (ProcessNewBlock(config, sharedBlock, true, nullptr)) {
                        m_cpuBlocks.fetch_add(1);
                        m_cpuAccepted.fetch_add(1);
                    }
                    break;
                }
            }
        }
    }

    yespower_bplus_mine_free(&ypLocal);
}

bool MiningEngine::startGpu(TargetMode mode,
                            const QString &address,
                            const QString &worker,
                            const QString &poolHost,
                            quint16 poolPort,
                            int deviceIndex,
                            int utilizationPercent) {
    stopGpu();
    const CTxDestination dest = DecodeDestination(address.trimmed().toStdString(), GetConfig().GetChainParams());
    if (!IsValidDestination(dest)) {
        setGpuStatus(QStringLiteral("Invalid BPLUS payout address"));
        Q_EMIT statsUpdated();
        return false;
    }

    const auto devices = enumerateOpenCLDevices();
    if (devices.empty()) {
        setGpuStatus(QStringLiteral("No OpenCL GPU detected — use external GPU miner instructions below"));
        Q_EMIT statsUpdated();
        return false;
    }

    m_gpuMode = mode;
    m_gpuAddress = address.trimmed();
    m_gpuDeviceIndex.store(std::clamp(deviceIndex, 0, static_cast<int>(devices.size()) - 1));
    m_gpuUtilPercent.store(std::clamp(utilizationPercent, 10, 100));
    m_gpuHashes.store(0);
    m_gpuSamples.clear();
    m_gpuSamples.push_back(HashSample{QDateTime::currentMSecsSinceEpoch(), 0});
    m_gpuRunning.store(true);

    if (mode == TargetMode::PoolStratum) {
        m_gpuStratum = std::make_unique<StratumClient>();
        m_gpuStratum->owner = this;
        m_gpuStratum->algo = ALGO_SHA256T;
        m_gpuStratum->host = poolHost.trimmed();
        m_gpuStratum->port = poolPort;
        m_gpuStratum->user = worker.trimmed().isEmpty()
                                 ? m_gpuAddress
                                 : QStringLiteral("%1.%2").arg(m_gpuAddress, worker.trimmed());
        m_gpuStratum->active = true;
        setGpuStatus(QStringLiteral("Connecting to %1:%2...").arg(m_gpuStratum->host).arg(poolPort));
        m_gpuStratum->connectSocket();
    } else {
        setGpuStatus(QStringLiteral("Solo GPU mining (SHA-256t) on local node"));
    }

    m_gpuThread = std::thread(&MiningEngine::gpuWorkerLoop, this);
    Q_EMIT statsUpdated();
    return true;
}

void MiningEngine::stopGpu() {
    m_gpuRunning.store(false);
    if (m_gpuThread.joinable()) {
        m_gpuThread.join();
    }
    if (m_gpuStratum) {
        m_gpuStratum->disconnectSocket();
        m_gpuStratum.reset();
    }
    m_gpuHashrate = 0.0;
    setGpuStatus(QStringLiteral("Stopped"));
    Q_EMIT statsUpdated();
}

void MiningEngine::gpuWorkerLoop() {
#ifndef _WIN32
    setGpuStatus(QStringLiteral("OpenCL GPU mining in GUI is currently Windows-only; use external miner below"));
    m_gpuRunning.store(false);
    return;
#else
    OpenCLApi api;
    if (!api.load()) {
        setGpuStatus(QStringLiteral("OpenCL.dll not available — install GPU drivers or use external miner"));
        m_gpuRunning.store(false);
        return;
    }

    cl_uint_t numPlatforms = 0;
    if (api.clGetPlatformIDs(0, nullptr, &numPlatforms) != 0 || numPlatforms == 0) {
        setGpuStatus(QStringLiteral("No OpenCL platform found"));
        m_gpuRunning.store(false);
        return;
    }
    std::vector<cl_platform_id_t> platforms(numPlatforms);
    api.clGetPlatformIDs(numPlatforms, platforms.data(), nullptr);

    std::vector<cl_device_id_t> allDevices;
    for (cl_platform_id_t pid : platforms) {
        cl_uint_t numDev = 0;
        if (api.clGetDeviceIDs(pid, CL_DEVICE_TYPE_GPU_VAL, 0, nullptr, &numDev) == 0 && numDev > 0) {
            std::vector<cl_device_id_t> devs(numDev);
            if (api.clGetDeviceIDs(pid, CL_DEVICE_TYPE_GPU_VAL, numDev, devs.data(), nullptr) == 0) {
                allDevices.insert(allDevices.end(), devs.begin(), devs.end());
            }
        }
    }
    if (allDevices.empty()) {
        setGpuStatus(QStringLiteral("No OpenCL GPU devices found"));
        m_gpuRunning.store(false);
        return;
    }

    const int devIdx = std::clamp(m_gpuDeviceIndex.load(), 0, static_cast<int>(allDevices.size()) - 1);
    cl_device_id_t device = allDevices[devIdx];

    WinmmTimerGuard timerGuard;

    cl_int_t err = 0;
    cl_context_t ctx = api.clCreateContext(nullptr, 1, &device, nullptr, nullptr, &err);
    if (!ctx || err != 0) {
        setGpuStatus(QStringLiteral("Failed to create OpenCL context (%1)").arg(err));
        m_gpuRunning.store(false);
        return;
    }
    cl_command_queue_t queue = api.clCreateCommandQueue(ctx, device, 0, &err);
    const size_t srcLen = std::strlen(kSha256tOpenCLSource);
    cl_program_t prog = api.clCreateProgramWithSource(ctx, 1, &kSha256tOpenCLSource, &srcLen, &err);
    const cl_int_t buildRc = prog ? api.clBuildProgram(prog, 1, &device, "", nullptr, nullptr) : -1;
    if (!prog || buildRc != 0) {
        QString buildMsg = QStringLiteral("Failed to compile OpenCL SHA-256t kernel (%1)").arg(buildRc);
        if (prog && api.clGetProgramBuildInfo) {
            char logBuf[1024]{};
            size_t logRet = 0;
            if (api.clGetProgramBuildInfo(prog, device, CL_PROGRAM_BUILD_LOG_VAL, sizeof(logBuf) - 1, logBuf, &logRet) == 0 && logRet > 0) {
                const QString firstLine = QString::fromUtf8(logBuf).trimmed().section(QLatin1Char('\n'), 0, 0);
                if (!firstLine.isEmpty()) {
                    buildMsg = QStringLiteral("OpenCL kernel build failed: %1").arg(firstLine);
                }
            }
        }
        setGpuStatus(buildMsg);
        if (prog) api.clReleaseProgram(prog);
        if (queue) api.clReleaseCommandQueue(queue);
        api.clReleaseContext(ctx);
        m_gpuRunning.store(false);
        return;
    }
    cl_kernel_t kernel = api.clCreateKernel(prog, "search_sha256t", &err);
    cl_mem_t bufMidstate = api.clCreateBuffer(ctx, CL_MEM_READ_ONLY_VAL, 8 * sizeof(uint32_t), nullptr, &err);
    cl_mem_t bufTail = api.clCreateBuffer(ctx, CL_MEM_READ_ONLY_VAL, 3 * sizeof(uint32_t), nullptr, &err);
    cl_mem_t bufTarget = api.clCreateBuffer(ctx, CL_MEM_READ_ONLY_VAL, 8 * sizeof(uint32_t), nullptr, &err);
    cl_mem_t bufOut = api.clCreateBuffer(ctx, CL_MEM_READ_WRITE_VAL, sizeof(uint32_t), nullptr, &err);

    if (!queue || !kernel || !bufMidstate || !bufTail || !bufTarget || !bufOut) {
        setGpuStatus(QStringLiteral("Failed to allocate OpenCL GPU buffers"));
        if (bufOut) api.clReleaseMemObject(bufOut);
        if (bufTarget) api.clReleaseMemObject(bufTarget);
        if (bufTail) api.clReleaseMemObject(bufTail);
        if (bufMidstate) api.clReleaseMemObject(bufMidstate);
        if (kernel) api.clReleaseKernel(kernel);
        api.clReleaseProgram(prog);
        if (queue) api.clReleaseCommandQueue(queue);
        api.clReleaseContext(ctx);
        m_gpuRunning.store(false);
        return;
    }

    const Config &config = GetConfig();
    const CChainParams &chainparams = config.GetChainParams();
    const CTxDestination dest = DecodeDestination(m_gpuAddress.toStdString(), chainparams);
    const CScript coinbaseScript = GetScriptForDestination(dest);

    uint32_t extraNonce2Counter = 0;
    unsigned int soloExtraNonce = 0;
    size_t batchSize = 1u << 22; // ~4.19M initial hashes, auto-tuned for ~40-180ms kernel launches
    bool openclError = false;

    while (m_gpuRunning.load() && !ShutdownRequested() && !openclError) {
        uint8_t hdr[80]{};
        arith_uint256 shareTarget;
        arith_uint256 blockTarget;
        QString jobId;
        QString en2Hex;
        uint32_t jobTime = 0;
        std::unique_ptr<CBlockTemplate> soloTmpl;
        const CBlockIndex *soloPrev = nullptr;

        if (m_gpuMode == TargetMode::PoolStratum) {
            StratumJob job;
            if (m_gpuStratum) {
                std::lock_guard<std::mutex> lock(m_gpuStratum->jobMutex);
                job = m_gpuStratum->currentJob;
            }
            if (!job.valid) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            ++extraNonce2Counter;
            std::vector<uint8_t> en2(job.extraNonce2Size, 0);
            for (int b = 0; b < std::min<int>(4, job.extraNonce2Size); ++b) {
                en2[b] = static_cast<uint8_t>((extraNonce2Counter >> (b * 8)) & 0xffU);
            }
            en2Hex = QByteArray(reinterpret_cast<const char *>(en2.data()),
                                static_cast<int>(en2.size())).toHex();
            BuildStratumHeader80(job.coinb1, job.extraNonce1, en2, job.coinb2, job.merkleBranch,
                                 job.prevHashWire, job.version, job.nBits, job.nTime, 0, hdr);
            shareTarget = ComputeShareTarget(job.difficulty, 1.0);
            blockTarget = arith_uint256().SetCompact(job.nBits);
            jobId = job.jobId;
            jobTime = job.nTime;
        } else {
            try {
                soloTmpl = BlockAssembler(config, g_mempool).CreateNewBlock(
                    coinbaseScript, 0.2, false, &soloPrev, ALGO_SHA256T);
            } catch (...) {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                continue;
            }
            if (!soloTmpl || !soloPrev) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                continue;
            }
            IncrementExtraNonce(&soloTmpl->block, soloPrev, config, soloExtraNonce);
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << static_cast<const CBlockHeader &>(soloTmpl->block);
            if (ss.size() != BLOCK_HEADER_SIZE) continue;
            std::memcpy(hdr, ss.data(), 80);
            shareTarget = arith_uint256().SetCompact(soloTmpl->block.nBits);
            blockTarget = shareTarget;
        }

        // Precompute SHA-256 midstate for header bytes 0..63 on CPU once per extraNonce2/job
        uint32_t midstateBE[8]{};
        ComputeSha256Midstate(hdr, midstateBE);

        // Extract tail bytes 64..75 into 3 big-endian 32-bit words
        uint32_t tailWordsBE[3]{};
        for (int i = 0; i < 3; ++i) {
            tailWordsBE[i] = ReadBE32(hdr + 64 + i * 4);
        }

        const uint256 shareTargetU = ArithToUint256(shareTarget);
        uint32_t targetWordsLE[8]{};
        for (int i = 0; i < 8; ++i) {
            targetWordsLE[i] = ReadLE32(shareTargetU.begin() + i * 4);
        }

        cl_int_t rc = api.clEnqueueWriteBuffer(queue, bufMidstate, 1, 0, sizeof(midstateBE), midstateBE, 0, nullptr, nullptr);
        if (rc == 0) rc = api.clEnqueueWriteBuffer(queue, bufTail, 1, 0, sizeof(tailWordsBE), tailWordsBE, 0, nullptr, nullptr);
        if (rc == 0) rc = api.clEnqueueWriteBuffer(queue, bufTarget, 1, 0, sizeof(targetWordsLE), targetWordsLE, 0, nullptr, nullptr);
        if (rc != 0) {
            setGpuStatus(QStringLiteral("OpenCL runtime error (%1)").arg(rc));
            openclError = true;
            break;
        }

        const auto tmplStart = std::chrono::steady_clock::now();
        uint64_t baseNonce = 0;
        while (baseNonce <= 0xFFFFFFFFULL && m_gpuRunning.load() && !ShutdownRequested()) {
            if (m_gpuMode == TargetMode::PoolStratum) {
                if (m_gpuStratum) {
                    std::lock_guard<std::mutex> lock(m_gpuStratum->jobMutex);
                    if (m_gpuStratum->currentJob.jobId != jobId || !m_gpuStratum->currentJob.valid) {
                        break;
                    }
                }
            } else {
                {
                    LOCK(cs_main);
                    if (::ChainActive().Tip() != soloPrev) {
                        break;
                    }
                }
                if (std::chrono::steady_clock::now() - tmplStart > std::chrono::seconds(30)) {
                    break;
                }
            }

            const size_t launchCount = static_cast<size_t>(std::min<uint64_t>(batchSize, 0x100000000ULL - baseNonce));
            if (launchCount == 0) break;

            uint32_t sentinel = 0xffffffffU;
            rc = api.clEnqueueWriteBuffer(queue, bufOut, 1, 0, sizeof(sentinel), &sentinel, 0, nullptr, nullptr);
            uint32_t startNonce = static_cast<uint32_t>(baseNonce);
            if (rc == 0) rc = api.clSetKernelArg(kernel, 0, sizeof(cl_mem_t), &bufMidstate);
            if (rc == 0) rc = api.clSetKernelArg(kernel, 1, sizeof(cl_mem_t), &bufTail);
            if (rc == 0) rc = api.clSetKernelArg(kernel, 2, sizeof(cl_mem_t), &bufTarget);
            if (rc == 0) rc = api.clSetKernelArg(kernel, 3, sizeof(uint32_t), &startNonce);
            if (rc == 0) rc = api.clSetKernelArg(kernel, 4, sizeof(cl_mem_t), &bufOut);

            const auto t0 = std::chrono::steady_clock::now();
            if (rc == 0) rc = api.clEnqueueNDRangeKernel(queue, kernel, 1, nullptr, &launchCount, nullptr, 0, nullptr, nullptr);
            if (rc == 0) rc = api.clFinish(queue);
            const auto t1 = std::chrono::steady_clock::now();

            uint32_t foundNonce = 0xffffffffU;
            if (rc == 0) rc = api.clEnqueueReadBuffer(queue, bufOut, 1, 0, sizeof(foundNonce), &foundNonce, 0, nullptr, nullptr);

            if (rc != 0) {
                setGpuStatus(QStringLiteral("OpenCL runtime error (%1)").arg(rc));
                openclError = true;
                break;
            }

            m_gpuHashes.fetch_add(launchCount, std::memory_order_relaxed);
            baseNonce += launchCount;

            if (foundNonce != 0xffffffffU) {
                WriteLE32(hdr + 76, foundNonce);
                const uint256 verifyHash = ComputeTripleSha256(hdr);
                const arith_uint256 hv = UintToArith256(verifyHash);
                if (hv <= shareTarget) {
                    if (m_gpuMode == TargetMode::PoolStratum) {
                        if (hv <= blockTarget) {
                            m_gpuBlocks.fetch_add(1);
                        }
                        if (m_gpuStratum) {
                            QMetaObject::invokeMethod(this, [this, jobId, en2Hex, jobTime, foundNonce]() {
                                if (m_gpuStratum && m_gpuStratum->active) {
                                    m_gpuStratum->submitShare(jobId, en2Hex, jobTime, foundNonce);
                                }
                            }, Qt::QueuedConnection);
                        }
                    } else if (soloTmpl) {
                        soloTmpl->block.nNonce = foundNonce;
                        std::shared_ptr<const CBlock> sharedBlock = std::make_shared<const CBlock>(soloTmpl->block);
                        if (ProcessNewBlock(config, sharedBlock, true, nullptr)) {
                            m_gpuBlocks.fetch_add(1);
                            m_gpuAccepted.fetch_add(1);
                        }
                        break;
                    }
                }
            }

            // Auto-tune full-size batches to target ~40-180ms per kernel launch
            const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
            if (launchCount == batchSize) {
                if (elapsedMs < 40.0 && batchSize < (1u << 27)) {
                    batchSize <<= 1;
                } else if (elapsedMs > 180.0 && batchSize > (1u << 20)) {
                    batchSize >>= 1;
                }
            }

            // Duty-cycle throttling for GPU Utilization % (10..100%)
            const int util = std::clamp(m_gpuUtilPercent.load(), 10, 100);
            if (util < 100) {
                const double targetSleepMs = (elapsedMs * static_cast<double>(100 - util)) / static_cast<double>(util);
                int64_t remainingMs = std::clamp(static_cast<int64_t>(targetSleepMs), int64_t{1}, int64_t{1000});
                while (remainingMs > 0 && m_gpuRunning.load() && !ShutdownRequested()) {
                    const int64_t sliceMs = std::min<int64_t>(remainingMs, 15);
                    std::this_thread::sleep_for(std::chrono::milliseconds(sliceMs));
                    remainingMs -= sliceMs;
                }
            }
        }
    }

    if (openclError) {
        m_gpuRunning.store(false);
    }

    api.clReleaseMemObject(bufOut);
    api.clReleaseMemObject(bufTarget);
    api.clReleaseMemObject(bufTail);
    api.clReleaseMemObject(bufMidstate);
    api.clReleaseKernel(kernel);
    api.clReleaseProgram(prog);
    api.clReleaseCommandQueue(queue);
    api.clReleaseContext(ctx);
#endif
}
