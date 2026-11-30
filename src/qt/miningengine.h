// Copyright (c) 2026 The Bitcoin+ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <primitives/block.h>

#include <QObject>
#include <QString>
#include <QStringList>

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

class QJsonArray;
class QTcpSocket;
class QTimer;

class MiningEngine : public QObject {
    Q_OBJECT

public:
    enum class TargetMode {
        PoolStratum = 0,
        SoloLocal   = 1,
    };

    struct OpenCLDeviceInfo {
        int index{0};
        QString name;
        QString vendor;
        uint32_t computeUnits{0};
    };

    explicit MiningEngine(QObject *parent = nullptr);
    ~MiningEngine() override;

    static int maxCpuCores();
    static std::vector<OpenCLDeviceInfo> enumerateOpenCLDevices();

    bool isCpuRunning() const noexcept { return m_cpuRunning.load(); }
    bool isGpuRunning() const noexcept { return m_gpuRunning.load(); }

    void setCpuCores(int cores);
    void setGpuUtilization(int percent);

    bool startCpu(TargetMode mode,
                  const QString &address,
                  const QString &worker,
                  const QString &poolHost,
                  quint16 poolPort,
                  int cores);
    void stopCpu();

    bool startGpu(TargetMode mode,
                  const QString &address,
                  const QString &worker,
                  const QString &poolHost,
                  quint16 poolPort,
                  int deviceIndex,
                  int utilizationPercent);
    void stopGpu();

    struct Stats {
        bool running{false};
        QString status;
        double hashrate{0.0};
        uint64_t acceptedShares{0};
        uint64_t rejectedShares{0};
        uint64_t blocksFound{0};
    };

    Stats cpuStats() const;
    Stats gpuStats() const;

Q_SIGNALS:
    void statsUpdated();

private:
    struct StratumJob {
        bool valid{false};
        uint64_t seq{0};
        QString jobId;
        uint8_t prevHashWire[32]{};
        std::vector<uint8_t> coinb1;
        std::vector<uint8_t> coinb2;
        std::vector<uint256> merkleBranch;
        uint32_t version{0};
        uint32_t nBits{0};
        uint32_t nTime{0};
        double difficulty{1.0};
        std::vector<uint8_t> extraNonce1;
        int extraNonce2Size{4};
    };

    struct StratumClient {
        MiningEngine *owner{nullptr};
        BPlusAlgo algo{ALGO_YESPOWER};
        QTcpSocket *socket{nullptr};
        QTimer *connectTimer{nullptr};
        QTimer *reconnectTimer{nullptr};
        QString host;
        QString activeHost;
        quint16 port{4448};
        QString user;
        QByteArray rxBuf;
        int nextId{1};
        int subscribeId{-1};
        int authorizeId{-1};
        bool active{false};
        bool authorized{false};
        bool usingLocalFallback{false};
        QString primaryError;
        QString lastRejectReason;
        std::vector<uint8_t> extraNonce1;
        int extraNonce2Size{4};
        double difficulty{1.0};
        uint64_t jobSeq{0};
        std::mutex jobMutex;
        StratumJob currentJob;

        void connectSocket();
        void disconnectSocket();
        void triggerReconnectOrFallback(const QString &reason);
        void sendLine(const QByteArray &jsonLine);
        void submitShare(const QString &jobId,
                         const QString &extraNonce2Hex,
                         uint32_t nTime,
                         uint32_t nonce);
        void onConnected();
        void onReadyRead();
        void onDisconnected();
        void handleMessage(const QByteArray &line);
    };

    struct HashSample {
        int64_t timeMs{0};
        uint64_t hashes{0};
    };

    void cpuWorkerLoop(int threadIdx);
    void gpuWorkerLoop();

    // CPU state
    std::atomic<bool> m_cpuRunning{false};
    std::atomic<int> m_cpuCores{1};
    std::atomic<uint64_t> m_cpuHashes{0};
    std::atomic<uint64_t> m_cpuAccepted{0};
    std::atomic<uint64_t> m_cpuRejected{0};
    std::atomic<uint64_t> m_cpuBlocks{0};
    TargetMode m_cpuMode{TargetMode::PoolStratum};
    QString m_cpuAddress;
    std::vector<std::thread> m_cpuThreads;
    std::unique_ptr<StratumClient> m_cpuStratum;
    mutable std::mutex m_cpuStatusMutex;
    QString m_cpuStatus{QStringLiteral("Idle")};
    double m_cpuHashrate{0.0};
    std::deque<HashSample> m_cpuSamples;

    // GPU state
    std::atomic<bool> m_gpuRunning{false};
    std::atomic<int> m_gpuUtilPercent{80};
    std::atomic<int> m_gpuDeviceIndex{0};
    std::atomic<uint64_t> m_gpuHashes{0};
    std::atomic<uint64_t> m_gpuAccepted{0};
    std::atomic<uint64_t> m_gpuRejected{0};
    std::atomic<uint64_t> m_gpuBlocks{0};
    TargetMode m_gpuMode{TargetMode::PoolStratum};
    QString m_gpuAddress;
    std::thread m_gpuThread;
    std::unique_ptr<StratumClient> m_gpuStratum;
    mutable std::mutex m_gpuStatusMutex;
    QString m_gpuStatus{QStringLiteral("Idle")};
    double m_gpuHashrate{0.0};
    std::deque<HashSample> m_gpuSamples;

    QTimer *m_sampleTimer{nullptr};

    void setCpuStatus(const QString &status);
    void setGpuStatus(const QString &status);
    void sampleHashrates();
};
