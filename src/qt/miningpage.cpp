// Copyright (c) 2026 The Bitcoin+ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/miningpage.h>

#include <chain.h>
#include <chainparams.h>
#include <config.h>
#include <key_io.h>
#include <outputtype.h>
#include <pow.h>
#include <primitives/block.h>
#include <qt/addresstablemodel.h>
#include <qt/clientmodel.h>
#include <qt/guiutil.h>
#include <qt/miningengine.h>
#include <qt/platformstyle.h>
#include <qt/walletmodel.h>
#include <rpc/blockchain.h>
#include <sync.h>
#include <validation.h>

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollArea>
#include <QSettings>
#include <QSlider>
#include <QSpinBox>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>

namespace {

QString FormatHashrate(double hps) {
    if (hps < 1000.0) {
        return QStringLiteral("%1 H/s").arg(hps, 0, 'f', 1);
    }
    if (hps < 1e6) {
        return QStringLiteral("%1 kH/s").arg(hps / 1e3, 0, 'f', 2);
    }
    if (hps < 1e9) {
        return QStringLiteral("%1 MH/s").arg(hps / 1e6, 0, 'f', 2);
    }
    return QStringLiteral("%1 GH/s").arg(hps / 1e9, 0, 'f', 2);
}

double NextDifficultyForAlgo(BPlusAlgo algo) {
    LOCK(cs_main);
    const CBlockIndex *tip = ::ChainActive().Tip();
    if (!tip) return 0.0;
    const Consensus::Params &consensus = GetConfig().GetChainParams().GetConsensus();
    CBlockHeader hdr;
    hdr.nVersion = AlgoToVersionBits(algo);
    CBlockIndex dummy;
    dummy.nBits = GetNextWorkRequired(tip, &hdr, consensus);
    return GetDifficulty(&dummy);
}

} // namespace

MiningPage::MiningPage(const PlatformStyle *platformStyle, QWidget *parent)
    : QWidget(parent),
      m_platformStyle(platformStyle),
      m_engine(new MiningEngine(this)) {

    QVBoxLayout *outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    QScrollArea *scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    outerLayout->addWidget(scroll);

    QWidget *container = new QWidget(scroll);
    QVBoxLayout *root = new QVBoxLayout(container);
    root->setSpacing(12);
    root->setContentsMargins(14, 14, 14, 14);
    scroll->setWidget(container);

    // Header
    QLabel *titleLabel = new QLabel(tr("<b>Bitcoin+ (BPLUS) Multi-Algo Mining</b> — Direct-SOLO Pool or Local Node"), container);
    QFont titleFont = titleLabel->font();
    titleFont.setPointSize(titleFont.pointSize() + 2);
    titleLabel->setFont(titleFont);
    root->addWidget(titleLabel);

    QLabel *subLabel = new QLabel(
        tr("Mine directly to your BPLUS wallet with 0% pool fee via stratumplus.org, or solo-mine directly against your local node. "
           "Each algorithm (ASIC SHA-256d, CPU Yespower, GPU SHA-256t) runs its own isolated solo-baseline track scaled smoothly in 24h waves (100% / 80% / 60% / 40% blended across days) with full 0.5–5 BPLUS rewards."),
        container);
    subLabel->setWordWrap(true);
    root->addWidget(subLabel);

    // 1. Destination & Payout Settings
    QGroupBox *destBox = new QGroupBox(tr("Payout & Mining Destination"), container);
    QGridLayout *destGrid = new QGridLayout(destBox);

    m_poolRadio = new QRadioButton(tr("Mine to Pool (0% Fee Direct-SOLO · Tracked on stratumplus.org)"), destBox);
    m_soloRadio = new QRadioButton(tr("Solo to Local Node (On-chain blocks synced to stratumplus.org via peers)"), destBox);
    m_localPoolCheck = new QCheckBox(tr("Local Pool (127.0.0.1)"), destBox);
    m_localPoolCheck->setToolTip(tr("Connect directly to Miningcore on this PC (127.0.0.1) while still publishing your live worker stats on https://stratumplus.org"));
    m_poolRadio->setChecked(true);

    QHBoxLayout *modeRow = new QHBoxLayout();
    modeRow->addWidget(m_poolRadio);
    modeRow->addWidget(m_localPoolCheck);
    modeRow->addWidget(m_soloRadio);
    modeRow->addStretch();
    destGrid->addLayout(modeRow, 0, 0, 1, 3);

    QLabel *modeInfoLabel = new QLabel(
        tr("Mine to Pool tracks workers, accepted shares, hashrate, blocks, and earnings live on https://stratumplus.org "
           "(automatically falls back to 127.0.0.1 on the pool host PC). Solo to Local Node mines directly to your wallet; "
           "found Solo blocks also appear on https://stratumplus.org once synced to peers."),
        destBox);
    modeInfoLabel->setWordWrap(true);
    destGrid->addWidget(modeInfoLabel, 1, 0, 1, 3);

    destGrid->addWidget(new QLabel(tr("BPLUS Payout Address:"), destBox), 2, 0);
    m_addressEdit = new QLineEdit(destBox);
    m_addressEdit->setPlaceholderText(tr("Enter BPLUS address (B... or bplus:...)"));
    destGrid->addWidget(m_addressEdit, 2, 1);

    m_newAddrButton = new QPushButton(tr("New Address"), destBox);
    destGrid->addWidget(m_newAddrButton, 2, 2);

    destGrid->addWidget(new QLabel(tr("Worker Name:"), destBox), 3, 0);
    m_workerEdit = new QLineEdit(QStringLiteral("rig1"), destBox);
    destGrid->addWidget(m_workerEdit, 3, 1, 1, 2);

    root->addWidget(destBox);

    // 2. CPU + GPU side-by-side panels
    QHBoxLayout *panelsRow = new QHBoxLayout();
    panelsRow->setSpacing(12);

    // CPU Panel (Yespower)
    QGroupBox *cpuBox = new QGroupBox(tr("CPU Mining (Yespower · Built-in)"), container);
    QFormLayout *cpuForm = new QFormLayout(cpuBox);

    const int maxCores = MiningEngine::maxCpuCores();
    QHBoxLayout *coresRow = new QHBoxLayout();
    m_cpuCoresSlider = new QSlider(Qt::Horizontal, cpuBox);
    m_cpuCoresSlider->setRange(1, maxCores);
    m_cpuCoresSlider->setValue(std::max(1, maxCores / 2));
    m_cpuCoresSpin = new QSpinBox(cpuBox);
    m_cpuCoresSpin->setRange(1, maxCores);
    m_cpuCoresSpin->setValue(m_cpuCoresSlider->value());
    coresRow->addWidget(m_cpuCoresSlider, 1);
    coresRow->addWidget(m_cpuCoresSpin);
    cpuForm->addRow(tr("CPU Cores (1–%1):").arg(maxCores), coresRow);

    QHBoxLayout *cpuEndpointRow = new QHBoxLayout();
    m_cpuHostEdit = new QLineEdit(QStringLiteral("mine.stratumplus.org"), cpuBox);
    m_cpuPortSpin = new QSpinBox(cpuBox);
    m_cpuPortSpin->setRange(1, 65535);
    m_cpuPortSpin->setValue(4448);
    cpuEndpointRow->addWidget(m_cpuHostEdit, 1);
    cpuEndpointRow->addWidget(new QLabel(tr("Port:"), cpuBox));
    cpuEndpointRow->addWidget(m_cpuPortSpin);
    cpuForm->addRow(tr("Stratum Endpoint:"), cpuEndpointRow);

    m_cpuToggleBtn = new QPushButton(tr("Start CPU Mining"), cpuBox);
    cpuForm->addRow(m_cpuToggleBtn);

    m_cpuStatusLabel = new QLabel(tr("Idle"), cpuBox);
    m_cpuStatusLabel->setWordWrap(true);
    m_cpuHashrateLabel = new QLabel(QStringLiteral("0.0 H/s"), cpuBox);
    m_cpuSharesLabel = new QLabel(QStringLiteral("0 accepted / 0 rejected"), cpuBox);
    m_cpuBlocksLabel = new QLabel(QStringLiteral("0"), cpuBox);
    m_cpuDiffLabel = new QLabel(QStringLiteral("--"), cpuBox);

    cpuForm->addRow(tr("Status:"), m_cpuStatusLabel);
    cpuForm->addRow(tr("Hashrate:"), m_cpuHashrateLabel);
    cpuForm->addRow(tr("Shares:"), m_cpuSharesLabel);
    cpuForm->addRow(tr("Blocks Found:"), m_cpuBlocksLabel);
    cpuForm->addRow(tr("Yespower Diff:"), m_cpuDiffLabel);

    QLabel *cpuHintLabel = new QLabel(
        tr("Yespower is memory-hard: typical CPU rates are 200 H/s – 5 kH/s; GPU SHA-256t runs in MH/s – GH/s."),
        cpuBox);
    cpuHintLabel->setWordWrap(true);
    cpuForm->addRow(cpuHintLabel);

    panelsRow->addWidget(cpuBox, 1);

    // GPU Panel (SHA-256t OpenCL)
    QGroupBox *gpuBox = new QGroupBox(tr("GPU Mining (SHA-256t · OpenCL)"), container);
    QFormLayout *gpuForm = new QFormLayout(gpuBox);

    QHBoxLayout *gpuDevRow = new QHBoxLayout();
    m_gpuDeviceCombo = new QComboBox(gpuBox);
    m_gpuRefreshBtn = new QPushButton(tr("Refresh"), gpuBox);
    gpuDevRow->addWidget(m_gpuDeviceCombo, 1);
    gpuDevRow->addWidget(m_gpuRefreshBtn);
    gpuForm->addRow(tr("OpenCL GPU:"), gpuDevRow);

    QHBoxLayout *gpuUtilRow = new QHBoxLayout();
    m_gpuUtilSlider = new QSlider(Qt::Horizontal, gpuBox);
    m_gpuUtilSlider->setRange(10, 100);
    m_gpuUtilSlider->setValue(80);
    m_gpuUtilSpin = new QSpinBox(gpuBox);
    m_gpuUtilSpin->setRange(10, 100);
    m_gpuUtilSpin->setSuffix(QStringLiteral("%"));
    m_gpuUtilSpin->setValue(80);
    gpuUtilRow->addWidget(m_gpuUtilSlider, 1);
    gpuUtilRow->addWidget(m_gpuUtilSpin);
    gpuForm->addRow(tr("GPU Utilization %:"), gpuUtilRow);

    QHBoxLayout *gpuEndpointRow = new QHBoxLayout();
    m_gpuHostEdit = new QLineEdit(QStringLiteral("mine.stratumplus.org"), gpuBox);
    m_gpuPortSpin = new QSpinBox(gpuBox);
    m_gpuPortSpin->setRange(1, 65535);
    m_gpuPortSpin->setValue(4449);
    gpuEndpointRow->addWidget(m_gpuHostEdit, 1);
    gpuEndpointRow->addWidget(new QLabel(tr("Port:"), gpuBox));
    gpuEndpointRow->addWidget(m_gpuPortSpin);
    gpuForm->addRow(tr("Stratum Endpoint:"), gpuEndpointRow);

    m_gpuToggleBtn = new QPushButton(tr("Start GPU Mining"), gpuBox);
    gpuForm->addRow(m_gpuToggleBtn);

    m_gpuStatusLabel = new QLabel(tr("Idle"), gpuBox);
    m_gpuStatusLabel->setWordWrap(true);
    m_gpuHashrateLabel = new QLabel(QStringLiteral("0.0 H/s"), gpuBox);
    m_gpuSharesLabel = new QLabel(QStringLiteral("0 accepted / 0 rejected"), gpuBox);
    m_gpuBlocksLabel = new QLabel(QStringLiteral("0"), gpuBox);
    m_gpuDiffLabel = new QLabel(QStringLiteral("--"), gpuBox);

    gpuForm->addRow(tr("Status:"), m_gpuStatusLabel);
    gpuForm->addRow(tr("Hashrate:"), m_gpuHashrateLabel);
    gpuForm->addRow(tr("Shares:"), m_gpuSharesLabel);
    gpuForm->addRow(tr("Blocks Found:"), m_gpuBlocksLabel);
    gpuForm->addRow(tr("SHA-256t Diff:"), m_gpuDiffLabel);

    panelsRow->addWidget(gpuBox, 1);
    root->addLayout(panelsRow);

    // 3. External Miners Instructions (ASIC, CPU, GPU)
    QGroupBox *extBox = new QGroupBox(tr("External Miner Setup & Commands (ASIC · CPU · GPU)"), container);
    QVBoxLayout *extLayout = new QVBoxLayout(extBox);

    QHBoxLayout *copyBtns = new QHBoxLayout();
    m_copyAsicBtn = new QPushButton(tr("Copy ASIC Stratum URL"), extBox);
    m_copyCpuBtn = new QPushButton(tr("Copy CPU Command"), extBox);
    m_copyGpuBtn = new QPushButton(tr("Copy GPU Command"), extBox);
    copyBtns->addWidget(m_copyAsicBtn);
    copyBtns->addWidget(m_copyCpuBtn);
    copyBtns->addWidget(m_copyGpuBtn);
    copyBtns->addStretch();
    extLayout->addLayout(copyBtns);

    m_externalInstructions = new QTextEdit(extBox);
    m_externalInstructions->setReadOnly(true);
    m_externalInstructions->setMinimumHeight(180);
    extLayout->addWidget(m_externalInstructions);
    root->addWidget(extBox);

    // Load persisted user preferences before wiring change signals
    loadSettings();

    // Connections
    connect(m_cpuCoresSlider, &QSlider::valueChanged, m_cpuCoresSpin, &QSpinBox::setValue);
    connect(m_cpuCoresSpin, qOverload<int>(&QSpinBox::valueChanged), m_cpuCoresSlider, &QSlider::setValue);
    connect(m_cpuCoresSpin, qOverload<int>(&QSpinBox::valueChanged), this, [this](int val) {
        m_engine->setCpuCores(val);
        saveSettings();
        refreshExternalCommands();
    });

    connect(m_gpuUtilSlider, &QSlider::valueChanged, m_gpuUtilSpin, &QSpinBox::setValue);
    connect(m_gpuUtilSpin, qOverload<int>(&QSpinBox::valueChanged), m_gpuUtilSlider, &QSlider::setValue);
    connect(m_gpuUtilSpin, qOverload<int>(&QSpinBox::valueChanged), this, [this](int val) {
        m_engine->setGpuUtilization(val);
        saveSettings();
    });

    connect(m_poolRadio, &QRadioButton::toggled, this, [this]() {
        onModeChanged();
        saveSettings();
    });
    connect(m_localPoolCheck, &QCheckBox::toggled, this, [this](bool local) {
        const QString h = local ? QStringLiteral("127.0.0.1") : QStringLiteral("mine.stratumplus.org");
        m_cpuHostEdit->setText(h);
        m_gpuHostEdit->setText(h);
        saveSettings();
    });
    connect(m_newAddrButton, &QPushButton::clicked, this, &MiningPage::onGenerateAddress);
    connect(m_cpuToggleBtn, &QPushButton::clicked, this, &MiningPage::onToggleCpuMining);
    connect(m_gpuToggleBtn, &QPushButton::clicked, this, &MiningPage::onToggleGpuMining);
    connect(m_gpuRefreshBtn, &QPushButton::clicked, this, &MiningPage::onRefreshGpuDevices);
    connect(m_addressEdit, &QLineEdit::textChanged, this, [this]() {
        refreshExternalCommands();
        saveSettings();
    });
    connect(m_workerEdit, &QLineEdit::textChanged, this, [this]() {
        refreshExternalCommands();
        saveSettings();
    });
    connect(m_cpuHostEdit, &QLineEdit::textChanged, this, [this]() { saveSettings(); });
    connect(m_cpuPortSpin, qOverload<int>(&QSpinBox::valueChanged), this, [this]() { saveSettings(); });
    connect(m_gpuHostEdit, &QLineEdit::textChanged, this, [this]() { saveSettings(); });
    connect(m_gpuPortSpin, qOverload<int>(&QSpinBox::valueChanged), this, [this]() { saveSettings(); });

    connect(m_copyAsicBtn, &QPushButton::clicked, this, [this]() {
        QApplication::clipboard()->setText(QStringLiteral("stratum+tcp://mine.stratumplus.org:4444"));
    });
    connect(m_copyCpuBtn, &QPushButton::clicked, this, [this]() {
        const QString cmd = QStringLiteral("cpuminer-opt -a yespower -o stratum+tcp://mine.stratumplus.org:4448 -u %1.%2 -p x -t %3")
                                .arg(currentAddressOrPlaceholder(), currentWorkerOrDefault())
                                .arg(m_cpuCoresSpin->value());
        QApplication::clipboard()->setText(cmd);
    });
    connect(m_copyGpuBtn, &QPushButton::clicked, this, [this]() {
        const QString cmd = QStringLiteral("wildrig-multi --algo sha256t --url stratum+tcp://mine.stratumplus.org:4449 --user %1.%2 --pass x")
                                .arg(currentAddressOrPlaceholder(), currentWorkerOrDefault());
        QApplication::clipboard()->setText(cmd);
    });

    connect(m_engine, &MiningEngine::statsUpdated, this, &MiningPage::refreshStats);

    m_diffTimer = new QTimer(this);
    connect(m_diffTimer, &QTimer::timeout, this, &MiningPage::refreshStats);
    m_diffTimer->start(5000);

    onRefreshGpuDevices();
    onModeChanged();
    refreshExternalCommands();
}

MiningPage::~MiningPage() {
    saveSettings();
    m_engine->stopCpu();
    m_engine->stopGpu();
}

void MiningPage::loadSettings() {
    QSettings settings;
    const QString savedAddr = settings.value(QStringLiteral("mining/payoutAddress")).toString().trimmed();
    if (!savedAddr.isEmpty()) {
        m_addressEdit->setText(savedAddr);
    }
    const QString savedWorker = settings.value(QStringLiteral("mining/workerName")).toString().trimmed();
    if (!savedWorker.isEmpty()) {
        m_workerEdit->setText(savedWorker);
    }
    const int maxCores = MiningEngine::maxCpuCores();
    if (settings.contains(QStringLiteral("mining/cpuCores"))) {
        const int cores = std::clamp(settings.value(QStringLiteral("mining/cpuCores")).toInt(), 1, maxCores);
        m_cpuCoresSpin->setValue(cores);
        m_cpuCoresSlider->setValue(cores);
    }
    if (settings.contains(QStringLiteral("mining/gpuUtil"))) {
        const int util = std::clamp(settings.value(QStringLiteral("mining/gpuUtil")).toInt(), 10, 100);
        m_gpuUtilSpin->setValue(util);
        m_gpuUtilSlider->setValue(util);
    }
    const QString mode = settings.value(QStringLiteral("mining/mode"), QStringLiteral("pool")).toString();
    if (mode == QLatin1String("solo")) {
        m_soloRadio->setChecked(true);
    } else {
        m_poolRadio->setChecked(true);
    }
    const bool localPool = settings.value(QStringLiteral("mining/localPool"), false).toBool();
    m_localPoolCheck->setChecked(localPool);

    const QString cpuHost = settings.value(QStringLiteral("mining/cpuHost")).toString().trimmed();
    if (!cpuHost.isEmpty()) {
        m_cpuHostEdit->setText(cpuHost);
    } else if (localPool) {
        m_cpuHostEdit->setText(QStringLiteral("127.0.0.1"));
    }
    if (settings.contains(QStringLiteral("mining/cpuPort"))) {
        m_cpuPortSpin->setValue(std::clamp(settings.value(QStringLiteral("mining/cpuPort")).toInt(), 1, 65535));
    }

    const QString gpuHost = settings.value(QStringLiteral("mining/gpuHost")).toString().trimmed();
    if (!gpuHost.isEmpty()) {
        m_gpuHostEdit->setText(gpuHost);
    } else if (localPool) {
        m_gpuHostEdit->setText(QStringLiteral("127.0.0.1"));
    }
    if (settings.contains(QStringLiteral("mining/gpuPort"))) {
        m_gpuPortSpin->setValue(std::clamp(settings.value(QStringLiteral("mining/gpuPort")).toInt(), 1, 65535));
    }
}

void MiningPage::saveSettings() const {
    QSettings settings;
    settings.setValue(QStringLiteral("mining/payoutAddress"), m_addressEdit->text().trimmed());
    settings.setValue(QStringLiteral("mining/workerName"), m_workerEdit->text().trimmed());
    settings.setValue(QStringLiteral("mining/cpuCores"), m_cpuCoresSpin->value());
    settings.setValue(QStringLiteral("mining/gpuUtil"), m_gpuUtilSpin->value());
    settings.setValue(QStringLiteral("mining/mode"), m_soloRadio->isChecked() ? QStringLiteral("solo") : QStringLiteral("pool"));
    settings.setValue(QStringLiteral("mining/localPool"), m_localPoolCheck->isChecked());
    settings.setValue(QStringLiteral("mining/cpuHost"), m_cpuHostEdit->text().trimmed());
    settings.setValue(QStringLiteral("mining/cpuPort"), m_cpuPortSpin->value());
    settings.setValue(QStringLiteral("mining/gpuHost"), m_gpuHostEdit->text().trimmed());
    settings.setValue(QStringLiteral("mining/gpuPort"), m_gpuPortSpin->value());
}

void MiningPage::setClientModel(ClientModel *clientModel) {
    m_clientModel = clientModel;
    refreshStats();
}

void MiningPage::setWalletModel(WalletModel *walletModel) {
    m_walletModel = walletModel;
    populateDefaultAddress();
}

void MiningPage::populateDefaultAddress() {
    if (!m_walletModel || !m_addressEdit->text().trimmed().isEmpty()) {
        return;
    }
    const auto &params = GetConfig().GetChainParams();
    const auto addrs = m_walletModel->wallet().getAddresses();
    for (const auto &wa : addrs) {
        if (wa.is_mine) {
            const QString candidate = QString::fromStdString(EncodeLegacyAddr(wa.dest, params));
            // Keep the reserved Founder Vault address out of auto-populated mining payouts.
            if (candidate == QLatin1String("BQLR5jNQtjapuqqppX289DEp2AkW2XVHQG")) {
                continue;
            }
            m_addressEdit->setText(candidate);
            saveSettings();
            return;
        }
    }
    // Brand-new wallet (or founder-only wallet) with no dedicated receiving address yet:
    // auto-generate one silently so users can click Start CPU / GPU Mining immediately.
    AddressTableModel *atm = m_walletModel->getAddressTableModel();
    if (!atm) return;
    QString newAddr = atm->addRow(AddressTableModel::Receive, tr("Mining Payout"), QString(), OutputType::LEGACY);
    if (!newAddr.isEmpty()) {
        const CTxDestination dest = DecodeDestination(newAddr.toStdString(), params);
        if (IsValidDestination(dest)) {
            newAddr = QString::fromStdString(EncodeLegacyAddr(dest, params));
        }
        m_addressEdit->setText(newAddr);
        saveSettings();
    }
}

void MiningPage::onGenerateAddress() {
    if (!m_walletModel) return;
    AddressTableModel *atm = m_walletModel->getAddressTableModel();
    if (!atm) return;
    QString newAddr = atm->addRow(AddressTableModel::Receive, tr("Mining Payout"), QString(), OutputType::LEGACY);
    if (!newAddr.isEmpty()) {
        const auto &params = GetConfig().GetChainParams();
        const CTxDestination dest = DecodeDestination(newAddr.toStdString(), params);
        if (IsValidDestination(dest)) {
            newAddr = QString::fromStdString(EncodeLegacyAddr(dest, params));
        }
        m_addressEdit->setText(newAddr);
    } else {
        QMessageBox::warning(this, tr("Address Error"),
                             tr("Could not create a new receiving address. Unlock your wallet first if encrypted."));
    }
}

void MiningPage::onModeChanged() {
    const bool pool = m_poolRadio->isChecked();
    m_localPoolCheck->setEnabled(pool);
    m_cpuHostEdit->setEnabled(pool);
    m_cpuPortSpin->setEnabled(pool);
    m_gpuHostEdit->setEnabled(pool);
    m_gpuPortSpin->setEnabled(pool);
}

void MiningPage::onRefreshGpuDevices() {
    m_gpuDeviceCombo->clear();
    const auto devs = MiningEngine::enumerateOpenCLDevices();
    if (devs.empty()) {
        m_gpuDeviceCombo->addItem(tr("No OpenCL GPU detected (use external GPU miner below)"));
        m_gpuToggleBtn->setEnabled(false);
    } else {
        for (const auto &d : devs) {
            m_gpuDeviceCombo->addItem(
                QStringLiteral("[%1] %2 (%3, %4 CU)").arg(d.index).arg(d.name, d.vendor).arg(d.computeUnits),
                d.index);
        }
        m_gpuToggleBtn->setEnabled(true);
    }
}

void MiningPage::onToggleCpuMining() {
    if (m_engine->isCpuRunning()) {
        m_engine->stopCpu();
        return;
    }
    const MiningEngine::TargetMode mode = m_poolRadio->isChecked()
                                              ? MiningEngine::TargetMode::PoolStratum
                                              : MiningEngine::TargetMode::SoloLocal;
    if (!m_engine->startCpu(mode, m_addressEdit->text(), m_workerEdit->text(),
                            m_cpuHostEdit->text(), static_cast<quint16>(m_cpuPortSpin->value()),
                            m_cpuCoresSpin->value())) {
        QMessageBox::warning(this, tr("CPU Mining"), tr("Please enter a valid BPLUS payout address first."));
    }
}

void MiningPage::onToggleGpuMining() {
    if (m_engine->isGpuRunning()) {
        m_engine->stopGpu();
        return;
    }
    const MiningEngine::TargetMode mode = m_poolRadio->isChecked()
                                              ? MiningEngine::TargetMode::PoolStratum
                                              : MiningEngine::TargetMode::SoloLocal;
    const int devIdx = m_gpuDeviceCombo->currentData().toInt();
    if (!m_engine->startGpu(mode, m_addressEdit->text(), m_workerEdit->text(),
                            m_gpuHostEdit->text(), static_cast<quint16>(m_gpuPortSpin->value()),
                            devIdx, m_gpuUtilSpin->value())) {
        QMessageBox::warning(this, tr("GPU Mining"),
                             tr("Unable to start OpenCL GPU mining. Check payout address and GPU drivers, or use an external GPU miner."));
    }
}

void MiningPage::refreshStats() {
    const bool isSolo = m_soloRadio && m_soloRadio->isChecked();
    const auto cs = m_engine->cpuStats();
    m_cpuToggleBtn->setText(cs.running ? tr("Stop CPU Mining") : tr("Start CPU Mining"));
    m_cpuStatusLabel->setText(cs.status);
    m_cpuHashrateLabel->setText(FormatHashrate(cs.hashrate));
    if (isSolo && cs.acceptedShares == 0 && cs.rejectedShares == 0) {
        m_cpuSharesLabel->setText(tr("N/A (Solo — full blocks only)"));
    } else if (isSolo) {
        m_cpuSharesLabel->setText(tr("%1 blocks accepted (Solo)").arg(cs.acceptedShares));
    } else {
        m_cpuSharesLabel->setText(tr("%1 accepted / %2 rejected").arg(cs.acceptedShares).arg(cs.rejectedShares));
    }
    m_cpuBlocksLabel->setText(QString::number(cs.blocksFound));

    const auto gs = m_engine->gpuStats();
    m_gpuToggleBtn->setText(gs.running ? tr("Stop GPU Mining") : tr("Start GPU Mining"));
    m_gpuStatusLabel->setText(gs.status);
    m_gpuHashrateLabel->setText(FormatHashrate(gs.hashrate));
    if (isSolo && gs.acceptedShares == 0 && gs.rejectedShares == 0) {
        m_gpuSharesLabel->setText(tr("N/A (Solo — full blocks only)"));
    } else if (isSolo) {
        m_gpuSharesLabel->setText(tr("%1 blocks accepted (Solo)").arg(gs.acceptedShares));
    } else {
        m_gpuSharesLabel->setText(tr("%1 accepted / %2 rejected").arg(gs.acceptedShares).arg(gs.rejectedShares));
    }
    m_gpuBlocksLabel->setText(QString::number(gs.blocksFound));

    const double cpuDiff = NextDifficultyForAlgo(ALGO_YESPOWER);
    const double gpuDiff = NextDifficultyForAlgo(ALGO_SHA256T);
    if (cpuDiff > 0.0) {
        m_cpuDiffLabel->setText(QString::number(cpuDiff, 'f', 6));
    }
    if (gpuDiff > 0.0) {
        m_gpuDiffLabel->setText(QString::number(gpuDiff, 'f', 4));
    }
}

QString MiningPage::currentAddressOrPlaceholder() const {
    const QString a = m_addressEdit->text().trimmed();
    return a.isEmpty() ? QStringLiteral("<YOUR_BPLUS_ADDRESS>") : a;
}

QString MiningPage::currentWorkerOrDefault() const {
    const QString w = m_workerEdit->text().trimmed();
    return w.isEmpty() ? QStringLiteral("rig1") : w;
}

void MiningPage::refreshExternalCommands() {
    const QString addr = currentAddressOrPlaceholder();
    const QString worker = currentWorkerOrDefault();
    const QString text = QStringLiteral(
        "1) ASIC MINER (SHA-256d — Antminer / Whatsminer / Bitaxe / NerdMiner)\n"
        "   Pool URL : stratum+tcp://mine.stratumplus.org:4444  (or your own node's Stratum IP:4444)\n"
        "   Worker   : %1.%2\n"
        "   Password : x   (or d=16384 for fixed difficulty)\n\n"
        "2) EXTERNAL CPU MINER (Yespower — cpuminer-opt / SRBMiner-MULTI)\n"
        "   cpuminer-opt -a yespower -o stratum+tcp://mine.stratumplus.org:4448 -u %1.%2 -p x -t %3\n"
        "   SRBMiner-MULTI --algorithm yespower --pool mine.stratumplus.org:4448 --wallet %1.%2 --password x\n\n"
        "3) EXTERNAL GPU MINER (SHA-256t — WildRig-Multi / SRBMiner-MULTI / T-Rex)\n"
        "   wildrig-multi --algo sha256t --url stratum+tcp://mine.stratumplus.org:4449 --user %1.%2 --pass x\n"
        "   SRBMiner-MULTI --algorithm sha256t --pool mine.stratumplus.org:4449 --wallet %1.%2 --password x\n"
        "   (To mine against your own local node's Miningcore Stratum, replace mine.stratumplus.org with 127.0.0.1)\n\n"
        "Full guides & stats dashboard: https://stratumplus.org")
        .arg(addr, worker)
        .arg(m_cpuCoresSpin ? m_cpuCoresSpin->value() : 4);
    m_externalInstructions->setPlainText(text);
}
