// Copyright (c) 2026 The Bitcoin+ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <QWidget>

class ClientModel;
class MiningEngine;
class PlatformStyle;
class WalletModel;

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QRadioButton;
class QSlider;
class QSpinBox;
class QTextEdit;
class QTimer;

class MiningPage : public QWidget {
    Q_OBJECT

public:
    explicit MiningPage(const PlatformStyle *platformStyle,
                        QWidget *parent = nullptr);
    ~MiningPage() override;

    void setClientModel(ClientModel *clientModel);
    void setWalletModel(WalletModel *walletModel);

private Q_SLOTS:
    void onGenerateAddress();
    void onToggleCpuMining();
    void onToggleGpuMining();
    void onRefreshGpuDevices();
    void onModeChanged();
    void refreshStats();
    void refreshExternalCommands();

private:
    const PlatformStyle *m_platformStyle{nullptr};
    ClientModel *m_clientModel{nullptr};
    WalletModel *m_walletModel{nullptr};
    MiningEngine *m_engine{nullptr};

    // Shared destination controls
    QRadioButton *m_poolRadio{nullptr};
    QRadioButton *m_soloRadio{nullptr};
    QCheckBox *m_localPoolCheck{nullptr};
    QLineEdit *m_addressEdit{nullptr};
    QLineEdit *m_workerEdit{nullptr};
    QPushButton *m_newAddrButton{nullptr};

    // CPU panel
    QSlider *m_cpuCoresSlider{nullptr};
    QSpinBox *m_cpuCoresSpin{nullptr};
    QLineEdit *m_cpuHostEdit{nullptr};
    QSpinBox *m_cpuPortSpin{nullptr};
    QPushButton *m_cpuToggleBtn{nullptr};
    QLabel *m_cpuStatusLabel{nullptr};
    QLabel *m_cpuHashrateLabel{nullptr};
    QLabel *m_cpuSharesLabel{nullptr};
    QLabel *m_cpuBlocksLabel{nullptr};
    QLabel *m_cpuDiffLabel{nullptr};

    // GPU panel
    QComboBox *m_gpuDeviceCombo{nullptr};
    QPushButton *m_gpuRefreshBtn{nullptr};
    QSlider *m_gpuUtilSlider{nullptr};
    QSpinBox *m_gpuUtilSpin{nullptr};
    QLineEdit *m_gpuHostEdit{nullptr};
    QSpinBox *m_gpuPortSpin{nullptr};
    QPushButton *m_gpuToggleBtn{nullptr};
    QLabel *m_gpuStatusLabel{nullptr};
    QLabel *m_gpuHashrateLabel{nullptr};
    QLabel *m_gpuSharesLabel{nullptr};
    QLabel *m_gpuBlocksLabel{nullptr};
    QLabel *m_gpuDiffLabel{nullptr};

    // External miner instructions
    QTextEdit *m_externalInstructions{nullptr};
    QPushButton *m_copyAsicBtn{nullptr};
    QPushButton *m_copyCpuBtn{nullptr};
    QPushButton *m_copyGpuBtn{nullptr};

    QTimer *m_diffTimer{nullptr};

    void populateDefaultAddress();
    void loadSettings();
    void saveSettings() const;
    QString currentAddressOrPlaceholder() const;
    QString currentWorkerOrDefault() const;
};
