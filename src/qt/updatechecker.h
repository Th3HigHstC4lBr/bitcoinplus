// Copyright (c) 2026 The Bitcoin+ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <QObject>
#include <QString>

class QWidget;

class UpdateChecker : public QObject {
    Q_OBJECT

public:
    struct UpdateInfo {
        QString version;
        QString notes;
        QString installerUrl;
        QString installerSha256;
        QString portableUrl;
        QString portableSha256;
        QString releasePageUrl;
    };

    explicit UpdateChecker(QObject *parent = nullptr);
    ~UpdateChecker() override;

    static QString currentVersion();
    static bool isNewerVersion(const QString &remoteVer, const QString &localVer);

    void checkForUpdates(bool manual);
    void downloadAndInstallWindows(const UpdateInfo &info, QWidget *parentWidget);

Q_SIGNALS:
    void updateAvailable(const UpdateChecker::UpdateInfo &info, bool manual);
    void alreadyUpToDate(const QString &currentVer, bool manual);
    void checkFailed(const QString &error, bool manual);

private:
    bool m_checking{false};
};
