// Copyright (c) 2026 The Bitcoin+ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/updatechecker.h>

#include <clientversion.h>
#include <crypto/sha256.h>
#include <util/strencodings.h>

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QProcess>
#include <QProgressDialog>
#include <QRegularExpression>
#include <QStringList>
#include <QUrl>

#ifndef _WIN32
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#endif

#include <atomic>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
#endif

namespace {

constexpr const char *kDefaultManifestUrl = "https://stratumplus.org/updates/manifest.json";

bool ParseSemver(const QString &ver, int out[3]) {
    QString clean = ver.trimmed();
    if (clean.startsWith(QLatin1Char('v'), Qt::CaseInsensitive)) {
        clean.remove(0, 1);
    }
    const int dash = clean.indexOf(QLatin1Char('-'));
    if (dash > 0) {
        clean = clean.left(dash);
    }
    const QStringList parts = clean.split(QLatin1Char('.'));
    if (parts.isEmpty() || parts.size() > 3) {
        return false;
    }
    out[0] = out[1] = out[2] = 0;
    for (int i = 0; i < parts.size(); ++i) {
        bool ok = false;
        const int v = parts.at(i).toInt(&ok);
        if (!ok || v < 0) return false;
        out[i] = v;
    }
    return true;
}

#ifdef _WIN32
bool HttpFetchWin(const QString &urlStr,
                  QByteArray *outMemory,
                  const QString &outFilePath,
                  const std::function<void(qint64, qint64)> &onProgress,
                  std::atomic<bool> *cancelled,
                  QString *errOut) {
    const std::wstring wUrl = urlStr.toStdWString();
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[256]{};
    wchar_t pathBuf[2048]{};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = 2048;

    if (!WinHttpCrackUrl(wUrl.c_str(), 0, 0, &uc)) {
        if (errOut) *errOut = QStringLiteral("Invalid update URL");
        return false;
    }

    const std::wstring wUserAgent =
        (QStringLiteral("BitcoinPlus-Updater/") + UpdateChecker::currentVersion()).toStdWString();
    HINTERNET hSession = WinHttpOpen(wUserAgent.c_str(),
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS,
                                     0);
    if (!hSession) {
        if (errOut) *errOut = QStringLiteral("WinHttpOpen failed (%1)").arg(GetLastError());
        return false;
    }
    auto closeSession = [&]() {
        if (hSession) {
            WinHttpCloseHandle(hSession);
            hSession = nullptr;
        }
    };

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
    WinHttpSetTimeouts(hSession, 8000, 10000, 10000, 30000);

    HINTERNET hConnect = WinHttpConnect(hSession, hostBuf, uc.nPort, 0);
    if (!hConnect) {
        if (errOut) *errOut = QStringLiteral("Could not connect to %1 (%2)").arg(QString::fromWCharArray(hostBuf)).arg(GetLastError());
        closeSession();
        return false;
    }

    const DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", pathBuf, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        if (errOut) *errOut = QStringLiteral("WinHttpOpenRequest failed (%1)").arg(GetLastError());
        WinHttpCloseHandle(hConnect);
        closeSession();
        return false;
    }

    bool ok = false;
    QFile file(outFilePath);
    if (!outFilePath.isEmpty() && !file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (errOut) *errOut = QStringLiteral("Cannot open %1 for writing").arg(outFilePath);
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        closeSession();
        return false;
    }

    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);

        qint64 contentLen = -1;
        wchar_t lenBuf[64]{};
        DWORD lenBufBytes = sizeof(lenBuf);
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_LENGTH,
                                WINHTTP_HEADER_NAME_BY_INDEX, lenBuf, &lenBufBytes, WINHTTP_NO_HEADER_INDEX)) {
            contentLen = QString::fromWCharArray(lenBuf).toLongLong();
        }

        if (statusCode < 200 || statusCode >= 300) {
            if (errOut) *errOut = QStringLiteral("HTTP %1").arg(statusCode);
        } else {
            ok = true;
            qint64 received = 0;
            std::vector<char> buf(65536);
            while (true) {
                if (cancelled && cancelled->load()) {
                    if (errOut) *errOut = QStringLiteral("Cancelled");
                    ok = false;
                    break;
                }
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
                    if (errOut) *errOut = QStringLiteral("Download read error (%1)").arg(GetLastError());
                    ok = false;
                    break;
                }
                if (avail == 0) {
                    break;
                }
                const DWORD toRead = std::min<DWORD>(avail, static_cast<DWORD>(buf.size()));
                DWORD readBytes = 0;
                if (!WinHttpReadData(hRequest, buf.data(), toRead, &readBytes)) {
                    if (errOut) *errOut = QStringLiteral("Download read failed (%1)").arg(GetLastError());
                    ok = false;
                    break;
                }
                if (readBytes == 0) {
                    break;
                }
                if (outMemory) {
                    outMemory->append(buf.data(), static_cast<int>(readBytes));
                }
                if (!outFilePath.isEmpty()) {
                    if (file.write(buf.data(), static_cast<qint64>(readBytes)) != static_cast<qint64>(readBytes)) {
                        if (errOut) *errOut = QStringLiteral("Disk write failed");
                        ok = false;
                        break;
                    }
                }
                received += static_cast<qint64>(readBytes);
                if (onProgress) {
                    onProgress(received, contentLen);
                }
            }
        }
    } else {
        if (errOut) *errOut = QStringLiteral("Could not reach update server (%1)").arg(GetLastError());
    }

    if (!outFilePath.isEmpty()) {
        file.close();
        if (!ok) {
            QFile::remove(outFilePath);
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    closeSession();
    return ok;
}
#endif

} // namespace

UpdateChecker::UpdateChecker(QObject *parent) : QObject(parent) {}

UpdateChecker::~UpdateChecker() = default;

QString UpdateChecker::currentVersion() {
    return QStringLiteral("%1.%2.%3")
        .arg(CLIENT_VERSION_MAJOR)
        .arg(CLIENT_VERSION_MINOR)
        .arg(CLIENT_VERSION_REVISION);
}

bool UpdateChecker::isNewerVersion(const QString &remoteVer, const QString &localVer) {
    int r[3]{};
    int l[3]{};
    if (!ParseSemver(remoteVer, r) || !ParseSemver(localVer, l)) {
        return false;
    }
    for (int i = 0; i < 3; ++i) {
        if (r[i] != l[i]) {
            return r[i] > l[i];
        }
    }
    return false;
}

void UpdateChecker::checkForUpdates(bool manual) {
    if (m_checking) {
        return;
    }
    m_checking = true;

#ifdef _WIN32
    std::thread([this, manual]() {
        QByteArray raw;
        QString err;
        const bool ok = HttpFetchWin(QString::fromLatin1(kDefaultManifestUrl), &raw, QString(), nullptr, nullptr, &err);
        QMetaObject::invokeMethod(this, [this, manual, ok, raw, err]() {
            m_checking = false;
            if (!ok) {
                Q_EMIT checkFailed(err, manual);
                return;
            }
            QJsonParseError jerr{};
            const QJsonDocument doc = QJsonDocument::fromJson(raw, &jerr);
            if (jerr.error != QJsonParseError::NoError || !doc.isObject()) {
                Q_EMIT checkFailed(QStringLiteral("Invalid update manifest JSON"), manual);
                return;
            }
            const QJsonObject root = doc.object();
            const QJsonObject win = root.value(QStringLiteral("windows")).toObject();

            UpdateInfo info;
            info.version = root.value(QStringLiteral("version")).toString().trimmed();
            info.notes = root.value(QStringLiteral("notes")).toString().trimmed();
            info.releasePageUrl = root.value(QStringLiteral("release_page")).toString(QStringLiteral("https://stratumplus.org/#downloads"));
            info.installerUrl = win.value(QStringLiteral("installer_url")).toString().trimmed();
            info.installerSha256 = win.value(QStringLiteral("installer_sha256")).toString().trimmed().toLower();
            info.portableUrl = win.value(QStringLiteral("portable_url")).toString().trimmed();
            info.portableSha256 = win.value(QStringLiteral("portable_sha256")).toString().trimmed().toLower();

            if (info.version.isEmpty()) {
                Q_EMIT checkFailed(QStringLiteral("Manifest missing version field"), manual);
                return;
            }
            if (isNewerVersion(info.version, currentVersion())) {
                Q_EMIT updateAvailable(info, manual);
            } else {
                Q_EMIT alreadyUpToDate(currentVersion(), manual);
            }
        }, Qt::QueuedConnection);
    }).detach();
#else
    auto *nam = new QNetworkAccessManager(this);
    QNetworkRequest req(QUrl(QString::fromLatin1(kDefaultManifestUrl)));
    req.setAttribute(QNetworkRequest::FollowRedirectsAttribute, true);
    req.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("BitcoinPlus-Updater/") + currentVersion());
    QNetworkReply *reply = nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, nam, reply, manual]() {
        m_checking = false;
        const QByteArray raw = reply->readAll();
        const auto netErr = reply->error();
        const QString errStr = reply->errorString();
        reply->deleteLater();
        nam->deleteLater();

        if (netErr != QNetworkReply::NoError) {
            Q_EMIT checkFailed(errStr, manual);
            return;
        }
        QJsonParseError jerr{};
        const QJsonDocument doc = QJsonDocument::fromJson(raw, &jerr);
        if (jerr.error != QJsonParseError::NoError || !doc.isObject()) {
            Q_EMIT checkFailed(QStringLiteral("Invalid update manifest JSON"), manual);
            return;
        }
        const QJsonObject root = doc.object();
        const QJsonObject win = root.value(QStringLiteral("windows")).toObject();

        UpdateInfo info;
        info.version = root.value(QStringLiteral("version")).toString().trimmed();
        info.notes = root.value(QStringLiteral("notes")).toString().trimmed();
        info.releasePageUrl = root.value(QStringLiteral("release_page")).toString(QStringLiteral("https://stratumplus.org/#downloads"));
        info.installerUrl = win.value(QStringLiteral("installer_url")).toString().trimmed();
        info.installerSha256 = win.value(QStringLiteral("installer_sha256")).toString().trimmed().toLower();
        info.portableUrl = win.value(QStringLiteral("portable_url")).toString().trimmed();
        info.portableSha256 = win.value(QStringLiteral("portable_sha256")).toString().trimmed().toLower();

        if (info.version.isEmpty()) {
            Q_EMIT checkFailed(QStringLiteral("Manifest missing version field"), manual);
            return;
        }
        if (isNewerVersion(info.version, currentVersion())) {
            Q_EMIT updateAvailable(info, manual);
        } else {
            Q_EMIT alreadyUpToDate(currentVersion(), manual);
        }
    });
#endif
}

void UpdateChecker::downloadAndInstallWindows(const UpdateInfo &info, QWidget *parentWidget) {
#ifdef _WIN32
    if (info.installerUrl.isEmpty() || info.installerSha256.size() != 64) {
        QMessageBox::warning(parentWidget, tr("Update Download Error"),
                             tr("The update manifest is missing a valid Windows installer URL or SHA-256 checksum."));
        return;
    }

    QString safeVer = info.version;
    safeVer.remove(QRegularExpression(QStringLiteral("[^0-9A-Za-z._-]")));
    const QString destPath = QDir::toNativeSeparators(
        QDir::tempPath() + QStringLiteral("/bitcoinplus-%1-setup.exe").arg(safeVer));

    auto *progress = new QProgressDialog(
        tr("Downloading Bitcoin+ v%1 installer...").arg(info.version),
        tr("Cancel"), 0, 100, parentWidget);
    progress->setWindowTitle(tr("Downloading Update"));
    progress->setWindowModality(Qt::WindowModal);
    progress->setAutoClose(false);
    progress->setAutoReset(false);
    progress->show();

    QPointer<QProgressDialog> safeProgress(progress);
    QPointer<QWidget> safeParent(parentWidget);

    auto cancelled = std::make_shared<std::atomic<bool>>(false);
    connect(progress, &QProgressDialog::canceled, progress, [cancelled]() {
        cancelled->store(true);
    });

    std::thread([this, info, destPath, safeProgress, safeParent, cancelled]() {
        QString err;
        bool ok = HttpFetchWin(
            info.installerUrl,
            nullptr,
            destPath,
            [this, safeProgress](qint64 rec, qint64 total) {
                QMetaObject::invokeMethod(this, [safeProgress, rec, total]() {
                    if (!safeProgress) return;
                    if (total > 0) {
                        const int pct = static_cast<int>((rec * 100) / total);
                        safeProgress->setMaximum(100);
                        safeProgress->setValue(std::clamp(pct, 0, 100));
                    } else {
                        safeProgress->setMaximum(0);
                    }
                }, Qt::QueuedConnection);
            },
            cancelled.get(),
            &err);

        QString actualHash;
        if (ok) {
            QFile f(destPath);
            if (!f.open(QIODevice::ReadOnly)) {
                ok = false;
                err = QStringLiteral("Failed to open downloaded installer for verification");
            } else {
                CSHA256 hasher;
                char chunk[65536];
                while (true) {
                    const qint64 n = f.read(chunk, sizeof(chunk));
                    if (n <= 0) break;
                    hasher.Write(reinterpret_cast<const uint8_t *>(chunk), static_cast<size_t>(n));
                }
                uint8_t digest[CSHA256::OUTPUT_SIZE];
                hasher.Finalize(digest);
                actualHash = QString::fromStdString(HexStr(digest)).toLower();
                f.close();
                if (actualHash != info.installerSha256) {
                    ok = false;
                    err = QStringLiteral("SHA-256 verification failed!\nExpected: %1\nActual:   %2")
                              .arg(info.installerSha256, actualHash);
                    QFile::remove(destPath);
                }
            }
        }

        QMetaObject::invokeMethod(this, [safeProgress, safeParent, destPath, info, ok, err, cancelled]() {
            const bool wasCancelled = cancelled->load();
            if (safeProgress) {
                safeProgress->disconnect();
                safeProgress->hide();
                safeProgress->deleteLater();
            }
            if (wasCancelled) {
                return;
            }
            if (!ok) {
                QMessageBox::critical(safeParent.data(), tr("Update Failed"), err);
                return;
            }

            QMessageBox::information(
                safeParent.data(),
                tr("Installing Bitcoin+ v%1").arg(info.version),
                tr("Download verified (SHA-256 matched).\n\n"
                   "Bitcoin+ will now close and launch the v%1 installer.")
                    .arg(info.version));

            const std::wstring wDest = destPath.toStdWString();
            const std::wstring wDir = QDir::toNativeSeparators(QDir::tempPath()).toStdWString();
            HWND hwnd = safeParent ? reinterpret_cast<HWND>(safeParent->winId()) : nullptr;
            HINSTANCE hRes = ShellExecuteW(hwnd, L"open", wDest.c_str(), nullptr, wDir.c_str(), SW_SHOWNORMAL);
            if (reinterpret_cast<intptr_t>(hRes) <= 32) {
                hRes = ShellExecuteW(hwnd, L"runas", wDest.c_str(), nullptr, wDir.c_str(), SW_SHOWNORMAL);
            }
            if (reinterpret_cast<intptr_t>(hRes) <= 32) {
                QMessageBox::critical(
                    safeParent.data(),
                    tr("Launch Failed"),
                    tr("Could not start installer at:\n%1\n(ShellExecute code: %2)")
                        .arg(destPath)
                        .arg(static_cast<qint64>(reinterpret_cast<intptr_t>(hRes))));
                return;
            }
            QApplication::quit();
        }, Qt::QueuedConnection);
    }).detach();
#else
    Q_UNUSED(info);
    Q_UNUSED(parentWidget);
#endif
}
