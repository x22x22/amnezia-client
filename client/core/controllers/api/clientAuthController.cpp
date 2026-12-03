#include "clientAuthController.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QRegularExpression>
#include <QSysInfo>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRandomGenerator>
#include <QStandardPaths>
#include <QUrlQuery>

#include "secureQSettings.h"

namespace
{
    const QString authAccessTokenKey = QStringLiteral("Auth/accessToken");
    const QString authRefreshTokenKey = QStringLiteral("Auth/refreshToken");
    const QString authAccessExpiresAtKey = QStringLiteral("Auth/accessExpiresAt");
    const QString authUserNameKey = QStringLiteral("Auth/userName");
    const QString authPendingNonceKey = QStringLiteral("Auth/pendingNonce");
    const QString authPendingVerifierKey = QStringLiteral("Auth/pendingVerifier");
    const QString authBaseUrlKey = QStringLiteral("Auth/baseUrl");
    const QString defaultBaseUrl = QStringLiteral("https://ais2a.sunlinecloud.cn");
    const QString callbackScheme = QStringLiteral("amneziavpn");
    const QString callbackHost = QStringLiteral("wecom-auth");
    const QString credentialsFileName = QStringLiteral("ais-auth.txt");
    const int refreshMarginSeconds = 300;

    QByteArray randomUrlSafeToken(int byteCount)
    {
        QByteArray buffer(byteCount, '\0');
        for (int i = 0; i < byteCount; ++i) {
            buffer[i] = static_cast<char>(QRandomGenerator::global()->bounded(256));
        }
        return buffer.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    }

    QString base64UrlSha256(const QByteArray &value)
    {
        const QByteArray digest = QCryptographicHash::hash(value, QCryptographicHash::Sha256);
        return QString::fromLatin1(digest.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
    }

    QString describeNetworkFailure(QNetworkReply *reply, const QJsonObject &payload)
    {
        const QString serviceMessage = payload.value(QStringLiteral("message")).toString();
        if (!serviceMessage.isEmpty() && serviceMessage != QStringLiteral("成功")) {
            return serviceMessage;
        }
        const int statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (statusCode == 401 || statusCode == 403) {
            return QStringLiteral("unauthorized");
        }
        if (statusCode >= 500) {
            return QStringLiteral("server_error");
        }
        if (statusCode == 0 || reply->error() != QNetworkReply::NoError) {
            return QStringLiteral("network_error");
        }
        return QStringLiteral("request_failed");
    }
}

ClientAuthController::ClientAuthController(SecureQSettings *settings, QNetworkAccessManager *networkManager,
                                           QObject *parent)
    : QObject(parent), m_settings(settings), m_networkManager(networkManager)
{
    m_userName = m_settings->value(authUserNameKey).toString();
    m_accessToken = m_settings->value(authAccessTokenKey).toString();
    m_refreshToken = m_settings->value(authRefreshTokenKey).toString();
    if (!m_accessToken.isEmpty()) {
        m_state = State::LoggedIn;
    }
}

ClientAuthController::State ClientAuthController::state() const
{
    return m_state;
}

bool ClientAuthController::isLoggedIn() const
{
    if (m_accessToken.isEmpty()) {
        return false;
    }
    return m_state != State::Authorizing && m_state != State::Exchanging && m_state != State::Failed;
}

QString ClientAuthController::userName() const
{
    return m_userName;
}

QString ClientAuthController::errorReason() const
{
    return m_errorReason;
}

QString ClientAuthController::accessToken() const
{
    return m_accessToken;
}

QString ClientAuthController::baseUrl() const
{
    QString value = m_settings->value(authBaseUrlKey).toString().trimmed();
    if (value.isEmpty()) {
        value = qEnvironmentVariable("AMNEZIA_AIS_BASE_URL", defaultBaseUrl);
    }
    while (value.endsWith(QLatin1Char('/'))) {
        value.chop(1);
    }
    return value;
}

QString ClientAuthController::pendingNonce() const
{
    return m_settings->value(authPendingNonceKey).toString();
}

QString ClientAuthController::pendingVerifier() const
{
    return m_settings->value(authPendingVerifierKey).toString();
}

void ClientAuthController::setState(State state)
{
    if (m_state == state) {
        return;
    }
    m_state = state;
    emit stateChanged();
}

void ClientAuthController::beginLogin()
{
    const QString verifier = QString::fromLatin1(randomUrlSafeToken(32));
    const QString nonce = QString::fromLatin1(randomUrlSafeToken(24));

    m_settings->setValue(authPendingVerifierKey, verifier);
    m_settings->setValue(authPendingNonceKey, nonce);
    m_errorReason.clear();

    QUrl url(baseUrl() + QStringLiteral("/api/auth/wecom/client/start"));
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("client_redirect"), callbackScheme);
    query.addQueryItem(QStringLiteral("state"), nonce);
    query.addQueryItem(QStringLiteral("code_challenge"), base64UrlSha256(verifier.toUtf8()));
    query.addQueryItem(QStringLiteral("redirect"), QStringLiteral("/home"));
    url.setQuery(query);

    setState(State::Authorizing);
    emit authorizationUrlReady(url.toString());
}

bool ClientAuthController::handleCallbackUrl(const QUrl &url)
{
    const QString scheme = url.scheme().toLower();
    const QString host = url.host().toLower();
    const QString path = url.path().toLower();

    if (scheme != callbackScheme || (host != callbackHost && path != QStringLiteral("/") + callbackHost)) {
        return false;
    }

    const QUrlQuery query(url);
    const QString error = query.queryItemValue(QStringLiteral("error"));
    const QString state = query.queryItemValue(QStringLiteral("state"));
    const QString grant = query.queryItemValue(QStringLiteral("grant"));

    if (!state.isEmpty() && state != pendingNonce()) {
        failLogin(QStringLiteral("state_mismatch"));
        return true;
    }
    if (!error.isEmpty()) {
        failLogin(error);
        return true;
    }
    if (grant.isEmpty()) {
        failLogin(QStringLiteral("grant_missing"));
        return true;
    }

    const QString verifier = pendingVerifier();
    if (verifier.isEmpty()) {
        failLogin(QStringLiteral("verifier_missing"));
        return true;
    }

    QJsonObject client;
    client[QStringLiteral("name")] = QSysInfo::machineHostName();
    client[QStringLiteral("platform")] = QSysInfo::productType();
    client[QStringLiteral("version")] = QCoreApplication::applicationVersion();

    QJsonObject payload;
    payload[QStringLiteral("grant")] = grant;
    payload[QStringLiteral("code_verifier")] = verifier;
    payload[QStringLiteral("client")] = client;

    setState(State::Exchanging);
    sendJson(QStringLiteral("/api/auth/client/exchange"), QJsonDocument(payload).toJson(QJsonDocument::Compact),
             [this](const QJsonObject &response) {
                 const QJsonObject envelope = response.value(QStringLiteral("data")).toObject();
                 const QJsonObject data = envelope.isEmpty() ? response : envelope;
                 TokenPair tokens;
                 tokens.accessToken = data.value(QStringLiteral("accessToken")).toString();
                 tokens.refreshToken = data.value(QStringLiteral("refreshToken")).toString();
                 const QJsonObject user = data.value(QStringLiteral("user")).toObject();
                 tokens.userName = user.value(QStringLiteral("username")).toString();
                 if (tokens.userName.isEmpty()) {
                     tokens.userName = user.value(QStringLiteral("name")).toString();
                 }
                 if (tokens.accessToken.isEmpty()) {
                     failLogin(QStringLiteral("exchange_empty_token"));
                     return;
                 }
                 const int expiresIn = data.value(QStringLiteral("expiresIn")).toInt(7200);
                 storeTokens(tokens, expiresIn);
                 m_settings->remove(authPendingNonceKey);
                 m_settings->remove(authPendingVerifierKey);
                 setState(State::LoggedIn);
                 emit loginFinished();
                 fetchVpnConfig();
             },
             [this](const QString &reason) { failLogin(reason); });
    return true;
}

void ClientAuthController::storeTokens(const TokenPair &tokens, int expiresIn)
{
    m_accessToken = tokens.accessToken;
    m_refreshToken = tokens.refreshToken;
    if (!tokens.userName.isEmpty()) {
        m_userName = tokens.userName;
    }

    m_settings->setValue(authAccessTokenKey, m_accessToken);
    m_settings->setValue(authRefreshTokenKey, m_refreshToken);
    m_settings->setValue(authUserNameKey, m_userName);
    m_settings->setValue(authAccessExpiresAtKey,
                         QDateTime::currentSecsSinceEpoch() + static_cast<qint64>(expiresIn));

    if (QFile::exists(credentialFilePath())) {
        prepareOpenVpnCredentials(m_userName);
    }
}

void ClientAuthController::clearTokens()
{
    m_accessToken.clear();
    m_refreshToken.clear();
    m_settings->remove(authAccessTokenKey);
    m_settings->remove(authRefreshTokenKey);
    m_settings->remove(authAccessExpiresAtKey);
    m_settings->remove(authUserNameKey);
}

void ClientAuthController::failLogin(const QString &reason)
{
    m_errorReason = reason;
    setState(State::Failed);
    emit loginFailed(reason);
}

void ClientAuthController::sendJson(const QString &path, const QByteArray &body,
                                    std::function<void(const QJsonObject &)> onSuccess,
                                    std::function<void(const QString &)> onFailure)
{
    QNetworkRequest request{QUrl(baseUrl() + path)};
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));

    QNetworkReply *reply = m_networkManager->post(request, body);
    connect(reply, &QNetworkReply::finished, this, [reply, onSuccess, onFailure]() {
        const QByteArray responseBody = reply->readAll();
        reply->deleteLater();
        QJsonObject payload = QJsonDocument::fromJson(responseBody).object();
        if (reply->error() != QNetworkReply::NoError) {
            onFailure(describeNetworkFailure(reply, payload));
            return;
        }
        const int serviceCode = payload.value(QStringLiteral("code")).toInt(200);
        if (serviceCode != 200) {
            onFailure(describeNetworkFailure(reply, payload));
            return;
        }
        onSuccess(payload);
    });
}

void ClientAuthController::refreshSession(bool force)
{
    if (m_refreshInFlight) {
        return;
    }
    if (m_refreshToken.isEmpty()) {
        failLogin(QStringLiteral("refresh_token_missing"));
        return;
    }

    const qint64 expiresAt = m_settings->value(authAccessExpiresAtKey).toLongLong();
    if (!force && expiresAt > 0 && QDateTime::currentSecsSinceEpoch() + refreshMarginSeconds < expiresAt) {
        return;
    }

    m_refreshInFlight = true;
    QJsonObject payload;
    payload[QStringLiteral("refreshToken")] = m_refreshToken;
    sendJson(QStringLiteral("/api/auth/client/refresh"), QJsonDocument(payload).toJson(QJsonDocument::Compact),
             [this](const QJsonObject &response) {
                 m_refreshInFlight = false;
                 const QJsonObject envelope = response.value(QStringLiteral("data")).toObject();
                 const QJsonObject data = envelope.isEmpty() ? response : envelope;
                 TokenPair tokens;
                 tokens.accessToken = data.value(QStringLiteral("accessToken")).toString();
                 tokens.refreshToken = data.value(QStringLiteral("refreshToken")).toString();
                 const QJsonObject user = data.value(QStringLiteral("user")).toObject();
                 tokens.userName = user.value(QStringLiteral("username")).toString();
                 if (tokens.accessToken.isEmpty()) {
                     failLogin(QStringLiteral("refresh_empty_token"));
                     return;
                 }
                 storeTokens(tokens, data.value(QStringLiteral("expiresIn")).toInt(7200));
                 setState(State::LoggedIn);
                 if (m_configRetryAfterRefresh) {
                     fetchVpnConfig();
                 }
             },
             [this](const QString &reason) {
                 m_refreshInFlight = false;
                 m_configRetryAfterRefresh = false;
                 clearTokens();
                 failLogin(reason);
             });
}

void ClientAuthController::logout()
{
    if (!m_accessToken.isEmpty()) {
        QNetworkRequest request{QUrl(baseUrl() + QStringLiteral("/api/auth/client/logout"))};
        request.setRawHeader("Authorization", "Bearer " + m_accessToken.toUtf8());
        request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        QNetworkReply *reply = m_networkManager->post(request, QByteArray("{}"));
        connect(reply, &QNetworkReply::finished, reply, &QNetworkReply::deleteLater);
    }
    clearTokens();
    QFile::remove(credentialFilePath());
    m_errorReason.clear();
    setState(State::LoggedOut);
}

QString ClientAuthController::credentialFilePath() const
{
    const QString directory = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
            + QStringLiteral("/config");
    QDir().mkpath(directory);
    return directory + QLatin1Char('/') + credentialsFileName;
}

void ClientAuthController::prepareOpenVpnCredentials(const QString &userName)
{
    const QString path = credentialFilePath();
    QFile file(path);
    if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        file.write(userName.toUtf8() + '\n' + m_accessToken.toUtf8() + '\n');
        file.close();
        file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    }
}

void ClientAuthController::fetchVpnConfig()
{
    if (m_accessToken.isEmpty()) {
        failLogin(QStringLiteral("access_token_missing"));
        return;
    }

    setState(State::FetchingConfig);
    QNetworkRequest request{QUrl(baseUrl() + QStringLiteral("/api/auth/client/vpn/config"))};
    request.setRawHeader("Authorization", "Bearer " + m_accessToken.toUtf8());

    QNetworkReply *reply = m_networkManager->get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            const int statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (statusCode == 401 && !m_refreshInFlight && !m_configRetryAfterRefresh
                && !m_refreshToken.isEmpty()) {
                m_configRetryAfterRefresh = true;
                refreshSession(true);
                return;
            }
            setState(State::LoggedIn);
            emit vpnConfigFailed(describeNetworkFailure(reply, QJsonObject()));
            return;
        }
        const QString config = QString::fromUtf8(reply->readAll());
        if (config.trimmed().isEmpty()) {
            setState(State::LoggedIn);
            emit vpnConfigFailed(QStringLiteral("empty_config"));
            return;
        }
        m_configRetryAfterRefresh = false;
        prepareOpenVpnCredentials(m_userName);
        const QString credentialPath = credentialFilePath();
        QString prepared = config;
        prepared.remove(QRegularExpression(QStringLiteral("^auth-user-pass.*$"),
                                           QRegularExpression::MultilineOption));
        prepared = prepared.trimmed();
        prepared += QStringLiteral("\nauth-user-pass \"") + credentialPath + QStringLiteral("\"\n");
        setState(State::LoggedIn);
        emit vpnConfigReceived(prepared, m_userName);
    });
}
