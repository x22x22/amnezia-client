#ifndef CLIENTAUTHCONTROLLER_H
#define CLIENTAUTHCONTROLLER_H

#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QUrl>

#include <functional>

class SecureQSettings;

class ClientAuthController : public QObject
{
    Q_OBJECT

public:
    enum class State {
        LoggedOut,
        Authorizing,
        Exchanging,
        FetchingConfig,
        LoggedIn,
        Failed
    };
    Q_ENUM(State)

    explicit ClientAuthController(SecureQSettings *settings, QNetworkAccessManager *networkManager,
                                  QObject *parent = nullptr);

    State state() const;
    bool isLoggedIn() const;
    QString userName() const;
    QString errorReason() const;
    QString accessToken() const;

public slots:
    void beginLogin();
    bool handleCallbackUrl(const QUrl &url);
    void logout();
    void refreshSession(bool force = false);
    void fetchVpnConfig();

signals:
    void stateChanged();
    void authorizationUrlReady(const QString &url);
    void loginFinished();
    void loginFailed(const QString &reason);
    void vpnConfigReceived(const QString &config, const QString &userName);
    void vpnConfigFailed(const QString &reason);

private:
    struct TokenPair {
        QString accessToken;
        QString refreshToken;
        QString userName;
    };

    QString baseUrl() const;
    QString pendingNonce() const;
    QString pendingVerifier() const;
    void setState(State state);
    void failLogin(const QString &reason);
    void storeTokens(const TokenPair &tokens, int expiresIn);
    void clearTokens();
    void sendJson(const QString &path, const QByteArray &body,
                  std::function<void(const QJsonObject &)> onSuccess,
                  std::function<void(const QString &)> onFailure);
    void prepareOpenVpnCredentials(const QString &userName);
    QString credentialFilePath() const;

    SecureQSettings *m_settings;
    QNetworkAccessManager *m_networkManager;

    State m_state { State::LoggedOut };
    QString m_errorReason;
    QString m_userName;
    QString m_accessToken;
    QString m_refreshToken;
    bool m_refreshInFlight { false };
    bool m_configRetryAfterRefresh { false };
};

#endif // CLIENTAUTHCONTROLLER_H
