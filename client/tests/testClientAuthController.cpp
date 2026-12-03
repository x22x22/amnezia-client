#include "core/controllers/api/clientAuthController.h"
#include "secureQSettings.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTest>
#include <QUrlQuery>

class MockAisServer : public QObject
{
public:
    struct Response {
        int status { 200 };
        QByteArray body;
        QByteArray contentType { "application/json" };
    };

    struct Request {
        QString method;
        QString path;
        QHash<QString, QString> headers;
        QByteArray body;
    };

    bool start()
    {
        return m_server.listen(QHostAddress::LocalHost, 0);
    }

    QString baseUrl() const
    {
        return QStringLiteral("http://127.0.0.1:%1").arg(m_server.serverPort());
    }

    void setResponse(const QString &path, const Response &response)
    {
        m_responses.insert(path, response);
    }

    void enqueueResponse(const QString &path, const Response &response)
    {
        m_queue[path].append(response);
    }

    QList<Request> requests() const
    {
        return m_requests;
    }

    QList<Request> requestsFor(const QString &path) const
    {
        QList<Request> matching;
        for (const Request &request : m_requests) {
            if (request.path == path) {
                matching.append(request);
            }
        }
        return matching;
    }

    void reset()
    {
        m_requests.clear();
        m_queue.clear();
    }

    MockAisServer()
    {
        connect(&m_server, &QTcpServer::newConnection, this, [this]() {
            while (QTcpSocket *socket = m_server.nextPendingConnection()) {
                connect(socket, &QTcpSocket::readyRead, this, [this, socket]() { readRequest(socket); });
                connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
            }
        });
    }

private:
    void readRequest(QTcpSocket *socket)
    {
        m_buffers[socket].append(socket->readAll());
        QByteArray &buffer = m_buffers[socket];
        const int headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd < 0) {
            return;
        }
        const QList<QByteArray> headerLines = buffer.left(headerEnd).split('\n');
        if (headerLines.isEmpty()) {
            return;
        }
        const QList<QByteArray> requestLine = headerLines.first().trimmed().split(' ');
        if (requestLine.size() < 2) {
            return;
        }
        int contentLength = 0;
        QHash<QString, QString> headers;
        for (int index = 1; index < headerLines.size(); ++index) {
            const QByteArray line = headerLines.at(index).trimmed();
            const int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            const QString name = QString::fromLatin1(line.left(colon)).toLower();
            const QString value = QString::fromLatin1(line.mid(colon + 1)).trimmed();
            headers.insert(name, value);
            if (name == QLatin1String("content-length")) {
                contentLength = value.toInt();
            }
        }
        if (buffer.size() < headerEnd + 4 + contentLength) {
            return;
        }
        Request request;
        request.method = QString::fromLatin1(requestLine.at(0));
        request.path = QString::fromLatin1(requestLine.at(1));
        request.headers = headers;
        request.body = buffer.mid(headerEnd + 4, contentLength);
        m_requests.append(request);
        m_buffers.remove(socket);
        writeResponse(socket, takeResponse(request.path));
    }

    Response takeResponse(const QString &path)
    {
        if (m_queue.contains(path) && !m_queue[path].isEmpty()) {
            return m_queue[path].takeFirst();
        }
        return m_responses.value(path);
    }

    void writeResponse(QTcpSocket *socket, const Response &response)
    {
        QByteArray head = "HTTP/1.1 " + QByteArray::number(response.status) + " OK\r\n";
        head += "Content-Type: " + response.contentType + "\r\n";
        head += "Content-Length: " + QByteArray::number(response.body.size()) + "\r\n";
        head += "Connection: close\r\n\r\n";
        socket->write(head + response.body);
        socket->flush();
        socket->disconnectFromHost();
    }

    QTcpServer m_server;
    QHash<QTcpSocket *, QByteArray> m_buffers;
    QHash<QString, Response> m_responses;
    QHash<QString, QList<Response>> m_queue;
    QList<Request> m_requests;
};

class TestClientAuthController : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void cleanup();

    void beginLoginBuildsPkceAuthorizationUrl();
    void callbackIgnoresForeignScheme();
    void callbackRejectsUnknownState();
    void exchangeParsesFlatResponse();
    void exchangeParsesWrappedResponse();
    void parsesRealAisContractSample();
    void callbackPassesServerErrorReason();
    void vpnConfigWritesCredentialFile();
    void unauthorizedConfigRefreshesOnlyOnce();
    void expiredSessionRefreshesOnStartup();
    void concurrentRefreshSendsOneRequest();
    void configWithExistingAuthUserPassIsReplaced();
    void credentialNameUsesPortalUsernameNotId();
    void emptyConfigIsRejected();
    void unauthorizedExchangeReportsStableReason();
    void retryFetchesConfigWithoutSigningInAgain();
    void logoutClearsTokensAndCredentialFile();

private:
    QString credentialFilePath() const;

    MockAisServer *m_server { nullptr };
    SecureQSettings *m_settings { nullptr };
};

static QByteArray urlSafeSha256(const QByteArray &value)
{
    return QCryptographicHash::hash(value, QCryptographicHash::Sha256).toBase64(
            QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}

void TestClientAuthController::initTestCase()
{
    QStandardPaths::setTestModeEnabled(true);
}

void TestClientAuthController::init()
{
    m_server = new MockAisServer;
    QVERIFY(m_server->start());

    m_settings = new SecureQSettings(QStringLiteral("AmneziaTestOrg"),
                                     QStringLiteral("AmneziaTestApp"), nullptr, false);
    m_settings->clearSettings();
    m_settings->setValue(QStringLiteral("Auth/baseUrl"), m_server->baseUrl());
}

void TestClientAuthController::cleanup()
{
    QFile::remove(credentialFilePath());
    delete m_settings;
    m_settings = nullptr;
    delete m_server;
    m_server = nullptr;
}

QString TestClientAuthController::credentialFilePath() const
{
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
            + QStringLiteral("/config/ais-auth.txt");
}

void TestClientAuthController::beginLoginBuildsPkceAuthorizationUrl()
{
    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy spy(&controller, &ClientAuthController::authorizationUrlReady);

    controller.beginLogin();

    QCOMPARE(spy.count(), 1);
    const QUrl url(spy.first().first().toString());
    QCOMPARE(url.scheme(), QStringLiteral("http"));
    QCOMPARE(url.path(), QStringLiteral("/api/auth/wecom/client/start"));

    const QUrlQuery query(url);
    QCOMPARE(query.queryItemValue(QStringLiteral("client_redirect")), QStringLiteral("amneziavpn"));
    QCOMPARE(query.queryItemValue(QStringLiteral("redirect")), QStringLiteral("/home"));

    const QString challenge = query.queryItemValue(QStringLiteral("code_challenge"),
                                                   QUrl::FullyDecoded);
    QCOMPARE(challenge.size(), 43);
    QVERIFY(!challenge.contains(QLatin1Char('=')));

    const QString verifier = m_settings->value(QStringLiteral("Auth/pendingVerifier")).toString();
    QVERIFY(!verifier.isEmpty());
    QCOMPARE(QString::fromLatin1(urlSafeSha256(verifier.toUtf8())), challenge);

    const QString nonce = query.queryItemValue(QStringLiteral("state"), QUrl::FullyDecoded);
    QCOMPARE(nonce, m_settings->value(QStringLiteral("Auth/pendingNonce")).toString());
}

void TestClientAuthController::callbackIgnoresForeignScheme()
{
    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));

    QVERIFY(!controller.handleCallbackUrl(QUrl(QStringLiteral("https://evil.example/wecom-auth?grant=x"))));
    QVERIFY(!controller.handleCallbackUrl(QUrl(QStringLiteral("amneziavpn://other-host?grant=x"))));
    QVERIFY(m_server->requests().isEmpty());
}

void TestClientAuthController::callbackRejectsUnknownState()
{
    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    controller.beginLogin();
    QSignalSpy spy(&controller, &ClientAuthController::loginFailed);

    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=abc&state=not-the-nonce"))));

    QCOMPARE(spy.count(), 1);
    QCOMPARE(spy.first().first().toString(), QStringLiteral("state_mismatch"));
    QVERIFY(m_server->requests().isEmpty());
}

void TestClientAuthController::exchangeParsesFlatResponse()
{
    const QByteArray body = "{"
            "\"accessToken\":\"at-flat\","
            "\"refreshToken\":\"rt-flat\","
            "\"expiresIn\":7200,"
            "\"tokenType\":\"Bearer\","
            "\"user\":{\"id\":\"u-1\",\"username\":\"alice\","
            "\"email\":\"a@example.com\",\"name\":\"Alice\"}}";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, body, "application/json" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy ok(&controller, &ClientAuthController::loginFinished);
    QSignalSpy failed(&controller, &ClientAuthController::loginFailed);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    const QString verifier = m_settings->value(QStringLiteral("Auth/pendingVerifier")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));

    QVERIFY(ok.wait(5000));
    QCOMPARE(failed.count(), 0);
    QCOMPARE(controller.accessToken(), QStringLiteral("at-flat"));
    QCOMPARE(controller.userName(), QStringLiteral("alice"));

    const QList<MockAisServer::Request> exchanges =
            m_server->requestsFor(QStringLiteral("/api/auth/client/exchange"));
    QCOMPARE(exchanges.size(), 1);
    const QJsonObject payload = QJsonDocument::fromJson(exchanges.first().body).object();
    QCOMPARE(payload.value(QStringLiteral("grant")).toString(), QStringLiteral("good"));
    QCOMPARE(payload.value(QStringLiteral("code_verifier")).toString(), verifier);
    QCOMPARE(payload.value(QStringLiteral("client")).toObject()
                     .value(QStringLiteral("platform")).toString(),
             QStringLiteral("macos"));
}

void TestClientAuthController::exchangeParsesWrappedResponse()
{
    const QByteArray body = R"({"code":200,"message":"ok","data":{"accessToken":"at-wrapped",)"
                            R"("refreshToken":"rt-wrapped","expiresIn":7200,)"
                            R"("user":{"username":"bob"}}})";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, body, "application/json" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy ok(&controller, &ClientAuthController::loginFinished);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));

    QVERIFY(ok.wait(5000));
    QCOMPARE(controller.accessToken(), QStringLiteral("at-wrapped"));
    QCOMPARE(controller.userName(), QStringLiteral("bob"));
}

void TestClientAuthController::callbackPassesServerErrorReason()
{
    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy ok(&controller, &ClientAuthController::loginFinished);
    QSignalSpy failed(&controller, &ClientAuthController::loginFailed);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(QUrl(QStringLiteral(
            "amneziavpn://wecom-auth?error=client_login_disabled&state=") + nonce)));

    QCOMPARE(failed.count(), 1);
    QCOMPARE(failed.at(0).at(0).toString(), QStringLiteral("client_login_disabled"));
    QCOMPARE(controller.errorReason(), QStringLiteral("client_login_disabled"));
    QVERIFY(!controller.isLoggedIn());
    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/exchange")).size(), 0);
}

void TestClientAuthController::parsesRealAisContractSample()
{
    const QByteArray body = R"({"accessToken":"at-sample","refreshToken":"rt-sample",)"
                            R"("expiresIn":7200,"tokenType":"Bearer",)"
                            R"("user":{"id":"sunline/alice","username":"alice",)"
                            R"("email":"user@example.com","name":"Alice"}})";
    const QByteArray config = "client\ndev tun\nremote vpn.example.com 1194\n";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, body, "application/json" });
    m_server->setResponse(QStringLiteral("/api/auth/client/vpn/config"),
                          { 200, config, "text/plain; charset=utf-8" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy ok(&controller, &ClientAuthController::loginFinished);
    QSignalSpy failed(&controller, &ClientAuthController::loginFailed);

    const qint64 before = QDateTime::currentSecsSinceEpoch();
    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=real&state=") + nonce)));

    QVERIFY(ok.wait(5000));
    QCOMPARE(failed.count(), 0);
    QCOMPARE(controller.accessToken(), QStringLiteral("at-sample"));
    QCOMPARE(m_settings->value(QStringLiteral("Auth/refreshToken")).toString(),
             QStringLiteral("rt-sample"));
    QCOMPARE(controller.userName(), QStringLiteral("alice"));
    const qint64 expiresAt = m_settings->value(QStringLiteral("Auth/accessExpiresAt")).toLongLong();
    QVERIFY(expiresAt >= before + 7200);
    QVERIFY(expiresAt <= QDateTime::currentSecsSinceEpoch() + 7200);
}

void TestClientAuthController::vpnConfigWritesCredentialFile()
{
    const QByteArray exchangeBody = R"({"accessToken":"at-cfg","refreshToken":"rt-cfg",)"
                                    R"("expiresIn":7200,"user":{"username":"carol"}})";
    const QByteArray config = "client\ndev tun\nremote vpn.example 1194\n";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, exchangeBody, "application/json" });
    m_server->setResponse(QStringLiteral("/api/auth/client/vpn/config"),
                          { 200, config, "text/plain; charset=utf-8" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy configReady(&controller, &ClientAuthController::vpnConfigReceived);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));
    QVERIFY(configReady.wait(5000));

    const QList<MockAisServer::Request> fetches =
            m_server->requestsFor(QStringLiteral("/api/auth/client/vpn/config"));
    QCOMPARE(fetches.size(), 1);
    QCOMPARE(fetches.first().headers.value(QStringLiteral("authorization")),
             QStringLiteral("Bearer at-cfg"));

    const QString received = configReady.first().first().toString();
    QVERIFY(received.contains(QStringLiteral("auth-user-pass \"%1\"").arg(credentialFilePath())));

    QFile file(credentialFilePath());
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QList<QByteArray> lines = file.readAll().split('\n');
    QCOMPARE(lines.at(0), QByteArray("carol"));
    QCOMPARE(lines.at(1), QByteArray("at-cfg"));
}

void TestClientAuthController::unauthorizedConfigRefreshesOnlyOnce()
{
    const QByteArray exchangeBody = R"({"accessToken":"at-old","refreshToken":"rt-ok",)"
                                    R"("expiresIn":7200,"user":{"username":"dave"}})";
    const QByteArray refreshBody = R"({"accessToken":"at-new","refreshToken":"rt-new",)"
                                   R"("expiresIn":7200,"user":{"username":"dave"}})";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, exchangeBody, "application/json" });
    m_server->setResponse(QStringLiteral("/api/auth/client/refresh"),
                          { 200, refreshBody, "application/json" });
    m_server->enqueueResponse(QStringLiteral("/api/auth/client/vpn/config"), { 401, "{}" });
    m_server->enqueueResponse(QStringLiteral("/api/auth/client/vpn/config"),
                              { 401, "{}" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy ok(&controller, &ClientAuthController::loginFinished);
    QSignalSpy failed(&controller, &ClientAuthController::vpnConfigFailed);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));
    QVERIFY(ok.wait(5000));

    QVERIFY(failed.wait(5000) || failed.count() > 0);
    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/refresh")).size(), 1);
    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/vpn/config")).size(), 2);
}

void TestClientAuthController::expiredSessionRefreshesOnStartup()
{
    const QByteArray refreshBody = R"({"accessToken":"at-renewed","refreshToken":"rt-renewed",)"
                                   R"("expiresIn":7200,"user":{"username":"erin"}})";
    m_server->setResponse(QStringLiteral("/api/auth/client/refresh"),
                          { 200, refreshBody, "application/json" });

    m_settings->setValue(QStringLiteral("Auth/accessToken"), QStringLiteral("at-stale"));
    m_settings->setValue(QStringLiteral("Auth/refreshToken"), QStringLiteral("rt-stale"));
    m_settings->setValue(QStringLiteral("Auth/accessExpiresAt"),
                         QString::number(QDateTime::currentSecsSinceEpoch() - 60));
    m_settings->setValue(QStringLiteral("Auth/userName"), QStringLiteral("erin"));

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy changed(&controller, &ClientAuthController::stateChanged);

    controller.refreshSession();

    QVERIFY(changed.wait(5000) || controller.accessToken() == QStringLiteral("at-renewed"));
    QCOMPARE(controller.accessToken(), QStringLiteral("at-renewed"));
    QVERIFY(controller.isLoggedIn());
    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/refresh")).size(), 1);
}

void TestClientAuthController::concurrentRefreshSendsOneRequest()
{
    const QByteArray refreshBody = R"({"accessToken":"at-once","refreshToken":"rt-once",)"
                                   R"("expiresIn":7200,"user":{"username":"frank"}})";
    m_server->setResponse(QStringLiteral("/api/auth/client/refresh"),
                          { 200, refreshBody, "application/json" });

    m_settings->setValue(QStringLiteral("Auth/accessToken"), QStringLiteral("at-stale"));
    m_settings->setValue(QStringLiteral("Auth/refreshToken"), QStringLiteral("rt-once"));
    m_settings->setValue(QStringLiteral("Auth/accessExpiresAt"),
                         QString::number(QDateTime::currentSecsSinceEpoch() - 60));

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));

    controller.refreshSession();
    controller.refreshSession();
    controller.refreshSession();
    QTest::qWait(1500);

    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/refresh")).size(), 1);
}

void TestClientAuthController::configWithExistingAuthUserPassIsReplaced()
{
    const QByteArray exchangeBody = R"({"accessToken":"at-rep","refreshToken":"rt-rep",)"
                                    R"("expiresIn":7200,"user":{"username":"gina"}})";
    const QByteArray config = "client\ndev tun\nremote vpn.example 1194\n"
                              "remote-cert-tls server\ndata-ciphers AES-256-GCM\n"
                              "auth-user-pass\n";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, exchangeBody, "application/json" });
    m_server->setResponse(QStringLiteral("/api/auth/client/vpn/config"),
                          { 200, config, "text/plain; charset=utf-8" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy configReady(&controller, &ClientAuthController::vpnConfigReceived);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));
    QVERIFY(configReady.wait(5000));

    const QString received = configReady.first().first().toString();
    QCOMPARE(received.count(QStringLiteral("auth-user-pass")), 1);
    QVERIFY(received.contains(QStringLiteral("auth-user-pass \"%1\"").arg(credentialFilePath())));
    QVERIFY(received.contains(QStringLiteral("remote-cert-tls server")));
    QVERIFY(received.contains(QStringLiteral("data-ciphers AES-256-GCM")));
}

void TestClientAuthController::credentialNameUsesPortalUsernameNotId()
{
    const QByteArray exchangeBody = "{"
            "\"accessToken\":\"at-id\","
            "\"refreshToken\":\"rt-id\","
            "\"expiresIn\":7200,"
            "\"user\":{\"id\":\"sunline/alice\",\"username\":\"alice\","
            "\"email\":\"a@example.com\",\"name\":\"Alice\"}}";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, exchangeBody, "application/json" });
    m_server->setResponse(QStringLiteral("/api/auth/client/vpn/config"),
                          { 200, "client\ndev tun\n", "text/plain; charset=utf-8" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy configReady(&controller, &ClientAuthController::vpnConfigReceived);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));
    QVERIFY(configReady.wait(5000));

    QCOMPARE(controller.userName(), QStringLiteral("alice"));
    QCOMPARE(configReady.first().at(1).toString(), QStringLiteral("alice"));

    QFile file(credentialFilePath());
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll().split('\n').at(0), QByteArray("alice"));
}

void TestClientAuthController::emptyConfigIsRejected()
{
    const QByteArray exchangeBody = R"({"accessToken":"at-empty","refreshToken":"rt-empty",)"
                                    R"("expiresIn":7200,"user":{"username":"hank"}})";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, exchangeBody, "application/json" });
    m_server->setResponse(QStringLiteral("/api/auth/client/vpn/config"),
                          { 200, "   \n", "text/plain; charset=utf-8" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy failed(&controller, &ClientAuthController::vpnConfigFailed);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));

    QVERIFY(failed.wait(5000));
    QCOMPARE(failed.first().first().toString(), QStringLiteral("empty_config"));
}

void TestClientAuthController::unauthorizedExchangeReportsStableReason()
{
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 401, R"({"detail":"unauthorized"})", "application/json" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy failed(&controller, &ClientAuthController::loginFailed);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));

    QVERIFY(failed.wait(5000));
    QCOMPARE(failed.first().first().toString(), QStringLiteral("unauthorized"));
    QVERIFY(!controller.isLoggedIn());
}

void TestClientAuthController::retryFetchesConfigWithoutSigningInAgain()
{
    const QByteArray exchangeBody = R"({"accessToken":"at-retry","refreshToken":"rt-retry",)"
                                    R"("expiresIn":7200,"user":{"username":"ivy"}})";
    m_server->setResponse(QStringLiteral("/api/auth/client/exchange"),
                          { 200, exchangeBody, "application/json" });
    m_server->enqueueResponse(QStringLiteral("/api/auth/client/vpn/config"), { 503, "{}" });
    m_server->enqueueResponse(QStringLiteral("/api/auth/client/vpn/config"),
                              { 200, "client\ndev tun\nremote vpn.example 1194\n",
                                "text/plain; charset=utf-8" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));
    QSignalSpy failed(&controller, &ClientAuthController::vpnConfigFailed);
    QSignalSpy configReady(&controller, &ClientAuthController::vpnConfigReceived);

    controller.beginLogin();
    const QString nonce = m_settings->value(QStringLiteral("Auth/pendingNonce")).toString();
    QVERIFY(controller.handleCallbackUrl(
            QUrl(QStringLiteral("amneziavpn://wecom-auth?grant=good&state=") + nonce)));
    QVERIFY(failed.wait(5000));
    QCOMPARE(failed.first().first().toString(), QStringLiteral("server_error"));

    controller.fetchVpnConfig();

    QVERIFY(configReady.wait(5000));
    QVERIFY(controller.isLoggedIn());
    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/exchange")).size(), 1);
    QCOMPARE(m_server->requestsFor(QStringLiteral("/api/auth/client/vpn/config")).size(), 2);
}

void TestClientAuthController::logoutClearsTokensAndCredentialFile()
{
    QDir().mkpath(QFileInfo(credentialFilePath()).absolutePath());
    QFile file(credentialFilePath());
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write("carol\nat-cfg\n");
    file.close();

    m_settings->setValue(QStringLiteral("Auth/accessToken"), QStringLiteral("at-cfg"));
    m_settings->setValue(QStringLiteral("Auth/refreshToken"), QStringLiteral("rt-cfg"));
    m_settings->setValue(QStringLiteral("Auth/userName"), QStringLiteral("carol"));
    m_server->setResponse(QStringLiteral("/api/auth/client/logout"), { 200, "{}" });

    ClientAuthController controller(m_settings, new QNetworkAccessManager(this));

    controller.logout();
    QTest::qWait(500);

    QVERIFY(!QFile::exists(credentialFilePath()));
    QVERIFY(m_settings->value(QStringLiteral("Auth/accessToken")).toString().isEmpty());
    QVERIFY(m_settings->value(QStringLiteral("Auth/refreshToken")).toString().isEmpty());
    QVERIFY(!controller.isLoggedIn());
}

QTEST_GUILESS_MAIN(TestClientAuthController)
#include "testClientAuthController.moc"
