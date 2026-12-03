#include "accountUiController.h"

#include <QDesktopServices>
#include <QUrl>

#include "core/utils/errorStrings.h"
#include "ui/controllers/importUiController.h"
#include "ui/controllers/qml/pageController.h"

AccountUiController::AccountUiController(ClientAuthController *clientAuthController,
                                         ImportUiController *importUiController,
                                         PageController *pageController, QObject *parent)
    : QObject(parent),
      m_clientAuthController(clientAuthController),
      m_importUiController(importUiController),
      m_pageController(pageController)
{
    connect(m_clientAuthController, &ClientAuthController::authorizationUrlReady,
            this, &AccountUiController::openAuthorizationUrl);
    connect(m_clientAuthController, &ClientAuthController::stateChanged, this, [this]() {
        m_busy = m_clientAuthController->state() == ClientAuthController::State::Authorizing
                || m_clientAuthController->state() == ClientAuthController::State::Exchanging
                || m_clientAuthController->state() == ClientAuthController::State::FetchingConfig;
        emit stateChanged();
    });
    connect(m_clientAuthController, &ClientAuthController::loginFinished, this, [this]() {
        m_errorText.clear();
        emit stateChanged();
    });
    connect(m_clientAuthController, &ClientAuthController::loginFailed, this, [this](const QString &reason) {
        m_errorText = reason;
        emit stateChanged();
    });
    connect(m_clientAuthController, &ClientAuthController::vpnConfigReceived,
            this, &AccountUiController::importVpnConfig);
    connect(m_clientAuthController, &ClientAuthController::vpnConfigFailed, this, [this](const QString &reason) {
        m_errorText = reason;
        emit stateChanged();
    });
    connect(m_importUiController, &ImportUiController::importFinished, this, [this]() {
        if (!m_importFromAccount) {
            return;
        }
        m_importFromAccount = false;
        emit vpnConfigImported();
        m_pageController->goToPageHome();
    });
    connect(m_importUiController, &ImportUiController::importErrorOccurred, this,
            [this](ErrorCode errorCode, bool) {
                if (!m_importFromAccount) {
                    return;
                }
                m_importFromAccount = false;
                m_errorText = errorString(errorCode);
                emit stateChanged();
            });

    if (m_clientAuthController->isLoggedIn()) {
        m_clientAuthController->refreshSession();
    }
}

bool AccountUiController::isLoggedIn() const
{
    return m_clientAuthController->isLoggedIn();
}

bool AccountUiController::isBusy() const
{
    return m_busy;
}

QString AccountUiController::userName() const
{
    return m_clientAuthController->userName();
}

QString AccountUiController::errorText() const
{
    return m_errorText;
}

void AccountUiController::loginWithWecom()
{
    m_errorText.clear();
    m_clientAuthController->beginLogin();
}

void AccountUiController::logout()
{
    m_clientAuthController->logout();
    m_errorText.clear();
    emit stateChanged();
}

void AccountUiController::retryVpnConfig()
{
    m_errorText.clear();
    m_clientAuthController->fetchVpnConfig();
}

void AccountUiController::openAuthorizationUrl(const QString &url)
{
    QDesktopServices::openUrl(QUrl(url));
}

void AccountUiController::importVpnConfig(const QString &config)
{
    if (!m_importUiController->extractConfigFromData(config)) {
        m_errorText = errorString(ErrorCode::ImportInvalidConfigError);
        emit stateChanged();
        return;
    }
    m_importFromAccount = true;
    m_importUiController->importConfig();
}
