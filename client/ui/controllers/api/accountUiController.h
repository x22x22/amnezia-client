#ifndef ACCOUNTUICONTROLLER_H
#define ACCOUNTUICONTROLLER_H

#include <QObject>

#include "core/controllers/api/clientAuthController.h"

class ImportUiController;
class PageController;

class AccountUiController : public QObject
{
    Q_OBJECT

    Q_PROPERTY(bool isLoggedIn READ isLoggedIn NOTIFY stateChanged)
    Q_PROPERTY(bool isBusy READ isBusy NOTIFY stateChanged)
    Q_PROPERTY(QString userName READ userName NOTIFY stateChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY stateChanged)

public:
    AccountUiController(ClientAuthController *clientAuthController, ImportUiController *importUiController,
                        PageController *pageController, QObject *parent = nullptr);

    bool isLoggedIn() const;
    bool isBusy() const;
    QString userName() const;
    QString errorText() const;

public slots:
    void loginWithWecom();
    void logout();
    void retryVpnConfig();

signals:
    void stateChanged();
    void vpnConfigImported();

private:
    void openAuthorizationUrl(const QString &url);
    void importVpnConfig(const QString &config);
    static QString describeFailure(const QString &reason);

    ClientAuthController *m_clientAuthController;
    ImportUiController *m_importUiController;
    PageController *m_pageController;

    QString m_errorText;
    bool m_busy { false };
    bool m_importFromAccount { false };
};

#endif // ACCOUNTUICONTROLLER_H
