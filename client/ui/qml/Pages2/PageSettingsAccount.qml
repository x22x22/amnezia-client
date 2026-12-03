import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import PageEnum 1.0
import Style 1.0

import "./"
import "../Controls2"
import "../Controls2/TextTypes"
import "../Config"
import "../Components"

PageType {
    id: root

    FlickableType {
        id: flickable

        anchors.top: parent.top
        anchors.bottom: buttons.top

        contentHeight: content.implicitHeight

        ColumnLayout {
            id: content

            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right

            spacing: 0

            NavigationBarType {
                Layout.fillWidth: true

                title: qsTr("Account")
            }

            H2TextType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.topMargin: 16

                text: qsTr("WeCom account")
            }

            BodyTextType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.topMargin: 8

                text: qsTr("Sign in with your company WeCom account to get VPN access automatically. " +
                           "The sign-in page opens in your browser and returns here when it is done.")

                visible: !AccountController.isLoggedIn
            }

            BodyTextType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.topMargin: 8

                text: AccountController.userName

                visible: AccountController.isLoggedIn
            }

            CaptionTextType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.topMargin: 16

                color: AmneziaStyle.color.statusDestructive
                text: AccountController.errorText
                visible: AccountController.errorText !== ""
            }
        }
    }

    ColumnLayout {
        id: buttons

        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.bottomMargin: 8 + PageController.safeAreaBottomMargin

        spacing: 12

        ButtonType {
            id: signInButton

            Layout.fillWidth: true

            text: qsTr("Sign in with WeCom")

            visible: !AccountController.isLoggedIn
            enabled: !AccountController.isBusy
            loading: AccountController.isBusy

            onClicked: AccountController.loginWithWecom()
        }

        ButtonType {
            id: retryVpnConfigButton

            Layout.fillWidth: true

            text: qsTr("Retry")

            variant: ButtonType.Secondary
            visible: AccountController.isLoggedIn && AccountController.errorText !== ""

            onClicked: AccountController.retryVpnConfig()
        }

        ButtonType {
            id: signOutButton

            Layout.fillWidth: true

            text: qsTr("Sign out")

            variant: ButtonType.Secondary
            visible: AccountController.isLoggedIn

            onClicked: AccountController.logout()
        }
    }
}
