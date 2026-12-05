#ifndef KVP_IDENTITY_WIZARD_DIALOG_H
#define KVP_IDENTITY_WIZARD_DIALOG_H

#include "core/VoiceCoreEngine.h"

#include <QDialog>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTabWidget;
class QTextEdit;

namespace kvp::ui {

class IdentityWizardDialog final : public QDialog {
    Q_OBJECT

public:
    enum class Mode {
        InitialSetup,
        RestoreOnly
    };

    explicit IdentityWizardDialog(kvp::IVoiceCoreEngine* engine,
                                  Mode mode = Mode::InitialSetup,
                                  QWidget* parent = nullptr);
    ~IdentityWizardDialog() override = default;

private slots:
    void onCreateProfileClicked();
    void onCopyRecoveryClicked();
    void onRestoreProfileClicked();

private:
    void setupUi(Mode mode);

    kvp::IVoiceCoreEngine* engine_ = nullptr;
    QTabWidget* tabs_ = nullptr;

    // Tab 1: Create
    QLineEdit* createNickEdit_ = nullptr;
    QPushButton* createBtn_ = nullptr;
    QTextEdit* recoveryOutput_ = nullptr;
    QPushButton* copyRecoveryBtn_ = nullptr;
    QCheckBox* savedConfirmCheck_ = nullptr;
    QPushButton* finishCreateBtn_ = nullptr;
    QLabel* createErrorLabel_ = nullptr;

    // Tab 2: Restore
    QLineEdit* restoreNickEdit_ = nullptr;
    QTextEdit* restoreKeyEdit_ = nullptr;
    QPushButton* restoreBtn_ = nullptr;
    QLabel* restoreErrorLabel_ = nullptr;
};

} // namespace kvp::ui

#endif // KVP_IDENTITY_WIZARD_DIALOG_H
