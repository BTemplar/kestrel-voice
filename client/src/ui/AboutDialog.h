#ifndef KVP_ABOUT_DIALOG_H
#define KVP_ABOUT_DIALOG_H

#include <QDialog>

namespace kvp::ui {

class AboutDialog final : public QDialog {
    Q_OBJECT

public:
    explicit AboutDialog(QWidget* parent = nullptr);
    ~AboutDialog() override = default;
};

} // namespace kvp::ui

#endif // KVP_ABOUT_DIALOG_H
