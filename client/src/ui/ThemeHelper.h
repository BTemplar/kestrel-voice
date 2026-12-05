#ifndef KVP_THEME_HELPER_H
#define KVP_THEME_HELPER_H

#include <QIcon>
#include <QPalette>

class QApplication;
class QDialogButtonBox;
class QMessageBox;
class QWidget;

namespace kvp::ui {

QIcon buildAppIcon();
QPalette buildDarkPalette();
void installWinDarkTitleBarFilter(QApplication& app);
void applyAppTheme(QApplication& app, bool darkEnabled);
void applyDarkTitleBarToWidget(QWidget* widget, bool darkEnabled);

void localizeButtonBox(QDialogButtonBox* box);
void localizeMessageBox(QMessageBox& box);

} // namespace kvp::ui

#endif // KVP_THEME_HELPER_H
