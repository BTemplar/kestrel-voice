#include "input/GlobalHotkey.h"
#include "ui/UiLocalization.h"

#include <QMetaObject>
#include <QStringList>
#include <QTimer>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <cstring>
#ifdef KVP_HAVE_X11
#include <X11/Xlib.h>
#include <X11/keysym.h>
#endif
#endif

namespace kvp::input {
namespace {

constexpr uint32_t kVkMButton = 0x04;
constexpr uint32_t kVkXButton1 = 0x05;
constexpr uint32_t kVkXButton2 = 0x06;
constexpr uint32_t kVkShift = 0x10;
constexpr uint32_t kVkControl = 0x11;
constexpr uint32_t kVkMenu = 0x12; // Alt

GlobalHotkeyManager* gActiveManager = nullptr;

QString virtualKeyToName(uint32_t vk) {
    switch (vk) {
    case 0: return {};
    case kVkMButton: return QStringLiteral("Mouse Middle");
    case kVkXButton1: return QStringLiteral("Mouse XButton1");
    case kVkXButton2: return QStringLiteral("Mouse XButton2");
    case 0x08: return QStringLiteral("Backspace");
    case 0x09: return QStringLiteral("Tab");
    case 0x0D: return QStringLiteral("Enter");
    case kVkShift:
    case 0xA0:
    case 0xA1: return QStringLiteral("Shift");
    case kVkControl:
    case 0xA2:
    case 0xA3: return QStringLiteral("Ctrl");
    case kVkMenu:
    case 0xA4:
    case 0xA5: return QStringLiteral("Alt");
    case 0x13: return QStringLiteral("Pause");
    case 0x14: return QStringLiteral("CapsLock");
    case 0x1B: return QStringLiteral("Esc");
    case 0x20: return QStringLiteral("Space");
    case 0x21: return QStringLiteral("PageUp");
    case 0x22: return QStringLiteral("PageDown");
    case 0x23: return QStringLiteral("End");
    case 0x24: return QStringLiteral("Home");
    case 0x25: return QStringLiteral("Left");
    case 0x26: return QStringLiteral("Up");
    case 0x27: return QStringLiteral("Right");
    case 0x28: return QStringLiteral("Down");
    case 0x2D: return QStringLiteral("Insert");
    case 0x2E: return QStringLiteral("Delete");
    case 0x6A: return QStringLiteral("Num*");
    case 0x6B: return QStringLiteral("Num+");
    case 0x6D: return QStringLiteral("Num-");
    case 0x6E: return QStringLiteral("Num.");
    case 0x6F: return QStringLiteral("Num/");
    case 0xC0: return QStringLiteral("~");
    case 0xBA: return QStringLiteral(";");
    case 0xBB: return QStringLiteral("=");
    case 0xBC: return QStringLiteral(",");
    case 0xBD: return QStringLiteral("-");
    case 0xBE: return QStringLiteral(".");
    case 0xBF: return QStringLiteral("/");
    case 0xDB: return QStringLiteral("[");
    case 0xDC: return QStringLiteral("\\");
    case 0xDD: return QStringLiteral("]");
    case 0xDE: return QStringLiteral("'");
    default: break;
    }

    if (vk >= '0' && vk <= '9') {
        return QString(QChar(static_cast<char>(vk)));
    }
    if (vk >= 'A' && vk <= 'Z') {
        return QString(QChar(static_cast<char>(vk)));
    }
    if (vk >= 0x70 && vk <= 0x87) {
        return QStringLiteral("F%1").arg(vk - 0x70 + 1);
    }
    if (vk >= 0x60 && vk <= 0x69) {
        return QStringLiteral("Num%1").arg(vk - 0x60);
    }
    return QStringLiteral("VK(0x%1)").arg(vk, 2, 16, QLatin1Char('0')).toUpper();
}

bool isPureModifierVk(uint32_t vk) {
    return vk == kVkShift || vk == 0xA0 || vk == 0xA1 ||
           vk == kVkControl || vk == 0xA2 || vk == 0xA3 ||
           vk == kVkMenu || vk == 0xA4 || vk == 0xA5;
}

uint32_t normalizeWindowsModifierVk(uint32_t vk) {
    switch (vk) {
    case 0xA0: // VK_LSHIFT
    case 0xA1: // VK_RSHIFT
        return kVkShift;
    case 0xA2: // VK_LCONTROL
    case 0xA3: // VK_RCONTROL
        return kVkControl;
    case 0xA4: // VK_LMENU
    case 0xA5: // VK_RMENU
        return kVkMenu;
    default:
        return vk;
    }
}

#ifdef _WIN32
LRESULT CALLBACK lowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && gActiveManager != nullptr) {
        if (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN ||
            wParam == WM_KEYUP || wParam == WM_SYSKEYUP) {
            gActiveManager->schedulePoll();
        }
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
}

LRESULT CALLBACK lowLevelMouseProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && gActiveManager != nullptr) {
        if (wParam == WM_MBUTTONDOWN || wParam == WM_MBUTTONUP ||
            wParam == WM_XBUTTONDOWN || wParam == WM_XBUTTONUP) {
            gActiveManager->schedulePoll();
        }
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
}
#endif

} // namespace

QString HotkeyBinding::displayText() const {
    if (!isValid()) {
        return kvp::ui::trUi("Не назначено", "Not assigned");
    }
    QStringList parts;
    if (ctrl && !isPureModifierVk(virtualKey)) parts << QStringLiteral("Ctrl");
    if (shift && !isPureModifierVk(virtualKey)) parts << QStringLiteral("Shift");
    if (alt && !isPureModifierVk(virtualKey)) parts << QStringLiteral("Alt");
    parts << virtualKeyToName(virtualKey);
    return parts.join(QStringLiteral(" + "));
}

QString HotkeyBinding::serialize() const {
    if (!isValid()) {
        return {};
    }
    return QStringLiteral("%1:%2:%3:%4")
        .arg(virtualKey)
        .arg(ctrl ? 1 : 0)
        .arg(shift ? 1 : 0)
        .arg(alt ? 1 : 0);
}

HotkeyBinding HotkeyBinding::deserialize(const QString& text) {
    HotkeyBinding b;
    const QStringList parts = text.split(QLatin1Char(':'));
    if (parts.size() != 4) {
        return b;
    }
    bool ok = false;
    b.virtualKey = parts[0].toUInt(&ok);
    if (!ok) {
        b.virtualKey = 0;
        return b;
    }
    b.ctrl = (parts[1].toInt() != 0);
    b.shift = (parts[2].toInt() != 0);
    b.alt = (parts[3].toInt() != 0);
    return b;
}

HotkeyBinding HotkeyBinding::fromQtKey(int qtKey, Qt::KeyboardModifiers mods, uint32_t nativeVirtualKey) {
    HotkeyBinding b;
    uint32_t vk = 0;
#ifdef _WIN32
    if (mods.testFlag(Qt::KeypadModifier) && nativeVirtualKey >= 0x60 && nativeVirtualKey <= 0x6F) {
        vk = nativeVirtualKey;
    }
#endif
    if (vk != 0) {
        // Уже определён по Numpad nativeVirtualKey
    } else if (qtKey >= Qt::Key_A && qtKey <= Qt::Key_Z) {
        vk = static_cast<uint32_t>('A' + (qtKey - Qt::Key_A));
    } else if (qtKey >= Qt::Key_0 && qtKey <= Qt::Key_9) {
        vk = static_cast<uint32_t>('0' + (qtKey - Qt::Key_0));
    } else if (qtKey >= Qt::Key_F1 && qtKey <= Qt::Key_F24) {
        vk = static_cast<uint32_t>(0x70 + (qtKey - Qt::Key_F1));
    } else {
        switch (qtKey) {
        case Qt::Key_Space: vk = 0x20; break;
        case Qt::Key_Tab: vk = 0x09; break;
        case Qt::Key_Backspace: vk = 0x08; break;
        case Qt::Key_Return:
        case Qt::Key_Enter: vk = 0x0D; break;
        case Qt::Key_Escape: vk = 0x1B; break;
        case Qt::Key_CapsLock: vk = 0x14; break;
        case Qt::Key_Shift: vk = kVkShift; break;
        case Qt::Key_Control: vk = kVkControl; break;
        case Qt::Key_Alt: vk = kVkMenu; break;
        case Qt::Key_Insert: vk = 0x2D; break;
        case Qt::Key_Delete: vk = 0x2E; break;
        case Qt::Key_Home: vk = 0x24; break;
        case Qt::Key_End: vk = 0x23; break;
        case Qt::Key_PageUp: vk = 0x21; break;
        case Qt::Key_PageDown: vk = 0x22; break;
        case Qt::Key_Left: vk = 0x25; break;
        case Qt::Key_Up: vk = 0x26; break;
        case Qt::Key_Right: vk = 0x27; break;
        case Qt::Key_Down: vk = 0x28; break;
        case Qt::Key_QuoteLeft:
        case Qt::Key_AsciiTilde: vk = 0xC0; break;
        case Qt::Key_Minus: vk = 0xBD; break;
        case Qt::Key_Equal: vk = 0xBB; break;
        case Qt::Key_BracketLeft: vk = 0xDB; break;
        case Qt::Key_BracketRight: vk = 0xDD; break;
        case Qt::Key_Backslash: vk = 0xDC; break;
        case Qt::Key_Semicolon: vk = 0xBA; break;
        case Qt::Key_Apostrophe: vk = 0xDE; break;
        case Qt::Key_Comma: vk = 0xBC; break;
        case Qt::Key_Period: vk = 0xBE; break;
        case Qt::Key_Slash: vk = 0xBF; break;
        default: break;
        }
    }

#ifdef _WIN32
    // Fallback на nativeVirtualKey: позволяет захватывать клавиши при русской/нелатинской раскладке
    if (vk == 0 && nativeVirtualKey != 0 && nativeVirtualKey != 0xFF) {
        const uint32_t normalized = normalizeWindowsModifierVk(nativeVirtualKey);
        if (normalized != 0x01 && normalized != 0x02) { // ignore LButton/RButton
            vk = normalized;
        }
    }
#else
    (void)nativeVirtualKey;
#endif

    if (vk == 0) {
        return b;
    }

    b.virtualKey = vk;
    if (!isPureModifierVk(vk)) {
        b.ctrl = mods.testFlag(Qt::ControlModifier);
        b.shift = mods.testFlag(Qt::ShiftModifier);
        b.alt = mods.testFlag(Qt::AltModifier);
    }
    return b;
}

HotkeyBinding HotkeyBinding::fromQtMouseButton(Qt::MouseButton btn, Qt::KeyboardModifiers mods) {
    HotkeyBinding b;
    switch (btn) {
    case Qt::MiddleButton: b.virtualKey = kVkMButton; break;
    case Qt::XButton1: b.virtualKey = kVkXButton1; break;
    case Qt::XButton2: b.virtualKey = kVkXButton2; break;
    default: return b;
    }
    b.ctrl = mods.testFlag(Qt::ControlModifier);
    b.shift = mods.testFlag(Qt::ShiftModifier);
    b.alt = mods.testFlag(Qt::AltModifier);
    return b;
}

GlobalHotkeyManager::GlobalHotkeyManager(QObject* parent)
    : QObject(parent)
    , pollTimer_(new QTimer(this)) {
    qRegisterMetaType<kvp::input::HotkeyAction>("kvp::input::HotkeyAction");
    qRegisterMetaType<kvp::input::HotkeyBinding>("kvp::input::HotkeyBinding");

    pollTimer_->setInterval(10);
    pollTimer_->setTimerType(Qt::PreciseTimer);
    connect(pollTimer_, &QTimer::timeout, this, &GlobalHotkeyManager::pollKeys);
}

GlobalHotkeyManager::~GlobalHotkeyManager() {
    stop();
}

void GlobalHotkeyManager::setBinding(HotkeyAction action, const HotkeyBinding& binding) {
    const uint8_t key = static_cast<uint8_t>(action);
    auto& state = actions_[key];
    if (state.pressed && (action == HotkeyAction::PushToTalk || action == HotkeyAction::Whisper)) {
        state.pressed = false;
        emit holdActionChanged(action, false);
    }
    state.binding = binding;
    state.pressed = false;
}

HotkeyBinding GlobalHotkeyManager::binding(HotkeyAction action) const {
    const auto it = actions_.find(static_cast<uint8_t>(action));
    if (it == actions_.end()) {
        return {};
    }
    return it->second.binding;
}

void GlobalHotkeyManager::setEnabled(bool enabled) {
    enabled_ = enabled;
    if (!enabled_) {
        for (auto& [actVal, st] : actions_) {
            const auto act = static_cast<HotkeyAction>(actVal);
            if (st.pressed && (act == HotkeyAction::PushToTalk || act == HotkeyAction::Whisper)) {
                st.pressed = false;
                emit holdActionChanged(act, false);
            }
            st.pressed = false;
        }
    }
}

void GlobalHotkeyManager::start() {
    if (running_) {
        return;
    }
    running_ = true;
#ifdef _WIN32
    gActiveManager = this;
    installWindowsHooks();
#elif defined(__linux__)
    initLinuxBackend();
#endif
    pollTimer_->start();
}

void GlobalHotkeyManager::stop() {
    if (!running_) {
        return;
    }
    running_ = false;
    pollTimer_->stop();
#ifdef _WIN32
    uninstallWindowsHooks();
    if (gActiveManager == this) {
        gActiveManager = nullptr;
    }
#elif defined(__linux__)
    shutdownLinuxBackend();
#endif
    for (auto& [actVal, st] : actions_) {
        const auto act = static_cast<HotkeyAction>(actVal);
        if (st.pressed && (act == HotkeyAction::PushToTalk || act == HotkeyAction::Whisper)) {
            emit holdActionChanged(act, false);
        }
        st.pressed = false;
    }
}

void GlobalHotkeyManager::schedulePoll() {
    QMetaObject::invokeMethod(this, &GlobalHotkeyManager::pollKeys, Qt::QueuedConnection);
}

void GlobalHotkeyManager::pollKeys() {
    if (!enabled_ || !running_) {
        return;
    }

    for (auto& [actVal, st] : actions_) {
        const auto action = static_cast<HotkeyAction>(actVal);
        const bool nowPressed = st.binding.isValid() && isBindingPressed(st.binding);
        if (nowPressed != st.pressed) {
            st.pressed = nowPressed;
            if (action == HotkeyAction::PushToTalk || action == HotkeyAction::Whisper) {
                emit holdActionChanged(action, nowPressed);
            } else if (nowPressed) {
                emit actionTriggered(action);
            }
        }
    }
}

bool GlobalHotkeyManager::isBindingPressed(const HotkeyBinding& b) const {
    if (!b.isValid()) {
        return false;
    }
    if (!isVirtualKeyDown(b.virtualKey)) {
        return false;
    }
    if (!isPureModifierVk(b.virtualKey)) {
        if (b.ctrl && !isVirtualKeyDown(kVkControl)) return false;
        if (b.shift && !isVirtualKeyDown(kVkShift)) return false;
        if (b.alt && !isVirtualKeyDown(kVkMenu)) return false;
    }
    return true;
}

bool GlobalHotkeyManager::isVirtualKeyDown(uint32_t vk) const {
#ifdef _WIN32
    // GetAsyncKeyState работает даже поверх полноэкранных игр и окон с повышенными правами
    return (GetAsyncKeyState(static_cast<int>(vk)) & 0x8000) != 0;
#elif defined(__linux__)
    // Проверяем X11 (XQueryKeymap / XQueryPointer) и/или evdev
    bool down = false;
#ifdef KVP_HAVE_X11
    if (x11Display_ != nullptr) {
        Display* dpy = static_cast<Display*>(x11Display_);
        if (vk == kVkMButton || vk == kVkXButton1 || vk == kVkXButton2) {
            Window rootRet = 0, childRet = 0;
            int rx = 0, ry = 0, wx = 0, wy = 0;
            unsigned int mask = 0;
            if (XQueryPointer(dpy, DefaultRootWindow(dpy), &rootRet, &childRet,
                              &rx, &ry, &wx, &wy, &mask)) {
                if (vk == kVkMButton) down = (mask & Button2Mask) != 0;
                // В X11 кнопки 8/9 (XButton1/XButton2) могут не входить в Button1..5Mask,
                // поэтому дополнительно проверяем evdev ниже.
            }
        } else {
            char keys[32]{};
            XQueryKeymap(dpy, keys);
            KeySym sym = NoSymbol;
            if (vk >= 'A' && vk <= 'Z') {
                sym = static_cast<KeySym>(XK_a + (vk - 'A'));
            } else if (vk >= '0' && vk <= '9') {
                sym = static_cast<KeySym>(XK_0 + (vk - '0'));
            } else if (vk >= 0x70 && vk <= 0x87) {
                sym = static_cast<KeySym>(XK_F1 + (vk - 0x70));
            } else if (vk == 0x20) {
                sym = XK_space;
            } else if (vk == kVkControl) {
                sym = XK_Control_L;
            } else if (vk == kVkShift) {
                sym = XK_Shift_L;
            } else if (vk == kVkMenu) {
                sym = XK_Alt_L;
            }
            if (sym != NoSymbol) {
                const KeyCode kc = XKeysymToKeycode(dpy, sym);
                if (kc != 0 && (keys[kc / 8] & (1 << (kc % 8))) != 0) {
                    down = true;
                }
            }
        }
    }
#endif
    if (!down && evdevCount_ > 0) {
        int linuxCode = -1;
        switch (vk) {
        case kVkMButton: linuxCode = BTN_MIDDLE; break;
        case kVkXButton1: linuxCode = BTN_SIDE; break;
        case kVkXButton2: linuxCode = BTN_EXTRA; break;
        case 0x20: linuxCode = KEY_SPACE; break;
        case kVkControl: linuxCode = KEY_LEFTCTRL; break;
        case kVkShift: linuxCode = KEY_LEFTSHIFT; break;
        case kVkMenu: linuxCode = KEY_LEFTALT; break;
        case 0x14: linuxCode = KEY_CAPSLOCK; break;
        default: break;
        }
        if (linuxCode >= 0) {
            unsigned char keyBits[(KEY_MAX + 7) / 8]{};
            for (int i = 0; i < evdevCount_; ++i) {
                std::memset(keyBits, 0, sizeof(keyBits));
                if (ioctl(evdevFds_[i], EVIOCGKEY(sizeof(keyBits)), keyBits) >= 0) {
                    if ((keyBits[linuxCode / 8] & (1 << (linuxCode % 8))) != 0) {
                        down = true;
                        break;
                    }
                }
            }
        }
    }
    return down;
#else
    (void)vk;
    return false;
#endif
}

#ifdef _WIN32
void GlobalHotkeyManager::installWindowsHooks() {
    if (kbHook_ == nullptr) {
        kbHook_ = SetWindowsHookExW(WH_KEYBOARD_LL, lowLevelKeyboardProc, GetModuleHandleW(nullptr), 0);
    }
    if (mouseHook_ == nullptr) {
        mouseHook_ = SetWindowsHookExW(WH_MOUSE_LL, lowLevelMouseProc, GetModuleHandleW(nullptr), 0);
    }
}

void GlobalHotkeyManager::uninstallWindowsHooks() {
    if (kbHook_ != nullptr) {
        UnhookWindowsHookEx(static_cast<HHOOK>(kbHook_));
        kbHook_ = nullptr;
    }
    if (mouseHook_ != nullptr) {
        UnhookWindowsHookEx(static_cast<HHOOK>(mouseHook_));
        mouseHook_ = nullptr;
    }
}
#elif defined(__linux__)
void GlobalHotkeyManager::initLinuxBackend() {
#ifdef KVP_HAVE_X11
    x11Display_ = XOpenDisplay(nullptr);
#endif
    DIR* dir = opendir("/dev/input");
    if (dir != nullptr) {
        while (struct dirent* ent = readdir(dir)) {
            if (evdevCount_ >= 16) {
                break;
            }
            if (std::strncmp(ent->d_name, "event", 5) == 0) {
                char path[256]{};
                std::snprintf(path, sizeof(path), "/dev/input/%s", ent->d_name);
                const int fd = open(path, O_RDONLY | O_NONBLOCK);
                if (fd >= 0) {
                    evdevFds_[evdevCount_++] = fd;
                }
            }
        }
        closedir(dir);
    }
}

void GlobalHotkeyManager::shutdownLinuxBackend() {
    for (int i = 0; i < evdevCount_; ++i) {
        if (evdevFds_[i] >= 0) {
            close(evdevFds_[i]);
            evdevFds_[i] = -1;
        }
    }
    evdevCount_ = 0;
#ifdef KVP_HAVE_X11
    if (x11Display_ != nullptr) {
        XCloseDisplay(static_cast<Display*>(x11Display_));
        x11Display_ = nullptr;
    }
#endif
}
#endif

} // namespace kvp::input
