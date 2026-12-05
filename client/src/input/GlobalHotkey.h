#ifndef KVP_GLOBAL_HOTKEY_H
#define KVP_GLOBAL_HOTKEY_H

#include <QObject>
#include <QString>
#include <Qt>

#include <cstdint>
#include <unordered_map>

class QTimer;

namespace kvp::input {

enum class HotkeyAction : uint8_t {
    PushToTalk = 0,
    Whisper,
    ToggleMute,
    ToggleDeafen,
    CycleRadioPreset
};

struct HotkeyBinding {
    // Виртуальный код клавиши (Windows VK_*; для мыши: 0x04=Middle, 0x05=XButton1, 0x06=XButton2)
    uint32_t virtualKey = 0;
    bool ctrl = false;
    bool shift = false;
    bool alt = false;

    bool isValid() const noexcept { return virtualKey != 0; }
    bool isMouseButton() const noexcept {
        return virtualKey == 0x04 || virtualKey == 0x05 || virtualKey == 0x06;
    }

    QString displayText() const;
    QString serialize() const;
    static HotkeyBinding deserialize(const QString& text);

    static HotkeyBinding fromQtKey(int qtKey, Qt::KeyboardModifiers mods, uint32_t nativeVirtualKey = 0);
    static HotkeyBinding fromQtMouseButton(Qt::MouseButton btn, Qt::KeyboardModifiers mods);
};

} // namespace kvp::input

Q_DECLARE_METATYPE(kvp::input::HotkeyAction)
Q_DECLARE_METATYPE(kvp::input::HotkeyBinding)

namespace kvp::input {

class GlobalHotkeyManager final : public QObject {
    Q_OBJECT

public:
    explicit GlobalHotkeyManager(QObject* parent = nullptr);
    ~GlobalHotkeyManager() override;

    void setBinding(HotkeyAction action, const HotkeyBinding& binding);
    HotkeyBinding binding(HotkeyAction action) const;

    void setEnabled(bool enabled);
    bool isEnabled() const noexcept { return enabled_; }

    void start();
    void stop();
    void schedulePoll();

signals:
    // Для удержания (PushToTalk, Whisper)
    void holdActionChanged(kvp::input::HotkeyAction action, bool active);
    // Для переключения по нажатию (ToggleMute, ToggleDeafen, CycleRadioPreset)
    void actionTriggered(kvp::input::HotkeyAction action);

private slots:
    void pollKeys();

private:
    bool isBindingPressed(const HotkeyBinding& binding) const;
    bool isVirtualKeyDown(uint32_t vk) const;

    struct ActionState {
        HotkeyBinding binding;
        bool pressed = false;
    };

    std::unordered_map<uint8_t, ActionState> actions_;
    QTimer* pollTimer_ = nullptr;
    bool enabled_ = true;
    bool running_ = false;

#ifdef _WIN32
    void installWindowsHooks();
    void uninstallWindowsHooks();
    void* kbHook_ = nullptr;
    void* mouseHook_ = nullptr;
#elif defined(__linux__)
    void initLinuxBackend();
    void shutdownLinuxBackend();
    void* x11Display_ = nullptr;
    int evdevFds_[16]{};
    int evdevCount_ = 0;
#endif
};

} // namespace kvp::input

#endif // KVP_GLOBAL_HOTKEY_H
