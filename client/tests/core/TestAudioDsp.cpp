#include <catch2/catch_test_macros.hpp>

#include "audio/AudioCaptureDsp.h"
#include "audio/JitterBuffer.h"
#include "audio/MiniAudioDevice.h"
#include "audio/Mixer.h"
#include "audio/OpusCodec.h"
#include "audio/RadioDspEffect.h"
#include "audio/RingBuffer.h"
#include "audio/RnnoiseProcessor.h"
#include "core/VoiceCoreEngine.h"
#include "core/VoiceCoreEngineImpl.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <numeric>
#include <sstream>
#include <thread>
#include <vector>

using namespace kvp;
using namespace kvp::audio;

namespace {

constexpr float kPi = 3.14159265358979323846f;

std::array<float, kFrameSamples> generateSine(float freqHz, float amp = 0.4f, float phaseOffset = 0.0f) {
    std::array<float, kFrameSamples> out{};
    for (size_t i = 0; i < kFrameSamples; ++i) {
        const float t = static_cast<float>(i) / static_cast<float>(kSampleRateHz);
        out[i] = amp * std::sin(2.0f * kPi * freqHz * t + phaseOffset);
    }
    return out;
}

float computeRms(std::span<const float> pcm) {
    double sum = 0.0;
    for (float x : pcm) {
        sum += static_cast<double>(x) * static_cast<double>(x);
    }
    return static_cast<float>(std::sqrt(sum / static_cast<double>(pcm.size())));
}

class RecordingListener final : public IVoiceCoreListener {
public:
    void onConnectionStateChanged(ConnectionState) override {}
    void onError(ErrorCode code, const std::string& details) override {
        std::lock_guard<std::mutex> lock(mu);
        errors.emplace_back(code, details);
    }
    void onServerWelcome(uint32_t, uint64_t) override {}
    void onRoomListUpdated(const std::vector<RoomInfo>&) override {}
    void onUserListUpdated(const std::vector<UserInfo>&) override {}
    void onUserJoined(const UserInfo&) override {}
    void onUserLeft(uint32_t) override {}
    void onUserUpdated(const UserInfo&) override {}
    void onUserSpeakingChanged(uint32_t userId, bool isSpeaking, RadioPreset preset) override {
        std::lock_guard<std::mutex> lock(mu);
        speakingEvents.emplace_back(userId, isSpeaking, preset);
    }
    void onChatMessage(const ChatMessage&) override {}
    void onInputLevelMeter(float rmsDb, bool vadTriggered) override {
        std::lock_guard<std::mutex> lock(mu);
        meterEvents.emplace_back(rmsDb, vadTriggered);
    }
    void onTelemetryUpdated(const NetworkTelemetry&) override {}
    void onInviteCreated(const std::string&) override {}
    void onAudioDevicesChanged() override {
        devicesChangedCount.fetch_add(1, std::memory_order_release);
    }

    std::mutex mu;
    std::vector<std::pair<ErrorCode, std::string>> errors;
    std::vector<std::tuple<uint32_t, bool, RadioPreset>> speakingEvents;
    std::vector<std::pair<float, bool>> meterEvents;
    std::atomic<int> devicesChangedCount{0};
};

template <typename Pred>
bool waitUntil(Pred pred, std::chrono::milliseconds timeout = std::chrono::milliseconds(1000)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

} // namespace

TEST_CASE("Lock-free SPSC RingBuffer correctness and multithreaded stress", "[audio][ringbuffer]") {
    RingBuffer<float, 1024> rb;
    CHECK(rb.capacity() == 1023);
    CHECK(rb.availableRead() == 0);
    CHECK(rb.availableWrite() == 1023);

    std::array<float, 700> in{};
    std::iota(in.begin(), in.end(), 1.0f);
    CHECK(rb.write(in.data(), in.size()) == 700);
    CHECK(rb.availableRead() == 700);

    std::array<float, 500> out{};
    CHECK(rb.read(out.data(), out.size()) == 500);
    CHECK(out[0] == 1.0f);
    CHECK(out[499] == 500.0f);

    // Wrap-around write
    std::array<float, 600> in2{};
    std::iota(in2.begin(), in2.end(), 1000.0f);
    CHECK(rb.write(in2.data(), in2.size()) == 600);
    CHECK(rb.availableRead() == 800);

    std::array<float, 800> out2{};
    CHECK(rb.read(out2.data(), out2.size()) == 800);
    CHECK(out2[0] == 501.0f);
    CHECK(out2[199] == 700.0f);
    CHECK(out2[200] == 1000.0f);
    CHECK(out2[799] == 1599.0f);

    // SPSC multithreaded stress test (200,000 items)
    RingBuffer<uint32_t, 4096> spsc;
    constexpr uint32_t kTotal = 200000;
    std::thread producer([&]() {
        for (uint32_t i = 0; i < kTotal;) {
            if (spsc.push(i)) {
                ++i;
            }
        }
    });
    std::thread consumer([&]() {
        uint32_t expected = 0;
        while (expected < kTotal) {
            uint32_t val = 0;
            if (spsc.pop(val)) {
                REQUIRE(val == expected);
                ++expected;
            }
        }
    });
    producer.join();
    consumer.join();
}

TEST_CASE("RadioDspEffect filtering, squelch noise scaling, presets and Roger Beep", "[audio][radio]") {
    RadioDspEffect dsp;

    SECTION("Clean preset is bit-exact bypass") {
        auto frame = generateSine(1000.0f, 0.35f);
        const auto original = frame;
        const bool active = dsp.processFrame(frame, RadioPreset::Clean, true, false, 0.5f, 10.0f, true);
        CHECK(active);
        CHECK(frame == original);
    }

    SECTION("TacticalVHF attenuates out-of-band frequencies (100 Hz and 8000 Hz) relative to 1200 Hz") {
        auto runTone = [](float freq) {
            RadioDspEffect fx;
            std::array<float, kFrameSamples> f{};
            for (int k = 0; k < 5; ++k) {
                f = generateSine(freq, 0.3f);
                fx.processFrame(f, RadioPreset::TacticalVHF, true, false, 0.0f, 0.0f, false);
            }
            return computeRms(f);
        };
        const float rms100 = runTone(100.0f);
        const float rms1200 = runTone(1200.0f);
        const float rms8000 = runTone(8000.0f);
        CHECK(rms1200 > rms100 * 3.0f);
        CHECK(rms1200 > rms8000 * 3.0f);
    }

    SECTION("Squelch noise increases with packetLossPercent") {
        auto measureNoiseFloor = [](float lossPct) {
            RadioDspEffect fx;
            std::array<float, kFrameSamples> silence{};
            // Warm past initial squelch click (first frame = 20ms)
            fx.processFrame(silence, RadioPreset::TacticalVHF, true, false, 0.5f, lossPct, false);
            std::fill(silence.begin(), silence.end(), 0.0f);
            fx.processFrame(silence, RadioPreset::TacticalVHF, true, false, 0.5f, lossPct, false);
            return computeRms(silence);
        };
        const float lowLossNoise = measureNoiseFloor(0.0f);
        const float highLossNoise = measureNoiseFloor(25.0f);
        CHECK(lowLossNoise > 0.001f);
        CHECK(highLossNoise > lowLossNoise * 1.5f);
    }

    SECTION("Roger Beep triggers on DTX=1 and stays silent when disabled") {
        RadioDspEffect fxOn;
        auto voice = generateSine(1000.0f, 0.3f);
        fxOn.processFrame(voice, RadioPreset::TacticalVHF, true, false, 0.1f, 0.0f, true);

        std::array<float, kFrameSamples> dtxFrame{};
        const bool beepActive = fxOn.processFrame(dtxFrame, RadioPreset::TacticalVHF, false, true, 0.1f, 0.0f, true);
        CHECK(beepActive);
        CHECK(computeRms(dtxFrame) > 0.02f);

        RadioDspEffect fxOff;
        auto voice2 = generateSine(1000.0f, 0.3f);
        fxOff.processFrame(voice2, RadioPreset::TacticalVHF, true, false, 0.1f, 0.0f, false);
        std::array<float, kFrameSamples> dtxOffFrame{};
        const bool offActive = fxOff.processFrame(dtxOffFrame, RadioPreset::TacticalVHF, false, true, 0.1f, 0.0f, false);
        CHECK_FALSE(offActive);
        CHECK(computeRms(dtxOffFrame) == 0.0f);
    }

    SECTION("RadioReceiveMode and localRadioOverride resolution") {
        CHECK(RadioDspEffect::resolveEffectivePreset(
                  RadioPreset::CivilianCB, RadioReceiveMode::FollowSender, RadioPreset::TacticalVHF, std::nullopt) ==
              RadioPreset::CivilianCB);
        CHECK(RadioDspEffect::resolveEffectivePreset(
                  RadioPreset::Clean, RadioReceiveMode::ForceAlwaysOn, RadioPreset::TacticalVHF, std::nullopt) ==
              RadioPreset::TacticalVHF);
        CHECK(RadioDspEffect::resolveEffectivePreset(
                  RadioPreset::TacticalVHF, RadioReceiveMode::ForceAlwaysOff, RadioPreset::TacticalVHF, std::nullopt) ==
              RadioPreset::Clean);
        CHECK(RadioDspEffect::resolveEffectivePreset(
                  RadioPreset::TacticalVHF, RadioReceiveMode::ForceAlwaysOff, RadioPreset::TacticalVHF, RadioPreset::Intercom) ==
              RadioPreset::Intercom);
    }
}

TEST_CASE("JitterBuffer reordering, Piggyback recovery, FEC/PLC and DTX", "[audio][jitter]") {
    OpusEncoderWrapper enc;
    REQUIRE(enc.init(32000, false));
    enc.setInBandFec(true, 15);

    auto f1 = enc.encode(generateSine(440.0f, 0.35f));
    auto f2 = enc.encode(generateSine(660.0f, 0.35f));
    auto f3 = enc.encode(generateSine(880.0f, 0.35f));
    auto f4 = enc.encode(std::array<float, kFrameSamples>{});
    REQUIRE(!f1.empty());
    REQUIRE(!f2.empty());
    REQUIRE(!f3.empty());

    JitterBuffer jb(40); // 2-frame target
    // Packet 2 lost directly, recovered via Piggyback inside packet 3!
    jb.pushPacket(1, RadioPreset::TacticalVHF, false, f1);
    jb.pushPacket(3, RadioPreset::TacticalVHF, false, f3, f2);
    jb.pushPacket(4, RadioPreset::TacticalVHF, true, f4);

    std::array<float, kFrameSamples> out{};
    auto r1 = jb.popFrame(out);
    CHECK(r1.hasAudio);
    CHECK(r1.radioPreset == RadioPreset::TacticalVHF);

    auto r2 = jb.popFrame(out);
    CHECK(r2.hasAudio);
    CHECK(computeRms(out) > 0.05f); // Recovered frame 2 via Piggyback

    auto r3 = jb.popFrame(out);
    CHECK(r3.hasAudio);

    auto r4 = jb.popFrame(out);
    CHECK(r4.dtxEnd);
    CHECK_FALSE(r4.hasAudio);
    CHECK(jb.packetLossPercent() == 0.0f);

    // Now test missing packet PLC + packetLossPercent tracking
    JitterBuffer jbLoss(20);
    jbLoss.pushPacket(1, RadioPreset::Clean, false, f1);
    jbLoss.pushPacket(4, RadioPreset::Clean, false, f3);
    CHECK(jbLoss.popFrame(out).hasAudio); // seq 1
    CHECK(jbLoss.popFrame(out).hasAudio); // seq 2 (PLC)
    CHECK(jbLoss.popFrame(out).hasAudio); // seq 3 (FEC from seq 4)
    CHECK(jbLoss.popFrame(out).hasAudio); // seq 4
    CHECK(jbLoss.packetLossPercent() > 20.0f);
}

TEST_CASE("RNNoise 32768.0f float32 scaling and bypass", "[audio][rnnoise]") {
    RnnoiseProcessor rnn;
    REQUIRE(rnn.init());

    // Warm up RNNoise VAD/gain estimators with a speech-band harmonic signal in float32 [-1, 1].
    // Without *32768.0f / 32768.0f scaling:
    //  - missing *32768.0f treats 0.25f as near-zero noise and attenuates to ~0.0f;
    //  - missing /32768.0f blows up samples to +/-1.0f square-wave clipping.
    std::array<float, kFrameSamples> buf{};
    for (int frameIdx = 0; frameIdx < 10; ++frameIdx) {
        for (size_t i = 0; i < kFrameSamples; ++i) {
            const float t = static_cast<float>(frameIdx * kFrameSamples + i) / static_cast<float>(kSampleRateHz);
            buf[i] = 0.20f * std::sin(2.0f * kPi * 300.0f * t) +
                     0.10f * std::sin(2.0f * kPi * 900.0f * t);
        }
        rnn.processFrame960(buf, 1.0f);
    }

    float maxAbs = 0.0f;
    for (float s : buf) {
        REQUIRE(std::isfinite(s));
        REQUIRE(s >= -1.0f);
        REQUIRE(s <= 1.0f);
        maxAbs = std::max(maxAbs, std::abs(s));
    }
    const float outRms = computeRms(buf);
    CHECK(outRms > 0.05f);
    CHECK(outRms < 0.50f);
    CHECK(maxAbs < 0.99f);

    // Bypass check when rnnoiseEnabled == false
    AudioCaptureDsp capDsp;
    REQUIRE(capDsp.init());
    AudioSettings bypassSettings;
    bypassSettings.inputGainDb = 0.0f;
    bypassSettings.agcEnabled = false;
    bypassSettings.rnnoiseEnabled = false;
    bypassSettings.rnnoiseStrength = 1.0f;
    bypassSettings.activationMode = ActivationMode::VoiceActivity;

    auto dry = generateSine(350.0f, 0.20f);
    const auto expected = dry;
    const auto res = capDsp.processFrame(dry, bypassSettings, false, false);
    CHECK(dry == expected);
    CHECK(res.rmsDb > -25.0f);
}

TEST_CASE("Mixer soft clipping, RNNoise two-pass processing, and AudioCaptureDsp", "[audio][mixer]") {
    auto s1 = generateSine(500.0f, 0.9f);
    auto s2 = generateSine(700.0f, 0.9f);
    std::array<float, kFrameSamples> mutedTrack = generateSine(900.0f, 0.9f);

    std::vector<MixerInputTrack> tracks = {
        {s1, 200, false},
        {s2, 200, false},
        {mutedTrack, 200, true}
    };
    std::array<float, kFrameSamples> mixed{};
    Mixer::mix(tracks, 200, mixed);

    for (float x : mixed) {
        REQUIRE(x <= 1.0f);
        REQUIRE(x >= -1.0f);
    }
    CHECK(computeRms(mixed) > 0.4f);

    // RNNoise + AudioCaptureDsp
    AudioCaptureDsp capDsp;
    REQUIRE(capDsp.init());
    AudioSettings settings;
    settings.rnnoiseEnabled = true;
    settings.rnnoiseStrength = 0.85f;
    settings.agcEnabled = true;
    settings.activationMode = ActivationMode::PushToTalk;

    auto micFrame = generateSine(440.0f, 0.25f);
    auto rOn = capDsp.processFrame(micFrame, settings, true, false);
    CHECK(rOn.shouldTransmit);
    CHECK_FALSE(rOn.isDtxEndFrame);
    CHECK(rOn.rmsDb > -40.0f);

    // Release PTT with delay=0 -> emits DTX=1 end frame
    settings.pttReleaseDelayMs = 0;
    auto silence = std::array<float, kFrameSamples>{};
    auto rEnd = capDsp.processFrame(silence, settings, false, false);
    CHECK(rEnd.shouldTransmit);
    CHECK(rEnd.isDtxEndFrame);
}

TEST_CASE("CR-003: Mixer Priority Speaker ducking attack, simultaneous priority, hold and smooth release",
          "[audio][mixer][priority][cr-003]") {
    const auto nonPrioTone = generateSine(440.0f, 0.25f);
    const auto prioTone = generateSine(1000.0f, 0.25f);
    const std::array<float, kFrameSamples> prioActiveSilence{};
    std::array<float, kFrameSamples> mixed{};

    // Baseline un-ducked RMS for non-priority tone
    Mixer baselineMixer;
    const MixerInputTrack baselineTrack{nonPrioTone, 100, false, false, true};
    baselineMixer.mixFrame({&baselineTrack, 1}, 100, mixed);
    const float baseRms = computeRms(mixed);
    CHECK(baselineMixer.currentDuckGain() == 1.0f);
    CHECK(baseRms > 0.15f);

    SECTION("Non-priority speaker smoothly attenuates to ~0.10f (-20 dB) and smoothly recovers after ~250 ms hold") {
        Mixer mixer;

        // Priority speaker begins active speech alongside non-priority speaker
        const std::array<MixerInputTrack, 2> bothTracks = {
            MixerInputTrack{nonPrioTone, 100, false, false, true},
            MixerInputTrack{prioActiveSilence, 100, false, true, true},
        };

        // Tick 1 (20 ms): fast attack brings gain close to 0.10f without an instantaneous step click
        mixer.mixFrame(bothTracks, 100, mixed);
        CHECK(std::abs(mixed[4]) > std::abs(nonPrioTone[4] * 0.5f)); // Early samples start near 1.0f smoothly
        CHECK(mixer.currentDuckGain() < 0.14f);
        CHECK(mixer.currentDuckGain() >= Mixer::kDuckTargetGain);
        CHECK(mixer.holdSamplesRemaining() == Mixer::kDuckHoldSamples);

        // Tick 2 (40 ms): settled to ~0.10f (-20 dB)
        mixer.mixFrame(bothTracks, 100, mixed);
        CHECK(std::abs(mixer.currentDuckGain() - Mixer::kDuckTargetGain) < 0.002f);
        const float duckedRatio = computeRms(mixed) / baseRms;
        CHECK(duckedRatio > 0.09f);
        CHECK(duckedRatio < 0.11f);

        // Tick 3 (60 ms): audible priority speaker mixes at 1.0f while non-priority remains ducked at 0.10f
        const std::array<MixerInputTrack, 2> audibleBoth = {
            MixerInputTrack{nonPrioTone, 100, false, false, true},
            MixerInputTrack{prioTone, 100, false, true, true},
        };
        mixer.mixFrame(audibleBoth, 100, mixed);
        for (size_t i = 0; i < kFrameSamples; ++i) {
            const float expected = std::tanh(prioTone[i] + Mixer::kDuckTargetGain * nonPrioTone[i]);
            REQUIRE(std::abs(mixed[i] - expected) < 1e-3f);
        }

        // Priority speaker stops talking (isVoiceActive=false): hold window (~250 ms = 12.5 ticks) prevents pumping
        const std::array<MixerInputTrack, 2> onlyNonPrio = {
            MixerInputTrack{nonPrioTone, 100, false, false, true},
            MixerInputTrack{prioActiveSilence, 100, false, true, false},
        };
        for (int tick = 0; tick < 12; ++tick) {
            mixer.mixFrame(onlyNonPrio, 100, mixed);
            CHECK(std::abs(mixer.currentDuckGain() - Mixer::kDuckTargetGain) < 0.002f);
        }
        CHECK(mixer.holdSamplesRemaining() == 480); // 12000 - 12*960 = 480 samples remaining

        // Hold expires on tick 13 -> smooth monotonic release back toward 1.0f over ~250 ms
        float prevGain = mixer.currentDuckGain();
        float maxStepPerTick = 0.0f;
        for (int tick = 0; tick < 18; ++tick) {
            mixer.mixFrame(onlyNonPrio, 100, mixed);
            const float g = mixer.currentDuckGain();
            CHECK(g >= prevGain);
            maxStepPerTick = std::max(maxStepPerTick, g - prevGain);
            prevGain = g;
        }
        CHECK(maxStepPerTick < 0.25f); // Smooth rise across ticks, no sudden jump
        CHECK(mixer.currentDuckGain() > 0.96f);

        // Finish settling and verify non-priority RMS returns to baseline
        for (int tick = 0; tick < 25; ++tick) {
            mixer.mixFrame(onlyNonPrio, 100, mixed);
        }
        CHECK(std::abs(mixer.currentDuckGain() - 1.0f) < 1e-4f);
        CHECK(std::abs(computeRms(mixed) - baseRms) < 1e-4f);
    }

    SECTION("Two simultaneous Priority Speakers do NOT duck each other (both mix at 1.0f)") {
        Mixer mixer;
        const auto p1 = generateSine(440.0f, 0.25f);
        const auto p2 = generateSine(880.0f, 0.25f);
        const std::array<MixerInputTrack, 2> dualPriority = {
            MixerInputTrack{p1, 100, false, true, true},
            MixerInputTrack{p2, 100, false, true, true},
        };

        for (int tick = 0; tick < 5; ++tick) {
            mixer.mixFrame(dualPriority, 100, mixed);
        }
        for (size_t i = 0; i < kFrameSamples; ++i) {
            const float expected = std::tanh(p1[i] + p2[i]);
            REQUIRE(std::abs(mixed[i] - expected) < 1e-5f);
        }
    }

    SECTION("advanceSilentTick progresses hold/release timers when no tracks are active") {
        Mixer mixer;
        const std::array<MixerInputTrack, 1> prioOnly = {
            MixerInputTrack{prioActiveSilence, 100, false, true, true},
        };
        mixer.mixFrame(prioOnly, 100, mixed);
        mixer.mixFrame(prioOnly, 100, mixed);
        CHECK(std::abs(mixer.currentDuckGain() - Mixer::kDuckTargetGain) < 0.005f);

        for (int tick = 0; tick < 50; ++tick) {
            mixer.advanceSilentTick();
        }
        CHECK(mixer.holdSamplesRemaining() == 0);
        CHECK(mixer.currentDuckGain() > 0.99f);
    }
}

TEST_CASE("MiniAudioDevice null backend fallback for invalid/missing device IDs", "[audio][device]") {
    MiniAudioDevice dev;
    REQUIRE(dev.initNullContextForTest());
    REQUIRE(dev.openAndStart("not_valid_hex", "0011223344"));
    CHECK(dev.isCaptureRunning());
    CHECK(dev.isPlaybackRunning());
    dev.shutdown();
}

TEST_CASE("MiniAudioDevice COM MTA thread, independent capture/playback lifecycle and audio_diag.log",
          "[audio][device][diag]") {
    const auto baseDir = std::filesystem::temp_directory_path() / "kvp_audio_diag_test";
    std::filesystem::remove_all(baseDir);

    const std::filesystem::path utf16CyrDir = baseDir / std::filesystem::path(u8"Аудио_Диаг_Тест");
    std::filesystem::create_directories(utf16CyrDir);
    const auto u8 = utf16CyrDir.u8string();
    const std::string utf8DiagDir(reinterpret_cast<const char*>(u8.data()), u8.size());
    const std::filesystem::path expectedLogPath = utf16CyrDir / "audio_diag.log";

    SECTION("Capture failure keeps playback running; playback recovery leaves diagnostic log clean") {
        MiniAudioDevice dev;
        CHECK(dev.coInitMtaSucceededForTest());
        dev.setDiagnosticsDir(utf8DiagDir);
        CHECK(std::filesystem::exists(expectedLogPath));
        CHECK(dev.diagnosticsLogPath().find("audio_diag.log") != std::string::npos);

        REQUIRE(dev.initNullContextForTest());
        CHECK(dev.activeBackendName() == "Null");

        // Capture fails -> playback MUST STILL open and run!
        dev.setSimulatedOpenFailureForTest(true, false);
        CHECK_FALSE(dev.openAndStart("", ""));
        CHECK_FALSE(dev.isCaptureRunning());
        CHECK(dev.isPlaybackRunning());
        CHECK_FALSE(dev.lastCaptureError().empty());
        CHECK(dev.lastPlaybackError().empty());
        CHECK(dev.lastError().find("Unknown error (code=-1)") == std::string::npos);
        CHECK(dev.lastError().find("backend=Null") != std::string::npos);
        CHECK(dev.lastError().find("ma_device_init(capture") != std::string::npos);
        CHECK(dev.lastError().find("audio_diag.log") != std::string::npos);

        // Playback ring remains functional
        const auto tone = generateSine(440.0f, 0.2f);
        CHECK(dev.writePlayback960(tone.data()) == kFrameSamples);

        // Now clear capture failure -> openAndStart starts missing capture without killing playback
        dev.setSimulatedOpenFailureForTest(false, false);
        CHECK(dev.openAndStart("", ""));
        CHECK(dev.isCaptureRunning());
        CHECK(dev.isPlaybackRunning());
        CHECK(dev.lastError().empty());

        dev.shutdown();

        std::ifstream ifs(expectedLogPath);
        REQUIRE(ifs.is_open());
        std::ostringstream ss;
        ss << ifs.rdbuf();
        const std::string logContent = ss.str();
        CHECK(logContent.find("Kestrel Voice Audio Diagnostics Session Start") != std::string::npos);
#if defined(_WIN32)
        CHECK(logContent.find("CoInitializeEx(COINIT_MULTITHREADED)") != std::string::npos);
#else
        CHECK(logContent.find("Audio control thread started (POSIX)") != std::string::npos);
#endif
        CHECK(logContent.find("ma_device_init(capture, test-simulated)") != std::string::npos);
        CHECK(logContent.find("Kestrel Voice Audio Diagnostics Session End") != std::string::npos);
    }

    SECTION("Playback failure keeps capture running independently") {
        MiniAudioDevice dev;
        dev.setDiagnosticsDir(utf8DiagDir);
        REQUIRE(dev.initNullContextForTest());
        dev.setSimulatedOpenFailureForTest(false, true);

        CHECK_FALSE(dev.openAndStart("", ""));
        CHECK(dev.isCaptureRunning());
        CHECK_FALSE(dev.isPlaybackRunning());
        CHECK(dev.lastCaptureError().empty());
        CHECK_FALSE(dev.lastPlaybackError().empty());
        CHECK(dev.lastPlaybackError().find("ma_device_init(playback") != std::string::npos);
        CHECK(dev.lastPlaybackError().find("audio_diag.log") != std::string::npos);

        dev.shutdown();
    }

    std::filesystem::remove_all(baseDir);
}

TEST_CASE("VoiceCoreEngineImpl loopback resets to false on open failure and refreshAudioDevices emits change",
          "[core][engine][loopback][diag]") {
    const auto tempDir = std::filesystem::temp_directory_path() / "kvp_engine_fail_loopback_test";
    std::filesystem::remove_all(tempDir);

    kvp::core::VoiceCoreEngineImpl engine;
    REQUIRE(engine.initialize(tempDir.string()));
    CHECK(std::filesystem::exists(tempDir / "audio_diag.log"));

    RecordingListener listener;
    engine.setListener(&listener);

    SECTION("Capture failure forces loopbackEnabled back to false and reports real error") {
        REQUIRE(engine.audioDeviceForTest().initNullContextForTest());
        engine.audioDeviceForTest().setSimulatedOpenFailureForTest(true, false);

        engine.setMicTestLoopbackEnabled(true, true);
        CHECK_FALSE(engine.isLoopbackEnabledForTest());
        CHECK(engine.audioDeviceForTest().isPlaybackRunning());
        CHECK_FALSE(engine.audioDeviceForTest().isCaptureRunning());

        std::lock_guard<std::mutex> lock(listener.mu);
        REQUIRE(!listener.errors.empty());
        CHECK(listener.errors.back().first == ErrorCode::AudioDeviceError);
        CHECK(listener.errors.back().second.find("Unknown error (code=-1)") == std::string::npos);
        CHECK(listener.errors.back().second.find("audio_diag.log") != std::string::npos);
    }

    SECTION("Playback failure forces loopbackEnabled back to false and keeps capture running") {
        REQUIRE(engine.audioDeviceForTest().initNullContextForTest());
        engine.audioDeviceForTest().setSimulatedOpenFailureForTest(false, true);

        engine.setMicTestLoopbackEnabled(true, false);
        CHECK_FALSE(engine.isLoopbackEnabledForTest());
        CHECK(engine.audioDeviceForTest().isCaptureRunning());
        CHECK_FALSE(engine.audioDeviceForTest().isPlaybackRunning());

        std::lock_guard<std::mutex> lock(listener.mu);
        REQUIRE(!listener.errors.empty());
        CHECK(listener.errors.back().first == ErrorCode::AudioDeviceError);
        CHECK(listener.errors.back().second.find("ma_device_init(playback") != std::string::npos);
    }

    SECTION("refreshAudioDevices reinitializes context and triggers onAudioDevicesChanged") {
        const int before = listener.devicesChangedCount.load(std::memory_order_acquire);
        engine.refreshAudioDevices();
        CHECK(listener.devicesChangedCount.load(std::memory_order_acquire) == before + 1);
        (void)engine.listInputDevices();
        (void)engine.listOutputDevices();
    }

    engine.setListener(nullptr);
    engine.shutdown();
    std::filesystem::remove_all(tempDir);
}

TEST_CASE("VoiceCoreEngineImpl offline loopback, VAD meter, and Push-to-Talk gate", "[core][engine][loopback][ptt]") {
    const auto tempDir = std::filesystem::temp_directory_path() / "kvp_engine_loopback_test";
    std::filesystem::remove_all(tempDir);

    kvp::core::VoiceCoreEngineImpl engine;
    REQUIRE(engine.initialize(tempDir.string()));
    CHECK(engine.getConnectionState() == ConnectionState::Disconnected);

    auto rec = engine.createNewIdentity("EchoOne");
    REQUIRE(rec.has_value());
    CHECK(engine.getIdentity().isInitialized);
    CHECK(engine.getIdentity().nickname == "EchoOne");

    // Switch audioDevice to deterministic headless virtual capture/playback rings
    engine.audioDeviceForTest().setVirtualDevicesForTest(true, true);
    engine.clearPendingAudioErrorForTest();

    RecordingListener listener;
    engine.setListener(&listener);

    AudioSettings s = engine.getAudioSettings();
    s.inputGainDb = 0.0f;
    s.masterVolumePercent = 100;
    s.agcEnabled = false;
    s.rnnoiseEnabled = false;
    s.activationMode = ActivationMode::PushToTalk;
    s.vadThresholdDb = -10.0f; // High threshold so VAD is NOT triggered
    s.pttReleaseDelayMs = 60;  // 3 frames hold
    s.outgoingRadioPreset = RadioPreset::TacticalVHF;
    engine.applyAudioSettings(s);

    // 1. Offline loopback WITHOUT server connection, WITH PTT off and signal below VAD threshold
    engine.setMicTestLoopbackEnabled(true, false);
    CHECK(engine.isLoopbackEnabledForTest());
    const auto tone = generateSine(440.0f, 0.12f); // ~ -21.4 dBFS (< -10 dB VAD)
    for (int i = 0; i < 6; ++i) {
        engine.audioDeviceForTest().pushCaptureSamplesForTest(tone.data(), tone.size());
    }

    REQUIRE(waitUntil([&]() {
        std::lock_guard<std::mutex> lock(listener.mu);
        return engine.audioDeviceForTest().availablePlaybackSamplesForTest() >= static_cast<size_t>(kFrameSamples * 4) &&
               listener.meterEvents.size() >= 2;
    }));

    {
        std::lock_guard<std::mutex> lock(listener.mu);
        CHECK(listener.meterEvents.size() >= 2);
        CHECK(listener.meterEvents.back().first > -30.0f);
        CHECK_FALSE(listener.meterEvents.back().second); // Below -10 dB VAD threshold
    }

    std::array<float, kFrameSamples> pbFrame{};
    REQUIRE(engine.audioDeviceForTest().popPlaybackSamplesForTest(pbFrame.data(), kFrameSamples) == kFrameSamples);
    CHECK(computeRms(pbFrame) > 0.04f);

    // Drain remaining playback samples
    while (engine.audioDeviceForTest().availablePlaybackSamplesForTest() >= kFrameSamples) {
        engine.audioDeviceForTest().popPlaybackSamplesForTest(pbFrame.data(), kFrameSamples);
    }

    // 2. Loopback with RadioDspEffect preview enabled
    engine.setMicTestLoopbackEnabled(true, true);
    for (int i = 0; i < 4; ++i) {
        engine.audioDeviceForTest().pushCaptureSamplesForTest(tone.data(), tone.size());
    }
    REQUIRE(waitUntil([&]() {
        return engine.audioDeviceForTest().availablePlaybackSamplesForTest() >= static_cast<size_t>(kFrameSamples * 2);
    }));
    REQUIRE(engine.audioDeviceForTest().popPlaybackSamplesForTest(pbFrame.data(), kFrameSamples) == kFrameSamples);
    CHECK(computeRms(pbFrame) > 0.02f);

    // Disable loopback and drain
    engine.setMicTestLoopbackEnabled(false, false);
    CHECK_FALSE(engine.isLoopbackEnabledForTest());
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    while (engine.audioDeviceForTest().availablePlaybackSamplesForTest() > 0) {
        engine.audioDeviceForTest().popPlaybackSamplesForTest(pbFrame.data(), kFrameSamples);
    }

    // 3. Push-to-Talk TX gate + pttReleaseDelayMs + onUserSpeakingChanged(selfUserId)
    kvp::net::Key32 roomKey{};
    roomKey.fill(0x5A);
    REQUIRE(engine.sessionForTest() != nullptr);
    engine.sessionForTest()->setConnectedStateForTest(42, 1, 1, roomKey);

    // PTT inactive -> no TX frames, no speaking events
    for (int i = 0; i < 3; ++i) {
        engine.audioDeviceForTest().pushCaptureSamplesForTest(tone.data(), tone.size());
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    CHECK(engine.sessionForTest()->txVoiceFramesForTest() == 0);

    // Press PTT -> opens TX gate and emits onUserSpeakingChanged(42, true, TacticalVHF)
    engine.setPushToTalkActive(true);
    for (int i = 0; i < 3; ++i) {
        engine.audioDeviceForTest().pushCaptureSamplesForTest(tone.data(), tone.size());
    }
    REQUIRE(waitUntil([&]() {
        std::lock_guard<std::mutex> lock(listener.mu);
        return engine.sessionForTest()->txVoiceFramesForTest() >= 2 &&
               !listener.speakingEvents.empty();
    }));
    {
        std::lock_guard<std::mutex> lock(listener.mu);
        CHECK(std::get<0>(listener.speakingEvents.front()) == 42u);
        CHECK(std::get<1>(listener.speakingEvents.front()) == true);
        CHECK(std::get<2>(listener.speakingEvents.front()) == RadioPreset::TacticalVHF);
    }

    // Release PTT -> holds for pttReleaseDelayMs (60 ms = 3 frames), then emits DTX end + speaking=false
    engine.setPushToTalkActive(false);
    for (int i = 0; i < 6; ++i) {
        engine.audioDeviceForTest().pushCaptureSamplesForTest(tone.data(), tone.size());
    }
    REQUIRE(waitUntil([&]() {
        std::lock_guard<std::mutex> lock(listener.mu);
        return listener.speakingEvents.size() >= 2;
    }));
    {
        std::lock_guard<std::mutex> lock(listener.mu);
        CHECK(std::get<0>(listener.speakingEvents.back()) == 42u);
        CHECK(std::get<1>(listener.speakingEvents.back()) == false);
    }

    // Reset session to disconnected before shutdown so disconnect() exits immediately
    engine.shutdown();
    std::filesystem::remove_all(tempDir);
}
