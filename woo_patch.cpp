#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <xinput.h>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

static_assert(sizeof(void*) == 4, "WooPatch must be built for Win32/x86");

namespace {

// IDA image base is 0x00400000. Resolve by RVA so ASLR does not matter.
constexpr std::uintptr_t kInputKeyRva  = 0x000A2590;
constexpr std::uintptr_t kInputAxisRva = 0x000A2650;
constexpr std::uintptr_t kMakeFNameRva = 0x00302080;
constexpr std::uintptr_t kUiEventDispatchRva = 0x005B58F0;
constexpr std::uintptr_t kShaManifestLookupRva = 0x002FDF60;
constexpr std::uintptr_t kMultiplayerAimAssistRva = 0x0049E145;
constexpr std::uintptr_t kMultiplayerFpsCapInstructionRva = 0x0048E97A;
constexpr std::uintptr_t kMultiplayerFpsCapOriginalValueRva = 0x0095C09C;
constexpr std::uintptr_t kMultiplayerFpsCapReplacementValueRva = 0x0095C620;
constexpr std::uintptr_t kLoginStateBuildPageRva = 0x008325C0;
constexpr std::uintptr_t kUiFlowGetCurrentPageRva = 0x00823B10;
// Quazal::String stores narrow text. This overload accepts UTF-16 input and
// converts it with WideCharToMultiByte before constructing the game string.
constexpr std::uintptr_t kQuazalStringFromWideRva = 0x00810CA0;
constexpr std::uintptr_t kQuazalStringAssignRva = 0x00810EA0;
constexpr std::uintptr_t kQuazalStringDestroyRva = 0x00810E00;
constexpr std::uintptr_t kUiPageAddFieldRva = 0x0080FCB0;
constexpr std::uintptr_t kUiPasswordFieldCloneRva = 0x0082DB40;
constexpr std::uintptr_t kUiStringFieldCloneRva = 0x0082DBE0;

constexpr int kKeyboardControllerId = -3;
constexpr int kMouseControllerId = -1;
constexpr DWORD kDefaultXInputPollIntervalMs = 8;
constexpr DWORD kDefaultXInputRescanIntervalMs = 1000;
constexpr float kDefaultLeftStickPressThreshold = 0.35f;
constexpr float kDefaultLeftStickReleaseThreshold = 0.25f;
constexpr float kDefaultRightStickDeadzone = 0.05f;
constexpr float kDefaultMouseLookScale = 6.0f;
constexpr float kDefaultMouseSmoothingMs = 2.0f;
constexpr float kDefaultMouseAcceleration = 3.0f;
constexpr float kDefaultMouseAccelerationTimeMs = 1250.0f;
constexpr float kDefaultMouseAccelerationRampDownMs = 350.0f;
constexpr std::uintptr_t kMenuEnterStateRva = 0x000A0CCD;
constexpr std::uintptr_t kMenuExitStateRva = 0x000A0CED;

// The first five InputKey bytes end on an instruction boundary. InputAxis
// needs seven bytes (push esi; mov esi,[ecx+E4h]). Neither sequence contains
// a relative operand, so it is safe to copy into a trampoline.
constexpr std::size_t kInputKeyPatchSize  = 5;
constexpr std::size_t kInputAxisPatchSize = 7;
constexpr std::size_t kMenuEnterStatePatchSize = 7;
constexpr std::size_t kMenuExitStatePatchSize = 6;
constexpr std::size_t kUiEventDispatchPatchSize = 5;
constexpr std::size_t kShaManifestLookupPatchSize = 7;
constexpr std::size_t kLoginStateBuildPagePatchSize = 5;
constexpr std::size_t kUiPageAddFieldPatchSize = 5;
constexpr std::size_t kUiFieldClonePatchSize = 9;
constexpr std::size_t kUiElementIdOffset = 0x0C;
constexpr std::size_t kUiStringFieldValueOffset = 0x1C;
constexpr unsigned kLoginNameFieldId = 1000;
constexpr unsigned kLoginPasswordFieldId = 1001;
constexpr std::size_t kCredentialCapacity = 128;
constexpr DWORD kDefaultLoginAutofillDelayMs = 350;
constexpr std::uintptr_t kPendingMatchEvent = 0x00D00000;
constexpr std::size_t kPendingEventOffset = 0x22C;
constexpr std::size_t kPendingEventNameOffset = 0x1C;
constexpr std::size_t kEventNameTextOffset = 5;
constexpr std::size_t kMaximumEventNameLength = 255;

struct GameFName {
    int index;
    int number;
};

using InputKeyFn = int(__thiscall*)(void* self, int controllerId,
                                    int keyIndex, int keyNumber,
                                    int event, float amount);
using InputAxisFn = int(__thiscall*)(void* self, int controllerId,
                                     int keyIndex, int keyNumber,
                                     float value, float scale);
using MakeFNameFn = GameFName*(__thiscall*)(GameFName* self,
                                            wchar_t* text, int, int);
using UiEventDispatchFn = char(__thiscall*)(void* self, void* event,
                                            int controllerId, char forced);
using ShaManifestLookupFn = BOOL(__cdecl*)(const wchar_t* filename,
                                           std::uint32_t* expectedDigest);
using LoginStateBuildPageFn = int(__thiscall*)(void* self);
using UiFlowGetCurrentPageFn = void*(__cdecl*)();
// This helper is not a member-call constructor: both the destination
// Quazal::String and UTF-16 source are passed on the stack.
using QuazalStringFromWideFn = void*(__cdecl*)(void* destination,
                                               const wchar_t* text);
using QuazalStringAssignFn = void*(__thiscall*)(void* self,
                                                const void* other);
using QuazalStringDestroyFn = void(__thiscall*)(void* self);
using UiPageAddFieldFn = void*(__thiscall*)(void* self, unsigned fieldId);
using UiFieldCloneFn = void*(__thiscall*)(void* self);
using XInputGetStateFn = DWORD(WINAPI*)(DWORD userIndex, XINPUT_STATE* state);

InputKeyFn g_inputKey = nullptr;
InputAxisFn g_inputAxis = nullptr;
MakeFNameFn g_makeFName = nullptr;
UiEventDispatchFn g_uiEventDispatch = nullptr;
ShaManifestLookupFn g_shaManifestLookup = nullptr;
LoginStateBuildPageFn g_loginStateBuildPage = nullptr;
UiFlowGetCurrentPageFn g_uiFlowGetCurrentPage = nullptr;
QuazalStringFromWideFn g_quazalStringFromWide = nullptr;
QuazalStringAssignFn g_quazalStringAssign = nullptr;
QuazalStringDestroyFn g_quazalStringDestroy = nullptr;
UiPageAddFieldFn g_uiPageAddField = nullptr;
UiFieldCloneFn g_uiPasswordFieldClone = nullptr;
UiFieldCloneFn g_uiStringFieldClone = nullptr;
XInputGetStateFn g_xinputGetState = nullptr;
std::uint8_t* g_image = nullptr;
HMODULE g_xinputModule = nullptr;
HMODULE g_module = nullptr;
HWND g_gameWindow = nullptr;
HANDLE g_log = INVALID_HANDLE_VALUE;
CRITICAL_SECTION g_logLock;
volatile LONG g_polling = 0;
void* volatile g_inputProcessor = nullptr;
volatile LONG g_menuInputDepth = 0;
void* g_menuEnterStateReturn = nullptr;
void* g_menuExitStateReturn = nullptr;
DWORD g_lastPollTick = 0;
DWORD g_lastControllerScanTick = 0;
DWORD g_xinputUserIndex = XUSER_MAX_COUNT;
bool g_xinputWasActive = false;
volatile LONG g_loginTyping = 0;
volatile LONG g_editableCoalescedHookState = 0;

enum class ControllerBinding {
    None, A, B, X, Y, DPadUp, DPadDown, DPadLeft, DPadRight,
    LeftShoulder, RightShoulder, LeftTrigger, RightTrigger,
    Start, Back, LeftThumb, RightThumb
};

struct Configuration {
    bool xinputSupport = true;
    bool uiEventBugFix = true;
    bool editableCoalescedIni = false;
    bool loginAutofill = false;
    int multiplayerAimAssist = 0;
    int multiplayerFpsCap = 60;
    DWORD loginAutofillDelayMs = kDefaultLoginAutofillDelayMs;
    DWORD xinputPollIntervalMs = kDefaultXInputPollIntervalMs;
    DWORD xinputRescanIntervalMs = kDefaultXInputRescanIntervalMs;
    int xinputTriggerThreshold = XINPUT_GAMEPAD_TRIGGER_THRESHOLD;
    float leftStickPressThreshold = kDefaultLeftStickPressThreshold;
    float leftStickReleaseThreshold = kDefaultLeftStickReleaseThreshold;
    float rightStickDeadzone = kDefaultRightStickDeadzone;
    float mouseLookScale = kDefaultMouseLookScale;
    float mouseSmoothingMs = kDefaultMouseSmoothingMs;
    float mouseAcceleration = kDefaultMouseAcceleration;
    float mouseAccelerationTimeMs = kDefaultMouseAccelerationTimeMs;
    float mouseAccelerationRampDownMs =
        kDefaultMouseAccelerationRampDownMs;
    ControllerBinding switchWeapon = ControllerBinding::A;
    ControllerBinding grenade = ControllerBinding::B;
    ControllerBinding pickUpWeapon = ControllerBinding::X;
    ControllerBinding precisionAim = ControllerBinding::DPadUp;
    ControllerBinding spinAttack = ControllerBinding::DPadDown;
    ControllerBinding health = ControllerBinding::DPadLeft;
    ControllerBinding barrage = ControllerBinding::DPadRight;
    ControllerBinding defensiveAction = ControllerBinding::RightShoulder;
    ControllerBinding tequilaTime = ControllerBinding::LeftShoulder;
    ControllerBinding offensiveAction = ControllerBinding::LeftTrigger;
    ControllerBinding fire = ControllerBinding::RightTrigger;
    ControllerBinding pause = ControllerBinding::Start;
    ControllerBinding objectives = ControllerBinding::Back;
    ControllerBinding switchWeaponAlternate = ControllerBinding::RightThumb;
    ControllerBinding crouch = ControllerBinding::LeftThumb;
    wchar_t loginName[kCredentialCapacity]{};
    wchar_t loginPassword[kCredentialCapacity]{};
};

Configuration g_config;
float g_multiplayerFrameTime = 1.0f / 60.0f;
wchar_t g_iniPath[MAX_PATH]{};
wchar_t g_logPath[MAX_PATH]{};

struct InputNames {
    GameFName w;
    GameFName a;
    GameFName s;
    GameFName d;
    GameFName e;
    GameFName q;
    GameFName f;
    GameFName c;
    GameFName one;
    GameFName two;
    GameFName three;
    GameFName four;
    GameFName escape;
    GameFName backSpace;
    GameFName spaceBar;
    GameFName enter;
    GameFName up;
    GameFName down;
    GameFName left;
    GameFName right;
    GameFName leftControl;
    GameFName leftMouseButton;
    GameFName rightMouseButton;
    GameFName middleMouseButton;
    GameFName mouseX;
    GameFName mouseY;
};

InputNames g_names{};
bool g_namesInitialized = false;

enum DigitalSlot : std::size_t {
    MoveForward,
    MoveBackward,
    MoveLeft,
    MoveRight,
    FaceA,
    FaceB,
    FaceX,
    FaceY,
    DPadUp,
    DPadDown,
    DPadLeft,
    DPadRight,
    LeftShoulder,
    RightShoulder,
    LeftTrigger,
    RightTrigger,
    StartButton,
    BackButton,
    LeftThumb,
    RightThumb,
    DigitalSlotCount
};

bool g_digitalDown[DigitalSlotCount]{};
enum class XInputTranslationState { Unknown, Menu, Gameplay };
XInputTranslationState g_translationState = XInputTranslationState::Unknown;
float g_smoothedLookX = 0.0f;
float g_smoothedLookY = 0.0f;
DWORD g_lastLookTick = 0;
struct MouseAccelerationState {
    float previousMagnitude = 0.0f;
    float multiplier = 1.0f;
    DWORD lastTick = 0;
    bool initialized = false;
    bool rampingDown = false;
};
enum MouseAccelerationDirection : std::size_t {
    PositiveX,
    NegativeX,
    PositiveY,
    NegativeY,
    MouseAccelerationDirectionCount
};
MouseAccelerationState
    g_mouseAcceleration[MouseAccelerationDirectionCount]{};

void Log(const char* format, ...) noexcept {
    char line[512];
    va_list args;
    va_start(args, format);
    const int count = _vsnprintf_s(line, sizeof(line) - 3, _TRUNCATE,
                                   format, args);
    va_end(args);

    const std::size_t length = count < 0 ? std::strlen(line)
                                         : static_cast<std::size_t>(count);
    line[length] = '\r';
    line[length + 1] = '\n';
    line[length + 2] = '\0';
    OutputDebugStringA(line);

    EnterCriticalSection(&g_logLock);
    if (g_log != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(g_log, line, static_cast<DWORD>(length + 2), &written, nullptr);
        FlushFileBuffers(g_log);
    }
    LeaveCriticalSection(&g_logLock);
}

bool WriteRelativeJump(void* source, const void* destination,
                       std::size_t patchSize) noexcept {
    if (patchSize < 5) return false;

    auto* bytes = static_cast<std::uint8_t*>(source);
    const auto displacement = static_cast<std::intptr_t>(
        static_cast<const std::uint8_t*>(destination) - (bytes + 5));

    DWORD oldProtect = 0;
    if (!VirtualProtect(source, patchSize, PAGE_EXECUTE_READWRITE, &oldProtect))
        return false;

    bytes[0] = 0xE9;
    *reinterpret_cast<std::int32_t*>(bytes + 1) =
        static_cast<std::int32_t>(displacement);
    for (std::size_t i = 5; i < patchSize; ++i) bytes[i] = 0x90;

    DWORD ignored = 0;
    VirtualProtect(source, patchSize, oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), source, patchSize);
    return true;
}

bool BuildIniPath() noexcept {
    const DWORD length = GetModuleFileNameW(g_module, g_iniPath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return false;

    wchar_t* fileName = g_iniPath;
    for (wchar_t* cursor = g_iniPath; *cursor; ++cursor) {
        if (*cursor == L'\\' || *cursor == L'/') fileName = cursor + 1;
    }

    constexpr wchar_t iniName[] = L"WooPatch.ini";
    const std::size_t directoryLength =
        static_cast<std::size_t>(fileName - g_iniPath);
    if (directoryLength + _countof(iniName) > MAX_PATH) return false;
    std::memcpy(fileName, iniName, sizeof(iniName));
    return true;
}

bool BuildLogPath() noexcept {
    const DWORD length = GetModuleFileNameW(g_module, g_logPath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return false;

    wchar_t* fileName = g_logPath;
    for (wchar_t* cursor = g_logPath; *cursor; ++cursor) {
        if (*cursor == L'\\' || *cursor == L'/') fileName = cursor + 1;
    }

    constexpr wchar_t logName[] = L"WooPatch.log";
    const std::size_t directoryLength =
        static_cast<std::size_t>(fileName - g_logPath);
    if (directoryLength + _countof(logName) > MAX_PATH) return false;
    std::memcpy(fileName, logName, sizeof(logName));
    return true;
}

struct CoalescedEntry {
    std::vector<std::uint8_t> name;
    std::vector<std::uint8_t> content;
    std::wstring editableName;
};

bool ReadWholeFile(const wchar_t* path,
                   std::vector<std::uint8_t>& bytes) noexcept {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const DWORD size = GetFileSize(file, nullptr);
    if (size == INVALID_FILE_SIZE || size > 16 * 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    bytes.resize(size);
    DWORD read = 0;
    const bool ok = !size || (ReadFile(file, bytes.data(), size, &read,
                                       nullptr) && read == size);
    CloseHandle(file);
    return ok;
}

bool WriteWholeFile(const wchar_t* path, const std::uint8_t* bytes,
                    std::size_t size, DWORD creation) noexcept {
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, creation,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok =
        size <= MAXDWORD &&
        (!size || (WriteFile(file, bytes, static_cast<DWORD>(size), &written,
                             nullptr) && written == size)) &&
        FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}

std::int32_t ReadInt32(const std::vector<std::uint8_t>& bytes,
                       std::size_t offset) noexcept {
    std::int32_t value = 0;
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}

void AppendInt32(std::vector<std::uint8_t>& bytes,
                 std::int32_t value) {
    const auto* raw = reinterpret_cast<const std::uint8_t*>(&value);
    bytes.insert(bytes.end(), raw, raw + sizeof(value));
}

bool ParseCoalesced(const std::vector<std::uint8_t>& bytes,
                    std::vector<CoalescedEntry>& entries) {
    if (bytes.size() < 4) return false;
    const std::int32_t stringCount = ReadInt32(bytes, 0);
    if (stringCount <= 0 || stringCount > 128 || (stringCount & 1))
        return false;

    std::size_t position = 4;
    entries.clear();
    for (int index = 0; index < stringCount / 2; ++index) {
        CoalescedEntry entry;
        for (int field = 0; field < 2; ++field) {
            if (position + 4 > bytes.size()) return false;
            const std::int32_t length = ReadInt32(bytes, position);
            position += 4;
            if (length <= 0 ||
                static_cast<std::size_t>(length) > bytes.size() - position)
                return false;
            auto& destination = field == 0 ? entry.name : entry.content;
            destination.assign(bytes.begin() + position,
                               bytes.begin() + position + length);
            if (destination.back() != 0) return false;
            position += length;
        }

        const char* name =
            reinterpret_cast<const char*>(entry.name.data());
        const char* leaf = name;
        for (const char* cursor = name; *cursor; ++cursor) {
            if (*cursor == '\\' || *cursor == '/') leaf = cursor + 1;
        }
        const int wideLength =
            MultiByteToWideChar(CP_ACP, 0, leaf, -1, nullptr, 0);
        if (wideLength <= 1) return false;
        entry.editableName.resize(wideLength);
        MultiByteToWideChar(CP_ACP, 0, leaf, -1,
                            entry.editableName.data(), wideLength);
        entry.editableName.resize(wideLength - 1);
        entries.push_back(std::move(entry));
    }
    return position == bytes.size();
}

bool BuildCoalescedPath(wchar_t* path, std::size_t capacity) noexcept {
    const DWORD length = GetModuleFileNameW(nullptr, path,
                                            static_cast<DWORD>(capacity));
    if (!length || length >= capacity) return false;
    wchar_t* fileName = path;
    for (wchar_t* cursor = path; *cursor; ++cursor) {
        if (*cursor == L'\\' || *cursor == L'/') fileName = cursor + 1;
    }
    constexpr wchar_t relative[] =
        L"..\\StrangleholdGame\\Config\\PC\\Cooked\\Coalesced.ini";
    if (static_cast<std::size_t>(fileName - path) +
            _countof(relative) > capacity)
        return false;
    std::memcpy(fileName, relative, sizeof(relative));
    wchar_t absolute[MAX_PATH]{};
    if (!GetFullPathNameW(path, MAX_PATH, absolute, nullptr)) return false;
    std::wcsncpy(path, absolute, capacity - 1);
    path[capacity - 1] = 0;
    return true;
}

bool ProcessEditableCoalesced() noexcept {
    wchar_t cookedPath[MAX_PATH]{};
    if (!BuildCoalescedPath(cookedPath, _countof(cookedPath))) {
        Log("Editable Coalesced: could not resolve cooked file path");
        return false;
    }

    std::wstring backupPath = std::wstring(cookedPath) + L".original";
    std::wstring editableDirectory = cookedPath;
    editableDirectory.erase(editableDirectory.find_last_of(L"\\/") + 1);
    editableDirectory += L"CoalescedEditable";

    std::vector<std::uint8_t> source;
    std::vector<CoalescedEntry> entries;
    if (!ReadWholeFile(cookedPath, source) ||
        !ParseCoalesced(source, entries)) {
        Log("Editable Coalesced: cooked file is invalid; trying backup");
        if (!ReadWholeFile(backupPath.c_str(), source) ||
            !ParseCoalesced(source, entries)) {
            Log("Editable Coalesced: no valid cooked file or backup");
            return false;
        }
    } else {
        if (CopyFileW(cookedPath, backupPath.c_str(), TRUE))
            Log("Editable Coalesced: pristine backup created");
    }

    if (!CreateDirectoryW(editableDirectory.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        Log("Editable Coalesced: could not create editable directory");
        return false;
    }

    bool changed = false;
    for (auto& entry : entries) {
        const std::wstring editablePath =
            editableDirectory + L"\\" + entry.editableName;
        const std::size_t originalSize = entry.content.size() - 1;
        if (GetFileAttributesW(editablePath.c_str()) ==
            INVALID_FILE_ATTRIBUTES) {
            if (!WriteWholeFile(editablePath.c_str(), entry.content.data(),
                                originalSize, CREATE_NEW)) {
                Log("Editable Coalesced: failed to extract %ls",
                    entry.editableName.c_str());
                return false;
            }
            Log("Editable Coalesced: extracted %ls",
                entry.editableName.c_str());
            continue;
        }

        std::vector<std::uint8_t> edited;
        if (!ReadWholeFile(editablePath.c_str(), edited)) {
            Log("Editable Coalesced: failed to read %ls",
                entry.editableName.c_str());
            return false;
        }
        if (edited.size() != originalSize ||
            std::memcmp(edited.data(), entry.content.data(),
                        edited.size()) != 0) {
            edited.push_back(0);
            entry.content = std::move(edited);
            changed = true;
            Log("Editable Coalesced: detected changes in %ls",
                entry.editableName.c_str());
        }
    }

    if (!changed) {
        Log("Editable Coalesced: extracted files are up to date");
        return true;
    }

    std::vector<std::uint8_t> rebuilt;
    AppendInt32(rebuilt, static_cast<std::int32_t>(entries.size() * 2));
    for (const auto& entry : entries) {
        AppendInt32(rebuilt, static_cast<std::int32_t>(entry.name.size()));
        rebuilt.insert(rebuilt.end(), entry.name.begin(), entry.name.end());
        AppendInt32(rebuilt, static_cast<std::int32_t>(entry.content.size()));
        rebuilt.insert(rebuilt.end(), entry.content.begin(),
                       entry.content.end());
    }
    std::vector<CoalescedEntry> verification;
    if (!ParseCoalesced(rebuilt, verification)) {
        Log("Editable Coalesced: internal rebuild validation failed");
        return false;
    }

    const std::wstring temporaryPath = std::wstring(cookedPath) + L".tmp";
    if (!WriteWholeFile(temporaryPath.c_str(), rebuilt.data(),
                        rebuilt.size(), CREATE_ALWAYS) ||
        !MoveFileExW(temporaryPath.c_str(), cookedPath,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporaryPath.c_str());
        Log("Editable Coalesced: atomic replacement failed (error %lu)",
            GetLastError());
        return false;
    }
    Log("Editable Coalesced: rebuilt %u bytes from %u editable files",
        static_cast<unsigned>(rebuilt.size()),
        static_cast<unsigned>(entries.size()));
    return true;
}

ControllerBinding ReadControllerBinding(const wchar_t* key,
                                        ControllerBinding fallback) noexcept {
    struct NamedBinding { const wchar_t* name; ControllerBinding binding; };
    static const NamedBinding bindings[] = {
        {L"None", ControllerBinding::None}, {L"A", ControllerBinding::A},
        {L"B", ControllerBinding::B}, {L"X", ControllerBinding::X},
        {L"Y", ControllerBinding::Y},
        {L"DPadUp", ControllerBinding::DPadUp},
        {L"DPadDown", ControllerBinding::DPadDown},
        {L"DPadLeft", ControllerBinding::DPadLeft},
        {L"DPadRight", ControllerBinding::DPadRight},
        {L"LeftShoulder", ControllerBinding::LeftShoulder},
        {L"RightShoulder", ControllerBinding::RightShoulder},
        {L"LeftTrigger", ControllerBinding::LeftTrigger},
        {L"RightTrigger", ControllerBinding::RightTrigger},
        {L"Start", ControllerBinding::Start},
        {L"Back", ControllerBinding::Back},
        {L"LeftThumb", ControllerBinding::LeftThumb},
        {L"RightThumb", ControllerBinding::RightThumb},
    };
    const wchar_t* fallbackName = L"None";
    for (const auto& item : bindings)
        if (item.binding == fallback) fallbackName = item.name;
    wchar_t value[32]{};
    GetPrivateProfileStringW(L"ControllerBindings", key, fallbackName, value,
                             _countof(value), g_iniPath);
    for (const auto& item : bindings)
        if (_wcsicmp(value, item.name) == 0) return item.binding;
    Log("Invalid ControllerBindings.%ls=%ls; using %ls", key, value,
        fallbackName);
    return fallback;
}

void LoadConfiguration() noexcept {
    if (!BuildIniPath()) {
        Log("Could not resolve WooPatch.ini path; using defaults");
        return;
    }

    g_config.xinputSupport =
        GetPrivateProfileIntW(L"Fixes", L"XInputSupport", 1, g_iniPath) != 0;
    g_config.uiEventBugFix =
        GetPrivateProfileIntW(L"Fixes", L"UIEventBugFix", 1, g_iniPath) != 0;
    g_config.editableCoalescedIni =
        GetPrivateProfileIntW(L"Fixes", L"EditableCoalescedIni", 0,
                              g_iniPath) != 0;
    const auto readFloat = [](const wchar_t* key, float fallback,
                              float minimum, float maximum) noexcept {
        wchar_t text[64]{};
        wchar_t defaultText[64]{};
        _snwprintf_s(defaultText, _countof(defaultText), _TRUNCATE,
                     L"%.6g", fallback);
        GetPrivateProfileStringW(L"XInput", key, defaultText, text,
                                 _countof(text), g_iniPath);
        wchar_t* end = nullptr;
        const float value = std::wcstof(text, &end);
        if (end != text && *end == L'\0' && std::isfinite(value) &&
            value >= minimum && value <= maximum) return value;
        Log("Invalid XInput floating-point setting; using default");
        return fallback;
    };
    const auto readInt = [](const wchar_t* key, int fallback,
                            int minimum, int maximum) noexcept {
        const int value = GetPrivateProfileIntW(L"XInput", key, fallback,
                                                g_iniPath);
        return value >= minimum && value <= maximum ? value : fallback;
    };
    g_config.xinputPollIntervalMs = static_cast<DWORD>(readInt(
        L"PollIntervalMs", kDefaultXInputPollIntervalMs, 1, 1000));
    g_config.xinputRescanIntervalMs = static_cast<DWORD>(readInt(
        L"RescanIntervalMs", kDefaultXInputRescanIntervalMs, 1, 60000));
    g_config.xinputTriggerThreshold = readInt(
        L"TriggerThreshold", XINPUT_GAMEPAD_TRIGGER_THRESHOLD, 0, 255);
    g_config.leftStickPressThreshold = readFloat(
        L"LeftStickPressThreshold", kDefaultLeftStickPressThreshold, 0.0f, 1.0f);
    g_config.leftStickReleaseThreshold = readFloat(
        L"LeftStickReleaseThreshold", kDefaultLeftStickReleaseThreshold, 0.0f,
        g_config.leftStickPressThreshold);
    g_config.rightStickDeadzone = readFloat(
        L"RightStickDeadzone", kDefaultRightStickDeadzone, 0.0f, 0.95f);
    g_config.mouseLookScale = readFloat(
        L"MouseLookScale", kDefaultMouseLookScale, 0.0f, 1000.0f);
    g_config.mouseSmoothingMs = readFloat(
        L"MouseSmoothingMs", kDefaultMouseSmoothingMs, 0.0f, 1000.0f);
    g_config.mouseAcceleration = readFloat(
        L"MouseAcceleration", kDefaultMouseAcceleration, 1.0f, 10.0f);
    g_config.mouseAccelerationTimeMs = readFloat(
        L"MouseAccelerationTimeMs", kDefaultMouseAccelerationTimeMs, 0.0f,
        10000.0f);
    g_config.mouseAccelerationRampDownMs = readFloat(
        L"MouseAccelerationRampDownMs",
        kDefaultMouseAccelerationRampDownMs, 0.0f, 10000.0f);
    g_config.switchWeapon = ReadControllerBinding(L"SwitchWeapon", ControllerBinding::A);
    g_config.grenade = ReadControllerBinding(L"Grenade", ControllerBinding::B);
    g_config.pickUpWeapon = ReadControllerBinding(L"PickUpWeapon", ControllerBinding::X);
    g_config.precisionAim = ReadControllerBinding(L"PrecisionAim", ControllerBinding::DPadUp);
    g_config.spinAttack = ReadControllerBinding(L"SpinAttack", ControllerBinding::DPadDown);
    g_config.health = ReadControllerBinding(L"Health", ControllerBinding::DPadLeft);
    g_config.barrage = ReadControllerBinding(L"Barrage", ControllerBinding::DPadRight);
    g_config.defensiveAction = ReadControllerBinding(L"DefensiveAction", ControllerBinding::RightShoulder);
    g_config.tequilaTime = ReadControllerBinding(L"TequilaTime", ControllerBinding::LeftShoulder);
    g_config.offensiveAction = ReadControllerBinding(L"OffensiveAction", ControllerBinding::LeftTrigger);
    g_config.fire = ReadControllerBinding(L"Fire", ControllerBinding::RightTrigger);
    g_config.pause = ReadControllerBinding(L"Pause", ControllerBinding::Start);
    g_config.objectives = ReadControllerBinding(L"Objectives", ControllerBinding::Back);
    g_config.switchWeaponAlternate = ReadControllerBinding(L"SwitchWeaponAlternate", ControllerBinding::RightThumb);
    g_config.crouch = ReadControllerBinding(L"Crouch", ControllerBinding::LeftThumb);
    g_config.loginAutofill =
        GetPrivateProfileIntW(L"Login", L"Autofill", 0, g_iniPath) != 0;
    GetPrivateProfileStringW(L"Login", L"Username", L"", g_config.loginName,
                             _countof(g_config.loginName), g_iniPath);
    GetPrivateProfileStringW(L"Login", L"Password", L"",
                             g_config.loginPassword,
                             _countof(g_config.loginPassword), g_iniPath);
    const int autofillDelay = GetPrivateProfileIntW(
        L"Login", L"DelayMs",
        static_cast<int>(kDefaultLoginAutofillDelayMs), g_iniPath);
    if (autofillDelay >= 0 && autofillDelay <= 5000) {
        g_config.loginAutofillDelayMs = static_cast<DWORD>(autofillDelay);
    } else {
        Log("Invalid Login DelayMs=%d; expected 0 through 5000, using %lu",
            autofillDelay, kDefaultLoginAutofillDelayMs);
    }
    if (g_config.loginAutofill &&
        (!g_config.loginName[0] || !g_config.loginPassword[0])) {
        g_config.loginAutofill = false;
        Log("Login autofill disabled: Username and Password must both be set");
    }

    const int aimAssist = GetPrivateProfileIntW(
        L"Fixes", L"MultiplayerAimAssist", 0, g_iniPath);
    if (aimAssist >= 0 && aimAssist <= 3) {
        g_config.multiplayerAimAssist = aimAssist;
    } else {
        g_config.multiplayerAimAssist = 0;
        Log("Invalid MultiplayerAimAssist=%d; expected 0 through 3, using 0",
            aimAssist);
    }

    const int fpsCap = GetPrivateProfileIntW(
        L"Fixes", L"MultiplayerFpsCap", 60, g_iniPath);
    if (fpsCap >= 0 && fpsCap <= 1000) {
        g_config.multiplayerFpsCap = fpsCap;
    } else {
        g_config.multiplayerFpsCap = 60;
        Log("Invalid MultiplayerFpsCap=%d; expected 0 through 1000, using 60",
            fpsCap);
    }

    Log("Config: XInputSupport=%d UIEventBugFix=%d EditableCoalescedIni=%d "
        "LoginAutofill=%d "
        "MultiplayerAimAssist=%d MultiplayerFpsCap=%d "
        "XInputPoll=%lu XInputRescan=%lu Trigger=%d Deadzone=%.3f "
        "LookScale=%.3f SmoothingMs=%.3f Acceleration=%.3f "
        "AccelerationTimeMs=%.3f AccelerationRampDownMs=%.3f",
        g_config.xinputSupport ? 1 : 0, g_config.uiEventBugFix ? 1 : 0,
        g_config.editableCoalescedIni ? 1 : 0,
        g_config.loginAutofill ? 1 : 0,
        g_config.multiplayerAimAssist, g_config.multiplayerFpsCap,
        g_config.xinputPollIntervalMs, g_config.xinputRescanIntervalMs,
        g_config.xinputTriggerThreshold, g_config.rightStickDeadzone,
        g_config.mouseLookScale, g_config.mouseSmoothingMs,
        g_config.mouseAcceleration, g_config.mouseAccelerationTimeMs,
        g_config.mouseAccelerationRampDownMs);
}

bool InstallMultiplayerAimAssistFix() noexcept {
    auto* instruction = g_image + kMultiplayerAimAssistRva;
    const std::uint8_t expected[] = {0xC7, 0x02, 0x00, 0x00, 0x00, 0x00};
    if (std::memcmp(instruction, expected, sizeof(expected)) != 0) {
        Log("Multiplayer aim assist skipped: executable bytes do not match");
        return false;
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(instruction, sizeof(expected), PAGE_EXECUTE_READWRITE,
                        &oldProtect)) {
        Log("Multiplayer aim assist failed: VirtualProtect error %lu",
            GetLastError());
        return false;
    }

    *reinterpret_cast<std::int32_t*>(instruction + 2) =
        g_config.multiplayerAimAssist;

    DWORD ignored = 0;
    VirtualProtect(instruction, sizeof(expected), oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), instruction, sizeof(expected));
    Log("Multiplayer aim assist forced to %d",
        g_config.multiplayerAimAssist);
    return true;
}

bool InstallMultiplayerFpsCapFix() noexcept {
    auto* instruction = g_image + kMultiplayerFpsCapInstructionRva;
    const auto originalValue = static_cast<std::uint32_t>(
        reinterpret_cast<std::uintptr_t>(
            g_image + kMultiplayerFpsCapOriginalValueRva));

    // fld dword ptr [absolute address] is encoded as D9 05 <address>.
    if (instruction[0] != 0xD9 || instruction[1] != 0x05 ||
        *reinterpret_cast<const std::uint32_t*>(instruction + 2) !=
            originalValue) {
        Log("Multiplayer FPS cap fix skipped: executable bytes do not match");
        return false;
    }

    std::uint32_t replacementValue = 0;
    if (g_config.multiplayerFpsCap == 0) {
        replacementValue = static_cast<std::uint32_t>(
            reinterpret_cast<std::uintptr_t>(
                g_image + kMultiplayerFpsCapReplacementValueRva));
    } else {
        g_multiplayerFrameTime =
            1.0f / static_cast<float>(g_config.multiplayerFpsCap);
        replacementValue = static_cast<std::uint32_t>(
            reinterpret_cast<std::uintptr_t>(&g_multiplayerFrameTime));
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(instruction, 6, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        Log("Multiplayer FPS cap fix failed: VirtualProtect error %lu",
            GetLastError());
        return false;
    }

    *reinterpret_cast<std::uint32_t*>(instruction + 2) = replacementValue;

    DWORD ignored = 0;
    VirtualProtect(instruction, 6, oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), instruction, 6);
    if (g_config.multiplayerFpsCap == 0) {
        Log("Multiplayer FPS cap removed");
    } else {
        Log("Multiplayer FPS cap set to %d", g_config.multiplayerFpsCap);
    }
    return true;
}

template <typename Function>
Function InstallHook(void* target, void* hook, std::size_t patchSize) noexcept {
    const std::size_t trampolineSize = patchSize + 5;
    auto* trampoline = static_cast<std::uint8_t*>(VirtualAlloc(
        nullptr, trampolineSize, MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE));
    if (!trampoline) return nullptr;

    std::memcpy(trampoline, target, patchSize);
    if (!WriteRelativeJump(trampoline + patchSize,
                           static_cast<std::uint8_t*>(target) + patchSize, 5) ||
        !WriteRelativeJump(target, hook, patchSize)) {
        VirtualFree(trampoline, 0, MEM_RELEASE);
        return nullptr;
    }
    return reinterpret_cast<Function>(trampoline);
}

bool IsCoalescedIni(const wchar_t* filename) noexcept {
    if (!filename) return false;

    const wchar_t* baseName = filename;
    for (const wchar_t* cursor = filename; *cursor; ++cursor) {
        if (*cursor == L'\\' || *cursor == L'/') baseName = cursor + 1;
    }
    return _wcsicmp(baseName, L"Coalesced.ini") == 0;
}

BOOL __cdecl HookShaManifestLookup(
    const wchar_t* filename, std::uint32_t* expectedDigest) noexcept {
    if (IsCoalescedIni(filename)) {
        // A missing manifest entry tells FAsyncSHAVerify to accept the file.
        return FALSE;
    }
    return g_shaManifestLookup(filename, expectedDigest);
}

// This hook must be installed before DllMain returns. The normal Initialize
// worker can race the game's startup-time load of Coalesced.ini.
bool InstallEditableCoalescedHookEarly() noexcept {
    if (InterlockedCompareExchange(&g_editableCoalescedHookState, 0, 0) != 0)
        return g_editableCoalescedHookState == 1;

    if (!g_image) {
        g_image = reinterpret_cast<std::uint8_t*>(GetModuleHandleW(nullptr));
        if (!g_image) {
            InterlockedExchange(&g_editableCoalescedHookState, -1);
            return false;
        }
    }

    void* target = g_image + kShaManifestLookupRva;
    const std::uint8_t expected[] =
        {0x8B, 0x44, 0x24, 0x04, 0x83, 0xEC, 0x0C};
    if (std::memcmp(target, expected, sizeof(expected)) != 0) {
        InterlockedExchange(&g_editableCoalescedHookState, -2);
        return false;
    }

    g_shaManifestLookup = InstallHook<ShaManifestLookupFn>(
        target, reinterpret_cast<void*>(&HookShaManifestLookup),
        kShaManifestLookupPatchSize);
    InterlockedExchange(&g_editableCoalescedHookState,
                        g_shaManifestLookup ? 1 : -3);
    return g_shaManifestLookup != nullptr;
}

GameFName ResolveFName(const wchar_t* text) noexcept {
    GameFName result{};
    if (g_makeFName) {
        g_makeFName(&result, const_cast<wchar_t*>(text), 1, 1);
    }
    return result;
}

bool ResolveInputNames() noexcept {
    if (g_namesInitialized) return true;

    g_names.w = ResolveFName(L"W");
    g_names.a = ResolveFName(L"A");
    g_names.s = ResolveFName(L"S");
    g_names.d = ResolveFName(L"D");
    g_names.e = ResolveFName(L"E");
    g_names.q = ResolveFName(L"Q");
    g_names.f = ResolveFName(L"F");
    g_names.c = ResolveFName(L"C");
    g_names.one = ResolveFName(L"One");
    g_names.two = ResolveFName(L"Two");
    g_names.three = ResolveFName(L"Three");
    g_names.four = ResolveFName(L"Four");
    g_names.escape = ResolveFName(L"Escape");
    g_names.backSpace = ResolveFName(L"BackSpace");
    g_names.spaceBar = ResolveFName(L"SpaceBar");
    g_names.enter = ResolveFName(L"Enter");
    g_names.up = ResolveFName(L"Up");
    g_names.down = ResolveFName(L"Down");
    g_names.left = ResolveFName(L"Left");
    g_names.right = ResolveFName(L"Right");
    g_names.leftControl = ResolveFName(L"LeftControl");
    g_names.leftMouseButton = ResolveFName(L"LeftMouseButton");
    g_names.rightMouseButton = ResolveFName(L"RightMouseButton");
    g_names.middleMouseButton = ResolveFName(L"MiddleMouseButton");
    g_names.mouseX = ResolveFName(L"MouseX");
    g_names.mouseY = ResolveFName(L"MouseY");

    const auto* values = reinterpret_cast<const GameFName*>(&g_names);
    constexpr std::size_t count = sizeof(g_names) / sizeof(GameFName);
    for (std::size_t i = 0; i < count; ++i) {
        if (values[i].index == 0) {
            Log("XInput disabled: failed to resolve PC input FName %u",
                static_cast<unsigned>(i));
            return false;
        }
    }

    g_namesInitialized = true;
    Log("Resolved %u PC input FNames", static_cast<unsigned>(count));
    return true;
}

bool LoadXInput() noexcept {
    const wchar_t* candidates[] = {
        L"xinput1_4.dll",
        L"xinput1_3.dll",
        L"xinput9_1_0.dll",
    };

    for (const wchar_t* dll : candidates) {
        HMODULE module = LoadLibraryW(dll);
        if (!module) continue;

        auto getState = reinterpret_cast<XInputGetStateFn>(
            GetProcAddress(module, "XInputGetState"));
        if (getState) {
            g_xinputModule = module;
            g_xinputGetState = getState;
            Log("Loaded XInput from %ls", dll);
            return true;
        }
        FreeLibrary(module);
    }

    Log("XInput unavailable: no supported XInput DLL was found");
    return false;
}

struct WindowSearch {
    DWORD processId;
    HWND bestWindow;
    LONG bestArea;
};

BOOL CALLBACK FindProcessWindow(HWND window, LPARAM parameter) noexcept {
    auto* search = reinterpret_cast<WindowSearch*>(parameter);
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    if (processId != search->processId || !IsWindowVisible(window) ||
        GetWindow(window, GW_OWNER) != nullptr) {
        return TRUE;
    }

    RECT client{};
    if (!GetClientRect(window, &client)) return TRUE;
    const LONG area = (client.right - client.left) *
                      (client.bottom - client.top);
    if (area > search->bestArea) {
        search->bestArea = area;
        search->bestWindow = window;
    }
    return TRUE;
}

HWND FindOwnGameWindow() noexcept {
    if (g_gameWindow && IsWindow(g_gameWindow)) {
        DWORD processId = 0;
        GetWindowThreadProcessId(g_gameWindow, &processId);
        if (processId == GetCurrentProcessId()) return g_gameWindow;
    }

    WindowSearch search{GetCurrentProcessId(), nullptr, -1};
    EnumWindows(&FindProcessWindow, reinterpret_cast<LPARAM>(&search));
    g_gameWindow = search.bestWindow;
    if (g_gameWindow) {
        Log("XInput messages target game window %p", g_gameWindow);
    }
    return g_gameWindow;
}

bool PostToOwnGameWindow(UINT message, WPARAM wParam,
                         LPARAM lParam) noexcept {
    for (int attempt = 0; attempt < 2; ++attempt) {
        HWND window = FindOwnGameWindow();
        if (!window) return false;
        if (PostMessageW(window, message, wParam, lParam)) return true;
        g_gameWindow = nullptr;
    }
    return false;
}

bool SameName(const GameFName& left, const GameFName& right) noexcept {
    return left.index == right.index && left.number == right.number;
}

bool PostKeyboardInput(WORD virtualKey, bool down) noexcept {
    const UINT scanCode = MapVirtualKeyW(virtualKey, MAPVK_VK_TO_VSC);
    LPARAM flags = 1 | (static_cast<LPARAM>(scanCode) << 16);
    if (virtualKey == VK_UP || virtualKey == VK_DOWN ||
        virtualKey == VK_LEFT || virtualKey == VK_RIGHT) {
        flags |= static_cast<LPARAM>(1) << 24;
    }
    if (!down) flags |= (static_cast<LPARAM>(1) << 30) |
                        (static_cast<LPARAM>(1) << 31);
    return PostToOwnGameWindow(down ? WM_KEYDOWN : WM_KEYUP,
                               virtualKey, flags);
}

bool PostMouseButtonInput(UINT downMessage, UINT upMessage,
                          WPARAM downFlag, bool down) noexcept {
    HWND window = FindOwnGameWindow();
    if (!window) return false;

    POINT cursor{};
    if (GetCursorPos(&cursor)) ScreenToClient(window, &cursor);
    const LPARAM position = MAKELPARAM(
        static_cast<WORD>(cursor.x), static_cast<WORD>(cursor.y));
    return PostToOwnGameWindow(down ? downMessage : upMessage,
                               down ? downFlag : 0, position);
}

void SetDigitalInput(void* self, DigitalSlot slot, const GameFName& name,
                     const char* label, bool down, int controllerId) noexcept {
    if (g_digitalDown[slot] == down) return;
    g_digitalDown[slot] = down;

    // Post only to this process's game window. Unlike SendInput, this does not
    // put synthetic keyboard/mouse state into the system-wide input stream.
    WORD virtualKey = 0;
    if (SameName(name, g_names.w)) virtualKey = 'W';
    else if (SameName(name, g_names.s)) virtualKey = 'S';
    else if (SameName(name, g_names.a)) virtualKey = 'A';
    else if (SameName(name, g_names.d)) virtualKey = 'D';
    else if (SameName(name, g_names.e)) virtualKey = 'E';
    else if (SameName(name, g_names.q)) virtualKey = 'Q';
    else if (SameName(name, g_names.f)) virtualKey = 'F';
    else if (SameName(name, g_names.c)) virtualKey = 'C';
    else if (SameName(name, g_names.one)) virtualKey = '1';
    else if (SameName(name, g_names.two)) virtualKey = '2';
    else if (SameName(name, g_names.three)) virtualKey = '3';
    else if (SameName(name, g_names.four)) virtualKey = '4';
    else if (SameName(name, g_names.escape)) virtualKey = VK_ESCAPE;
    else if (SameName(name, g_names.backSpace)) virtualKey = VK_BACK;
    else if (SameName(name, g_names.spaceBar)) virtualKey = VK_SPACE;
    else if (SameName(name, g_names.enter)) virtualKey = VK_RETURN;
    else if (SameName(name, g_names.up)) virtualKey = VK_UP;
    else if (SameName(name, g_names.down)) virtualKey = VK_DOWN;
    else if (SameName(name, g_names.left)) virtualKey = VK_LEFT;
    else if (SameName(name, g_names.right)) virtualKey = VK_RIGHT;
    else if (SameName(name, g_names.leftControl)) virtualKey = VK_LCONTROL;

    bool posted = false;
    if (virtualKey &&
        (g_translationState == XInputTranslationState::Menu ||
         SameName(name, g_names.escape))) {
        // Call the original game input routine directly. This is confined to
        // the current process and cannot place synthetic keys in another
        // application's keyboard stream. Unreal input events use 0 for press
        // and 1 for release.
        g_inputKey(self, controllerId, name.index, name.number,
                   down ? 0 : 1, down ? 1.0f : 0.0f);
        posted = true;
    } else if (virtualKey) {
        posted = PostKeyboardInput(virtualKey, down);
    } else if (SameName(name, g_names.leftMouseButton)) {
        posted = PostMouseButtonInput(WM_LBUTTONDOWN, WM_LBUTTONUP,
                                      MK_LBUTTON, down);
    } else if (SameName(name, g_names.rightMouseButton)) {
        posted = PostMouseButtonInput(WM_RBUTTONDOWN, WM_RBUTTONUP,
                                      MK_RBUTTON, down);
    } else if (SameName(name, g_names.middleMouseButton)) {
        posted = PostMouseButtonInput(WM_MBUTTONDOWN, WM_MBUTTONUP,
                                      MK_MBUTTON, down);
    }

    if (!posted) {
        g_digitalDown[slot] = !down;
        Log("XInput %s %s injection failed: error %lu", label,
            down ? "press" : "release", GetLastError());
        return;
    }

    (void)self;
    (void)controllerId;
    Log("XInput %s %s", label, down ? "pressed" : "released");
}

bool StickDirection(float value, bool positive, DigitalSlot slot) noexcept {
    const float directed = positive ? value : -value;
    const float threshold = g_digitalDown[slot]
        ? g_config.leftStickReleaseThreshold
        : g_config.leftStickPressThreshold;
    return directed >= threshold;
}

void ResetMouseAcceleration() noexcept {
    for (auto& state : g_mouseAcceleration) state = {};
}

float ApplyDirectionalAcceleration(float magnitude,
                                   MouseAccelerationDirection direction,
                                   DWORD now) noexcept {
    auto& state = g_mouseAcceleration[direction];
    // Releasing this signed direction, including crossing through zero into
    // its opposite, discards its acceleration immediately.
    if (magnitude <= 0.0f) {
        state = {};
        return 0.0f;
    }

    if (!state.initialized) {
        state.previousMagnitude = magnitude;
        state.multiplier = 1.0f;
        state.lastTick = now;
        state.initialized = true;
    }

    const float elapsedMs = static_cast<float>(now - state.lastTick);
    const float multiplierRange = g_config.mouseAcceleration - 1.0f;
    if (magnitude < state.previousMagnitude) {
        state.rampingDown = true;
    } else if (magnitude > state.previousMagnitude) {
        state.rampingDown = false;
    }

    if (state.rampingDown) {
        if (g_config.mouseAccelerationRampDownMs <= 0.0f) {
            state.multiplier = 1.0f;
        } else {
            state.multiplier -= multiplierRange * elapsedMs /
                                g_config.mouseAccelerationRampDownMs;
            if (state.multiplier < 1.0f) state.multiplier = 1.0f;
        }
        if (state.multiplier <= 1.0f) state.rampingDown = false;
    } else {
        if (g_config.mouseAccelerationTimeMs <= 0.0f) {
            state.multiplier = g_config.mouseAcceleration;
        } else {
            state.multiplier += multiplierRange * elapsedMs /
                                g_config.mouseAccelerationTimeMs;
            if (state.multiplier > g_config.mouseAcceleration)
                state.multiplier = g_config.mouseAcceleration;
        }
    }
    state.previousMagnitude = magnitude;
    state.lastTick = now;
    return magnitude * state.multiplier;
}

void ApplyRightStickResponse(float& x, float& y, DWORD now) noexcept {
    const float magnitude = std::sqrt(x * x + y * y);
    if (magnitude <= g_config.rightStickDeadzone) {
        ApplyDirectionalAcceleration(0.0f, PositiveX, now);
        ApplyDirectionalAcceleration(0.0f, NegativeX, now);
        ApplyDirectionalAcceleration(0.0f, PositiveY, now);
        ApplyDirectionalAcceleration(0.0f, NegativeY, now);
        x = 0.0f;
        y = 0.0f;
        return;
    }

    float scaled = (magnitude - g_config.rightStickDeadzone) /
                   (1.0f - g_config.rightStickDeadzone);
    if (scaled > 1.0f) scaled = 1.0f;
    const float baseX = (x / magnitude) * scaled;
    const float baseY = (y / magnitude) * scaled;
    const float positiveX = ApplyDirectionalAcceleration(
        baseX > 0.0f ? baseX : 0.0f, PositiveX, now);
    const float negativeX = ApplyDirectionalAcceleration(
        baseX < 0.0f ? -baseX : 0.0f, NegativeX, now);
    const float positiveY = ApplyDirectionalAcceleration(
        baseY > 0.0f ? baseY : 0.0f, PositiveY, now);
    const float negativeY = ApplyDirectionalAcceleration(
        baseY < 0.0f ? -baseY : 0.0f, NegativeY, now);
    x = positiveX - negativeX;
    y = positiveY - negativeY;
}

float NormalizeThumb(SHORT value) noexcept {
    return value >= 0 ? static_cast<float>(value) / 32767.0f
                      : static_cast<float>(value) / 32768.0f;
}

void ReleaseAllXInput(void* self) noexcept {
    if (!g_namesInitialized) return;
    ResetMouseAcceleration();

    if (g_translationState == XInputTranslationState::Menu) {
        SetDigitalInput(self, MoveForward, g_names.up, "Menu up", false,
                        kKeyboardControllerId);
        SetDigitalInput(self, MoveBackward, g_names.down, "Menu down", false,
                        kKeyboardControllerId);
        SetDigitalInput(self, MoveLeft, g_names.left, "Menu left", false,
                        kKeyboardControllerId);
        SetDigitalInput(self, MoveRight, g_names.right, "Menu right", false,
                        kKeyboardControllerId);
        SetDigitalInput(self, FaceA, g_names.spaceBar, "Menu accept", false,
                        kKeyboardControllerId);
        SetDigitalInput(self, FaceB, g_names.escape, "Menu back", false,
                        kKeyboardControllerId);
        SetDigitalInput(self, StartButton, g_names.enter, "Menu enter", false,
                        kKeyboardControllerId);
        g_translationState = XInputTranslationState::Unknown;
        return;
    }

    SetDigitalInput(self, MoveForward, g_names.w, "Move forward", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, MoveBackward, g_names.s, "Move backward", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, MoveLeft, g_names.a, "Move left", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, MoveRight, g_names.d, "Move right", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, FaceA, g_names.e, "Switch weapon", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, FaceB, g_names.q, "Grenade", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, FaceX, g_names.f, "Pick up weapon", false,
                    kKeyboardControllerId);
    //SetDigitalInput(self, FaceY, g_names.c, "Crouch", false,
    //                kKeyboardControllerId);
    SetDigitalInput(self, DPadUp, g_names.two, "Precision aim", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, DPadDown, g_names.four, "Spin attack", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, DPadLeft, g_names.one, "Health", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, DPadRight, g_names.three, "Barrage", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, LeftShoulder, g_names.leftControl, "Defensive action",
                    false, kKeyboardControllerId);
    SetDigitalInput(self, RightShoulder, g_names.rightMouseButton,
                    "Tequila Time", false, kMouseControllerId);
    SetDigitalInput(self, LeftTrigger, g_names.spaceBar, "Offensive action",
                    false, kKeyboardControllerId);
    SetDigitalInput(self, RightTrigger, g_names.leftMouseButton, "Fire", false,
                    kMouseControllerId);
    SetDigitalInput(self, StartButton, g_names.escape, "Pause", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, BackButton, g_names.backSpace, "Objectives", false,
                    kKeyboardControllerId);
    SetDigitalInput(self, RightThumb, g_names.middleMouseButton,
                    "Switch weapon alternate", false, kMouseControllerId);
    SetDigitalInput(self, LeftThumb, g_names.c, "Crouch", false,
                    kKeyboardControllerId);


    g_inputAxis(self, kMouseControllerId, g_names.mouseX.index,
                g_names.mouseX.number, 0.0f, 1.0f);
    g_inputAxis(self, kMouseControllerId, g_names.mouseY.index,
                g_names.mouseY.number, 0.0f, 1.0f);
    g_smoothedLookX = 0.0f;
    g_smoothedLookY = 0.0f;
    g_lastLookTick = 0;
    g_translationState = XInputTranslationState::Unknown;
}

void ProcessGameplayXInputState(void* self,
                                const XINPUT_STATE& state) noexcept {
    const WORD buttons = state.Gamepad.wButtons;
    const auto pressed = [buttons](WORD mask) { return (buttons & mask) != 0; };
    const auto bound = [&](ControllerBinding binding) {
        switch (binding) {
        case ControllerBinding::A: return pressed(XINPUT_GAMEPAD_A);
        case ControllerBinding::B: return pressed(XINPUT_GAMEPAD_B);
        case ControllerBinding::X: return pressed(XINPUT_GAMEPAD_X);
        case ControllerBinding::Y: return pressed(XINPUT_GAMEPAD_Y);
        case ControllerBinding::DPadUp: return pressed(XINPUT_GAMEPAD_DPAD_UP);
        case ControllerBinding::DPadDown: return pressed(XINPUT_GAMEPAD_DPAD_DOWN);
        case ControllerBinding::DPadLeft: return pressed(XINPUT_GAMEPAD_DPAD_LEFT);
        case ControllerBinding::DPadRight: return pressed(XINPUT_GAMEPAD_DPAD_RIGHT);
        case ControllerBinding::LeftShoulder: return pressed(XINPUT_GAMEPAD_LEFT_SHOULDER);
        case ControllerBinding::RightShoulder: return pressed(XINPUT_GAMEPAD_RIGHT_SHOULDER);
        case ControllerBinding::LeftTrigger:
            return state.Gamepad.bLeftTrigger > g_config.xinputTriggerThreshold;
        case ControllerBinding::RightTrigger:
            return state.Gamepad.bRightTrigger > g_config.xinputTriggerThreshold;
        case ControllerBinding::Start: return pressed(XINPUT_GAMEPAD_START);
        case ControllerBinding::Back: return pressed(XINPUT_GAMEPAD_BACK);
        case ControllerBinding::LeftThumb: return pressed(XINPUT_GAMEPAD_LEFT_THUMB);
        case ControllerBinding::RightThumb: return pressed(XINPUT_GAMEPAD_RIGHT_THUMB);
        default: return false;
        }
    };

    const float leftX = NormalizeThumb(state.Gamepad.sThumbLX);
    const float leftY = NormalizeThumb(state.Gamepad.sThumbLY);
    SetDigitalInput(self, MoveForward, g_names.w, "Move forward",
        StickDirection(leftY, true, MoveForward), kKeyboardControllerId);
    SetDigitalInput(self, MoveBackward, g_names.s, "Move backward",
        StickDirection(leftY, false, MoveBackward), kKeyboardControllerId);
    SetDigitalInput(self, MoveLeft, g_names.a, "Move left",
        StickDirection(leftX, false, MoveLeft), kKeyboardControllerId);
    SetDigitalInput(self, MoveRight, g_names.d, "Move right",
        StickDirection(leftX, true, MoveRight), kKeyboardControllerId);

    SetDigitalInput(self, FaceA, g_names.e, "Switch weapon",
        bound(g_config.switchWeapon), kKeyboardControllerId);
    SetDigitalInput(self, FaceB, g_names.q, "Grenade",
        bound(g_config.grenade), kKeyboardControllerId);
    SetDigitalInput(self, FaceX, g_names.f, "Pick up weapon",
        bound(g_config.pickUpWeapon), kKeyboardControllerId);
    //SetDigitalInput(self, FaceY, g_names.c, "Crouch",
    //    pressed(XINPUT_GAMEPAD_Y), kKeyboardControllerId);
    SetDigitalInput(self, DPadUp, g_names.two, "Precision aim",
        bound(g_config.precisionAim), kKeyboardControllerId);
    SetDigitalInput(self, DPadDown, g_names.four, "Spin attack",
        bound(g_config.spinAttack), kKeyboardControllerId);
    SetDigitalInput(self, DPadLeft, g_names.one, "Health",
        bound(g_config.health), kKeyboardControllerId);
    SetDigitalInput(self, DPadRight, g_names.three, "Barrage",
        bound(g_config.barrage), kKeyboardControllerId);
    SetDigitalInput(self, RightShoulder, g_names.leftControl, "Defensive action",
        bound(g_config.defensiveAction), kKeyboardControllerId);
    SetDigitalInput(self, LeftShoulder, g_names.rightMouseButton,
        "Tequila Time", bound(g_config.tequilaTime),
        kMouseControllerId);
    SetDigitalInput(self, LeftTrigger, g_names.spaceBar, "Offensive action",
        bound(g_config.offensiveAction),
        kKeyboardControllerId);
    SetDigitalInput(self, RightTrigger, g_names.leftMouseButton, "Fire",
        bound(g_config.fire),
        kMouseControllerId);
    SetDigitalInput(self, StartButton, g_names.escape, "Pause",
        bound(g_config.pause), kKeyboardControllerId);
    SetDigitalInput(self, BackButton, g_names.backSpace, "Objectives",
        bound(g_config.objectives), kKeyboardControllerId);
    SetDigitalInput(self, RightThumb, g_names.middleMouseButton,
        "Switch weapon alternate", bound(g_config.switchWeaponAlternate),
        kMouseControllerId);
    SetDigitalInput(self, LeftThumb, g_names.c, "Crouch",
        bound(g_config.crouch),
        kKeyboardControllerId);
    float lookX = NormalizeThumb(state.Gamepad.sThumbRX);
    float lookY = NormalizeThumb(state.Gamepad.sThumbRY);
    const DWORD now = GetTickCount();
    ApplyRightStickResponse(lookX, lookY, now);
    if (g_config.mouseSmoothingMs <= 0.0f || g_lastLookTick == 0) {
        g_smoothedLookX = lookX;
        g_smoothedLookY = lookY;
    } else {
        const float elapsedMs = static_cast<float>(now - g_lastLookTick);
        const float blend = 1.0f - std::exp(
            -elapsedMs / g_config.mouseSmoothingMs);
        g_smoothedLookX += (lookX - g_smoothedLookX) * blend;
        g_smoothedLookY += (lookY - g_smoothedLookY) * blend;
    }
    g_lastLookTick = now;
    g_inputAxis(self, kMouseControllerId, g_names.mouseX.index,
                g_names.mouseX.number,
                g_smoothedLookX * g_config.mouseLookScale, 1.0f);
    g_inputAxis(self, kMouseControllerId, g_names.mouseY.index,
                g_names.mouseY.number,
                g_smoothedLookY * g_config.mouseLookScale, 1.0f);
}

void __cdecl UpdateMenuInputDepth(LONG depth) noexcept {
    InterlockedExchange(&g_menuInputDepth, depth > 0 ? depth : 0);
}

// These hooks replace exactly the instructions that update [this+114h].
// Preserve every register and flag while publishing the resulting depth.
__declspec(naked) void HookMenuEnterState() {
    __asm {
        add dword ptr [esi+114h], 1
        pushfd
        pushad
        push dword ptr [esi+114h]
        call UpdateMenuInputDepth
        add esp, 4
        popad
        popfd
        jmp dword ptr [g_menuEnterStateReturn]
    }
}

__declspec(naked) void HookMenuExitState() {
    __asm {
        mov [ecx+114h], eax
        pushfd
        pushad
        push eax
        call UpdateMenuInputDepth
        add esp, 4
        popad
        popfd
        jmp dword ptr [g_menuExitStateReturn]
    }
}

XInputTranslationState ReadXInputTranslationState() noexcept {
    return InterlockedCompareExchange(&g_menuInputDepth, 0, 0) > 0
        ? XInputTranslationState::Menu
        : XInputTranslationState::Gameplay;
}

void ProcessMenuXInputState(void* self,
                            const XINPUT_STATE& state) noexcept {
    const WORD buttons = state.Gamepad.wButtons;
    const auto pressed = [buttons](WORD mask) { return (buttons & mask) != 0; };
    const float leftX = NormalizeThumb(state.Gamepad.sThumbLX);
    const float leftY = NormalizeThumb(state.Gamepad.sThumbLY);

    SetDigitalInput(self, MoveForward, g_names.up, "Menu up",
        pressed(XINPUT_GAMEPAD_DPAD_UP) ||
        StickDirection(leftY, true, MoveForward), kKeyboardControllerId);
    SetDigitalInput(self, MoveBackward, g_names.down, "Menu down",
        pressed(XINPUT_GAMEPAD_DPAD_DOWN) ||
        StickDirection(leftY, false, MoveBackward), kKeyboardControllerId);
    SetDigitalInput(self, MoveLeft, g_names.left, "Menu left",
        pressed(XINPUT_GAMEPAD_DPAD_LEFT) ||
        StickDirection(leftX, false, MoveLeft), kKeyboardControllerId);
    SetDigitalInput(self, MoveRight, g_names.right, "Menu right",
        pressed(XINPUT_GAMEPAD_DPAD_RIGHT) ||
        StickDirection(leftX, true, MoveRight), kKeyboardControllerId);
    SetDigitalInput(self, FaceA, g_names.spaceBar, "Menu accept",
        pressed(XINPUT_GAMEPAD_A), kKeyboardControllerId);
    SetDigitalInput(self, FaceB, g_names.escape, "Menu back",
        pressed(XINPUT_GAMEPAD_B), kKeyboardControllerId);
    SetDigitalInput(self, StartButton, g_names.enter, "Menu enter",
        pressed(XINPUT_GAMEPAD_START), kKeyboardControllerId);
}

void ProcessXInputState(void* self, const XINPUT_STATE& state) noexcept {
    const XInputTranslationState current = ReadXInputTranslationState();
    if (current != g_translationState) {
        ReleaseAllXInput(self);
        g_translationState = current;
        Log("XInput translation state changed to %s",
            current == XInputTranslationState::Menu ? "menu" :
            current == XInputTranslationState::Gameplay ? "gameplay" :
            "inactive");
    }

    if (current == XInputTranslationState::Menu) {
        ProcessMenuXInputState(self, state);
    } else if (current == XInputTranslationState::Gameplay) {
        ProcessGameplayXInputState(self, state);
    }
}

void PollXInput(void* self) noexcept {
    if (!g_xinputGetState || !g_inputKey || !g_inputAxis) return;

    const DWORD now = GetTickCount();
    if (now - g_lastPollTick < g_config.xinputPollIntervalMs) return;
    g_lastPollTick = now;

    if (InterlockedExchange(&g_polling, 1) != 0) return;
    struct PollGuard {
        ~PollGuard() { InterlockedExchange(&g_polling, 0); }
    } guard;

    // HWND ownWindow = FindOwnGameWindow();
    // DWORD foregroundProcessId = 0;
    // GetWindowThreadProcessId(GetForegroundWindow(), &foregroundProcessId);
    // if (!ownWindow || foregroundProcessId != GetCurrentProcessId()) {
    //     if (g_xinputWasActive) {
    //         ReleaseAllXInput(self);
    //         g_xinputWasActive = false;
    //         Log("XInput suspended for background game instance");
    //     }
    //     return;
    // }
    // g_xinputWasActive = true;

    XINPUT_STATE state{};
    if (g_xinputUserIndex >= XUSER_MAX_COUNT) {
        if (now - g_lastControllerScanTick <
            g_config.xinputRescanIntervalMs) return;
        g_lastControllerScanTick = now;

        for (DWORD index = 0; index < XUSER_MAX_COUNT; ++index) {
            if (g_xinputGetState(index, &state) == ERROR_SUCCESS) {
                g_xinputUserIndex = index;
                if (!ResolveInputNames()) {
                    g_xinputUserIndex = XUSER_MAX_COUNT;
                    return;
                }
                Log("XInput controller %lu connected", index);
                ProcessXInputState(self, state);
                return;
            }
        }
        return;
    }

    if (g_xinputGetState(g_xinputUserIndex, &state) != ERROR_SUCCESS) {
        Log("XInput controller %lu disconnected", g_xinputUserIndex);
        ReleaseAllXInput(self);
        g_xinputUserIndex = XUSER_MAX_COUNT;
        g_lastControllerScanTick = now;
        return;
    }

    ProcessXInputState(self, state);
}

int __fastcall HookInputKey(void* self, void*, int controllerId,
                            int keyIndex, int keyNumber,
                            int event, float amount) {
    InterlockedExchangePointer(&g_inputProcessor, self);
    PollXInput(self);
    return g_inputKey(self, controllerId, keyIndex, keyNumber, event, amount);
}

int __fastcall HookInputAxis(void* self, void*, int controllerId,
                             int keyIndex, int keyNumber,
                             float value, float scale) {
    InterlockedExchangePointer(&g_inputProcessor, self);
    PollXInput(self);
    return g_inputAxis(self, controllerId, keyIndex, keyNumber, value, scale);
}

bool HasReadablePendingEventName(void* pendingEvent) noexcept {
    __try {
        auto* nameObject = *reinterpret_cast<std::uint8_t**>(
            static_cast<std::uint8_t*>(pendingEvent) +
            kPendingEventNameOffset);
        if (!nameObject) return true;

        const char* text = reinterpret_cast<const char*>(
            nameObject + kEventNameTextOffset);
        for (std::size_t i = 0; i <= kMaximumEventNameLength; ++i) {
            if (text[i] == '\0') return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return false;
}

char __fastcall HookUiEventDispatch(void* self, void*, void* event,
                                    int controllerId, char forced) {
    if (reinterpret_cast<std::uintptr_t>(event) == kPendingMatchEvent) {
        auto** pendingSlot = reinterpret_cast<void**>(
            static_cast<std::uint8_t*>(self) + kPendingEventOffset);
        void* pendingEvent = *pendingSlot;
        if (pendingEvent && !HasReadablePendingEventName(pendingEvent)) {
            // The retail code clears this slot after comparing the event name.
            // Refocus-by-click can leave its nested name object freed (0x13
            // debug fill), so clear the stale event before the CRT sees it.
            *pendingSlot = nullptr;
            Log("Discarded stale pending UI event during window refocus");
        }
    }
    return g_uiEventDispatch(self, event, controllerId, forced);
}

void* FindPageField(void* page, unsigned fieldId) noexcept {
    if (!page) return nullptr;

    __try {
        auto* pageWords = static_cast<std::uintptr_t*>(page);
        auto* fields = reinterpret_cast<std::uintptr_t*>(pageWords[7]);
        if (!fields) return nullptr;

        auto* sentinel = reinterpret_cast<std::uintptr_t*>(fields[1]);
        if (!sentinel) return nullptr;

        auto* node = reinterpret_cast<std::uintptr_t*>(sentinel[0]);
        // A corrupt list must not turn login-screen construction into a hang.
        for (std::size_t visited = 0;
             node && node != sentinel && visited < 256; ++visited) {
            auto* field = reinterpret_cast<std::uint8_t*>(node[2]);
            if (field &&
                *reinterpret_cast<unsigned*>(
                    field + kUiElementIdOffset) == fieldId) {
                return field;
            }
            node = reinterpret_cast<std::uintptr_t*>(node[0]);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
    return nullptr;
}

bool SetFieldValue(void* field, const wchar_t* value) noexcept {
    if (!field) return false;

    // Quazal::String is a single owning pointer in this build. Construct a
    // temporary using the game's allocator, assign it to UIStringField::value,
    // then let the matching game destructor release the temporary.
    std::uintptr_t temporary = 0;
    g_quazalStringFromWide(&temporary, value);
    g_quazalStringAssign(static_cast<std::uint8_t*>(field) +
                             kUiStringFieldValueOffset,
                         &temporary);
    g_quazalStringDestroy(&temporary);
    return true;
}

bool SetLoginField(void* page, unsigned fieldId,
                   const wchar_t* value) noexcept {
    return SetFieldValue(FindPageField(page, fieldId), value);
}

void* ApplyCredentialToClone(void* field) noexcept {
    if (!field) return field;
    const unsigned fieldId = *reinterpret_cast<unsigned*>(
        static_cast<std::uint8_t*>(field) + kUiElementIdOffset);
    if (fieldId == kLoginNameFieldId) {
        SetFieldValue(field, g_config.loginName);
    } else if (fieldId == kLoginPasswordFieldId) {
        SetFieldValue(field, g_config.loginPassword);
    }
    return field;
}

void* __fastcall HookUiStringFieldClone(void* self, void*) {
    return ApplyCredentialToClone(g_uiStringFieldClone(self));
}

void* __fastcall HookUiPasswordFieldClone(void* self, void*) {
    return ApplyCredentialToClone(g_uiPasswordFieldClone(self));
}

void* __fastcall HookUiPageAddField(void* self, void*, unsigned fieldId) {
    void* result = g_uiPageAddField(self, fieldId);
    // AddField has completed the prototype clone and list insertion here, but
    // the login page builder has not yet returned to the UI synchronization
    // layer. Populate credential fields at this point instead of afterward.
    if (fieldId == kLoginNameFieldId) {
        SetLoginField(self, fieldId, g_config.loginName);
    } else if (fieldId == kLoginPasswordFieldId) {
        SetLoginField(self, fieldId, g_config.loginPassword);
    }
    return result;
}

DWORD WINAPI TypeLoginCredentials(void*) noexcept {
    Sleep(g_config.loginAutofillDelayMs);

    {
        const auto postKey = [](WORD virtualKey, bool down) {
            return PostKeyboardInput(virtualKey, down);
        };
        const auto postText = [&](const wchar_t* text) {
            bool success = true;
            for (; *text; ++text) {
                const SHORT mapping = VkKeyScanW(*text);
                if (mapping == -1) {
                    success = false;
                    continue;
                }
                const BYTE virtualKey = LOBYTE(mapping);
                const BYTE modifiers = HIBYTE(mapping);
                if (modifiers & 1) success &= postKey(VK_SHIFT, true);
                if (modifiers & 2) success &= postKey(VK_CONTROL, true);
                if (modifiers & 4) success &= postKey(VK_MENU, true);
                success &= postKey(virtualKey, true);
                Sleep(50);
                success &= postKey(virtualKey, false);
                if (modifiers & 4) success &= postKey(VK_MENU, false);
                if (modifiers & 2) success &= postKey(VK_CONTROL, false);
                if (modifiers & 1) success &= postKey(VK_SHIFT, false);
                Sleep(30);
            }
            return success;
        };

        const bool nameSent = postText(g_config.loginName);
        Sleep(75);
        void* inputProcessor = nullptr;
        for (int attempt = 0; attempt < 100 && !inputProcessor; ++attempt) {
            inputProcessor = InterlockedCompareExchangePointer(
                &g_inputProcessor, nullptr, nullptr);
            if (!inputProcessor) Sleep(10);
        }
        const bool enterDispatched = inputProcessor && g_inputKey &&
                                     g_namesInitialized;
        if (enterDispatched) {
            g_inputKey(inputProcessor, kKeyboardControllerId,
                       g_names.enter.index, g_names.enter.number, 0, 1.0f);
            Sleep(100);
            g_inputKey(inputProcessor, kKeyboardControllerId,
                       g_names.enter.index, g_names.enter.number, 1, 0.0f);
        }
        Sleep(100);
        const bool passwordSent = postText(g_config.loginPassword);
        if (enterDispatched) {
            g_inputKey(inputProcessor, kKeyboardControllerId,
                       g_names.enter.index, g_names.enter.number, 0, 1.0f);
            Sleep(100);
            g_inputKey(inputProcessor, kKeyboardControllerId,
                       g_names.enter.index, g_names.enter.number, 1, 0.0f);
        }
        Log("Login autofill: name=%d InputKeyEnter=%d password=%d",
            nameSent ? 1 : 0, enterDispatched ? 1 : 0,
            passwordSent ? 1 : 0);
        InterlockedExchange(&g_loginTyping, 0);
        return 0;
    }

}

void ScheduleLoginCredentialTyping() noexcept {
    if (InterlockedCompareExchange(&g_loginTyping, 1, 0) != 0) return;
    HANDLE thread = CreateThread(nullptr, 0, TypeLoginCredentials,
                                 nullptr, 0, nullptr);
    if (thread) {
        CloseHandle(thread);
    } else {
        InterlockedExchange(&g_loginTyping, 0);
        Log("Failed to start login credential typing thread: error %lu",
            GetLastError());
    }
}

int __fastcall HookLoginStateBuildPage(void* self, void*) {
    const int result = g_loginStateBuildPage(self);
    ScheduleLoginCredentialTyping();
    return result;
}

bool InstallMenuInputStateHooks() noexcept {
    void* enter = g_image + kMenuEnterStateRva;
    void* exit = g_image + kMenuExitStateRva;
    const std::uint8_t expectedEnter[] =
        {0x83, 0x86, 0x14, 0x01, 0x00, 0x00, 0x01};
    const std::uint8_t expectedExit[] =
        {0x89, 0x81, 0x14, 0x01, 0x00, 0x00};
    if (std::memcmp(enter, expectedEnter, sizeof(expectedEnter)) != 0 ||
        std::memcmp(exit, expectedExit, sizeof(expectedExit)) != 0) {
        Log("Menu input-state hooks skipped: executable bytes do not match");
        return false;
    }

    g_menuEnterStateReturn = static_cast<std::uint8_t*>(enter) +
                             kMenuEnterStatePatchSize;
    g_menuExitStateReturn = static_cast<std::uint8_t*>(exit) +
                            kMenuExitStatePatchSize;
    if (!WriteRelativeJump(enter, reinterpret_cast<void*>(&HookMenuEnterState),
                           kMenuEnterStatePatchSize) ||
        !WriteRelativeJump(exit, reinterpret_cast<void*>(&HookMenuExitState),
                           kMenuExitStatePatchSize)) {
        Log("Failed to install menu input-state hooks");
        return false;
    }
    Log("Menu input-state hooks installed at %p and %p", enter, exit);
    return true;
}

DWORD WINAPI Initialize(void*) noexcept {
    g_image = reinterpret_cast<std::uint8_t*>(GetModuleHandleW(nullptr));
    if (!g_image) {
        Log("Failed to find the executable module");
        return 0;
    }

    LoadConfiguration();

    void* inputKey = g_image + kInputKeyRva;
    void* inputAxis = g_image + kInputAxisRva;
    void* uiEventDispatch = g_image + kUiEventDispatchRva;
    void* loginStateBuildPage = g_image + kLoginStateBuildPageRva;
    g_makeFName = reinterpret_cast<MakeFNameFn>(g_image + kMakeFNameRva);
    g_uiFlowGetCurrentPage = reinterpret_cast<UiFlowGetCurrentPageFn>(
        g_image + kUiFlowGetCurrentPageRva);
    g_quazalStringFromWide = reinterpret_cast<QuazalStringFromWideFn>(
        g_image + kQuazalStringFromWideRva);
    g_quazalStringAssign = reinterpret_cast<QuazalStringAssignFn>(
        g_image + kQuazalStringAssignRva);
    g_quazalStringDestroy = reinterpret_cast<QuazalStringDestroyFn>(
        g_image + kQuazalStringDestroyRva);
    Log("Installing hooks: image=%p InputKey=%p InputAxis=%p UIEvent=%p",
        g_image, inputKey, inputAxis, uiEventDispatch);

    if (g_config.xinputSupport) LoadXInput();
    if (g_config.xinputSupport) InstallMenuInputStateHooks();

    // Verify the exact retail-build prologues before writing executable memory.
    const std::uint8_t expectedKey[] = {0x53, 0x8B, 0x5C, 0x24, 0x14};
    const std::uint8_t expectedAxis[] = {0x56, 0x8B, 0xB1, 0xE4, 0x00, 0x00, 0x00};
    const std::uint8_t expectedUiEvent[] = {0x55, 0x8B, 0x6C, 0x24, 0x08};
    const std::uint8_t expectedLoginState[] =
        {0x53, 0x56, 0x57, 0x8B, 0xF9};

    if (!g_config.editableCoalescedIni) {
        Log("Editable Coalesced.ini disabled by configuration");
    } else if (InstallEditableCoalescedHookEarly()) {
        Log("Coalesced.ini SHA validation bypass installed before startup");
    } else {
        const LONG state =
            InterlockedCompareExchange(&g_editableCoalescedHookState, 0, 0);
        Log("Editable Coalesced.ini hook failed (state %ld)", state);
    }

    if (!g_config.loginAutofill) {
        Log("Login credential autofill disabled by configuration");
    } else if (std::memcmp(loginStateBuildPage, expectedLoginState,
                           sizeof(expectedLoginState)) == 0) {
        g_loginStateBuildPage = InstallHook<LoginStateBuildPageFn>(
            loginStateBuildPage,
            reinterpret_cast<void*>(&HookLoginStateBuildPage),
            kLoginStateBuildPagePatchSize);
        if (g_loginStateBuildPage) {
            Log("Login credential autofill hook installed");
        } else {
            Log("Failed to hook login screen builder");
        }
    } else {
        Log("Login autofill skipped: executable bytes do not match");
    }

    if (!g_config.uiEventBugFix) {
        Log("Window-refocus UI event guard disabled by configuration");
    } else if (std::memcmp(uiEventDispatch, expectedUiEvent,
                           sizeof(expectedUiEvent)) == 0) {
        g_uiEventDispatch = InstallHook<UiEventDispatchFn>(
            uiEventDispatch, reinterpret_cast<void*>(&HookUiEventDispatch),
            kUiEventDispatchPatchSize);
        if (g_uiEventDispatch) {
            Log("Window-refocus UI event guard installed");
        } else {
            Log("Failed to hook UI event dispatcher");
        }
    } else {
        Log("UI event guard skipped: executable bytes do not match");
    }

    if (g_config.multiplayerAimAssist != 0) {
        InstallMultiplayerAimAssistFix();
    } else {
        Log("Multiplayer aim assist override disabled by configuration");
    }

    if (g_config.multiplayerFpsCap != 35) {
        InstallMultiplayerFpsCapFix();
    } else {
        Log("Using the original 35 FPS multiplayer cap");
    }

    if (!g_config.xinputSupport) {
        Log("XInput support disabled by configuration");
        if (!g_config.loginAutofill) return 0;
        Log("Installing input hooks for login autofill only");
    }

    if (std::memcmp(inputKey, expectedKey, sizeof(expectedKey)) != 0 ||
        std::memcmp(inputAxis, expectedAxis, sizeof(expectedAxis)) != 0) {
        Log("Input hooks skipped: executable bytes do not match Retail-Stranglehold.exe");
        return 0;
    }

    g_inputKey = InstallHook<InputKeyFn>(inputKey,
        reinterpret_cast<void*>(&HookInputKey), kInputKeyPatchSize);
    if (!g_inputKey) {
        Log("Failed to hook InputKey");
        return 0;
    }

    g_inputAxis = InstallHook<InputAxisFn>(inputAxis,
        reinterpret_cast<void*>(&HookInputAxis), kInputAxisPatchSize);
    if (!g_inputAxis) {
        Log("Failed to hook InputAxis (InputKey remains hooked)");
        return 0;
    }

    // Login autofill also uses the Enter FName, so resolve input names before
    // a controller connects rather than deferring this until the first poll.
    if (!ResolveInputNames()) {
        Log("Input hooks installed, but PC input names could not be resolved");
        return 0;
    }

    Log(g_config.xinputSupport
        ? "Input hooks installed; XInput-to-PC translation enabled"
        : "Input hooks installed for login autofill");
    return 0;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = module;
        DisableThreadLibraryCalls(module);
        InitializeCriticalSection(&g_logLock);

        if (BuildLogPath()) {
            g_log = CreateFileW(g_logPath, FILE_APPEND_DATA,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
        Log("WooPatch entered DLL_PROCESS_ATTACH");

        // Install the startup-critical config hook synchronously. Everything
        // else remains on the worker thread to avoid loader-lock work.
        g_image = reinterpret_cast<std::uint8_t*>(GetModuleHandleW(nullptr));
        if (BuildIniPath()) {
            g_config.editableCoalescedIni =
                GetPrivateProfileIntW(L"Fixes", L"EditableCoalescedIni", 0,
                                      g_iniPath) != 0;
            Log("Early config: EditableCoalescedIni=%d",
                g_config.editableCoalescedIni ? 1 : 0);
            if (g_config.editableCoalescedIni) {
                const bool processed = ProcessEditableCoalesced();
                Log("Editable Coalesced extract/repack completed=%d",
                    processed ? 1 : 0);
                const bool installed = InstallEditableCoalescedHookEarly();
                Log("Early Coalesced.ini hook installed=%d state=%ld",
                    installed ? 1 : 0,
                    InterlockedCompareExchange(
                        &g_editableCoalescedHookState, 0, 0));
            }
        } else {
            Log("Could not resolve early WooPatch.ini path");
        }

        HANDLE thread = CreateThread(nullptr, 0, Initialize, nullptr, 0, nullptr);
        if (thread) CloseHandle(thread);
    }
    return TRUE;
}
