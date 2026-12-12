#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <dwmapi.h>
#include <gdiplus.h>
#include <filesystem>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <algorithm>
#include <array>
#include <cmath>
#include <sstream>
#include <atomic>
#include <memory>
#include <iterator>
#include <utility>
#include <cwchar>
#include <cwctype>

#include <uxtheme.h>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(lib, "msimg32.lib")

using namespace Gdiplus;
namespace fs = std::filesystem;

namespace {
constexpr UINT WM_APP_BACKEND_LOG = WM_APP + 1;
constexpr UINT WM_APP_BACKEND_DONE = WM_APP + 2;
constexpr int TAB_PROTECT = 0;
constexpr int TAB_ENGINE = 1;
constexpr int TAB_SETTINGS = 2;
constexpr int TASKBAR_WIDTH = 660;
constexpr int TASKBAR_HEIGHT = 82;
constexpr int WCA_ACCENT_POLICY = 19;
constexpr int ACCENT_ENABLE_ACRYLICBLURBEHIND = 4;

struct AccentPolicy {
    int state;
    int flags;
    DWORD gradientColor;
    int animationId;
};

struct WindowCompositionAttributeData {
    int attribute;
    void* data;
    size_t size;
};

using SetWindowCompositionAttributeFn = BOOL(WINAPI*)(HWND, WindowCompositionAttributeData*);

const Color kPage(255, 245, 245, 247);
const Color kSidebar(255, 239, 239, 242);
const Color kRaised(255, 242, 242, 247);
const Color kInk(255, 29, 29, 31);
const Color kSecondary(255, 72, 72, 74);
const Color kMuted(255, 110, 110, 115);
const Color kBlue(255, 0, 102, 204);
const Color kGreen(255, 36, 138, 61);
const Color kCard(255, 255, 255, 255);
const Color kStroke(255, 222, 222, 226);

struct AppState {
    HWND window = nullptr;
    int tab = TAB_PROTECT;
    bool welcome = true;
    bool busy = false;
    bool mouseTracked = false;
    int hovered = -1;
    ULONGLONG launchedAt = GetTickCount64();
    fs::path input;
    fs::path output;
    fs::path mapping;
    std::wstring status = L"Drop a JAR here or browse for one.";
    std::wstring log = L"No JAR selected.";
    std::wstring mapDirectory;
};

struct PaintBuffer {
    HDC dc = nullptr;
    HBITMAP bitmap = nullptr;
    HGDIOBJ previousBitmap = nullptr;
    int width = 0;
    int height = 0;
};

struct MsdfIcon {
    int width = 0;
    int height = 0;
    std::vector<std::array<BYTE, 3>> pixels;
    int sourceWidth = 0;
    int sourceHeight = 0;
    std::vector<BYTE> sourceMask;
};

AppState g;
PaintBuffer gPaintBuffer;
ULONG_PTR gdiToken = 0;
std::unique_ptr<PrivateFontCollection> gPrivateFonts;
std::array<MsdfIcon, 6> gTaskbarIcons;
HWND gTaskbar = nullptr;
int gTaskbarHovered = -1;
bool gTaskbarMouseTracked = false;

struct TaskbarSurface {
    HDC dc = nullptr;
    HBITMAP bitmap = nullptr;
    HGDIOBJ previous = nullptr;
    void* bits = nullptr;
    int width = 0;
    int height = 0;
    int stride = 0;
};

TaskbarSurface gTaskbarSurface;
// Distance encoded across this many texels of the 256px icon field.
constexpr float kMsdfRangeTexels = 12.0f;

void RefreshTaskbar();
void PositionTaskbar();
void ChooseInput(HWND hwnd);

void ReleasePaintBuffer() {
    if (gPaintBuffer.dc && gPaintBuffer.previousBitmap) {
        SelectObject(gPaintBuffer.dc, gPaintBuffer.previousBitmap);
    }
    if (gPaintBuffer.bitmap) DeleteObject(gPaintBuffer.bitmap);
    if (gPaintBuffer.dc) DeleteDC(gPaintBuffer.dc);
    gPaintBuffer = {};
}

HDC EnsurePaintBuffer(HDC target, int width, int height) {
    if (width <= 0 || height <= 0) return target;
    if (gPaintBuffer.dc && gPaintBuffer.width == width && gPaintBuffer.height == height) return gPaintBuffer.dc;
    ReleasePaintBuffer();
    HDC memory = CreateCompatibleDC(target);
    HBITMAP bitmap = CreateCompatibleBitmap(target, width, height);
    if (!memory || !bitmap) {
        if (bitmap) DeleteObject(bitmap);
        if (memory) DeleteDC(memory);
        return target;
    }
    gPaintBuffer.dc = memory;
    gPaintBuffer.bitmap = bitmap;
    gPaintBuffer.previousBitmap = SelectObject(memory, bitmap);
    gPaintBuffer.width = width;
    gPaintBuffer.height = height;
    return memory;
}

RectF R(float x, float y, float w, float h) { return RectF(x, y, w, h); }

void FillRound(Graphics& graphics, const RectF& rect, const Color& color, float radius = 16.0f) {
    GraphicsPath path;
    const float diameter = radius * 2.0f;
    path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter, 0.0f, 90.0f);
    path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
    path.CloseFigure();
    SolidBrush brush(color);
    graphics.FillPath(&brush, &path);
}

void StrokeRound(Graphics& graphics, const RectF& rect, const Color& color, float radius = 16.0f, float width = 1.0f) {
    GraphicsPath path;
    const float diameter = radius * 2.0f;
    path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter, 0.0f, 90.0f);
    path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
    path.CloseFigure();
    Pen pen(color, width);
    graphics.DrawPath(&pen, &path);
}

void Text(Graphics& graphics, const std::wstring& value, const RectF& rect, float size,
          Color color = kInk, bool bold = false, StringAlignment align = StringAlignmentNear,
          const wchar_t* familyName = L"Jost*") {
    const wchar_t* selectedFamily = bold && wcscmp(familyName, L"Jost*") == 0 ? L"Jost* Medium" : familyName;
    FontFamily privateFamily(selectedFamily, gPrivateFonts.get());
    FontFamily fallbackFamily(L"Segoe UI");
    FontFamily* family = privateFamily.GetLastStatus() == Ok ? &privateFamily : &fallbackFamily;
    const float readableSize = size <= 14.0f ? size * 1.14f : size;
    Font font(family, readableSize, FontStyleRegular, UnitPixel);
    StringFormat format;
    format.SetAlignment(align);
    format.SetLineAlignment(StringAlignmentCenter);
    format.SetTrimming(StringTrimmingEllipsisCharacter);
    SolidBrush brush(color);
    graphics.DrawString(value.c_str(), static_cast<INT>(value.size()), &font, rect, &format, &brush);
}

void Line(Graphics& graphics, float x1, float y1, float x2, float y2, Color color, float width = 1.0f) {
    Pen pen(color, width);
    graphics.DrawLine(&pen, x1, y1, x2, y2);
}

void Circle(Graphics& graphics, float x, float y, float diameter, Color color) {
    SolidBrush brush(color);
    graphics.FillEllipse(&brush, x, y, diameter, diameter);
}

std::wstring BaseName(const fs::path& path) {
    return path.empty() ? L"No file selected" : path.filename().wstring();
}

std::wstring TruncatePath(const fs::path& path, size_t limit = 64) {
    if (path.empty()) return L"Choose a JAR to set this path";
    std::wstring value = path.wstring();
    if (value.size() > limit) value = L"…" + value.substr(value.size() - limit + 1);
    return value;
}

fs::path AppDirectory() {
    std::wstring buffer(32768, L'\0');
    DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) return {};
    buffer.resize(length);
    return fs::path(buffer).parent_path();
}

void LoadPrivateFonts() {
    const fs::path appDir = AppDirectory();
    if (appDir.empty()) return;
    gPrivateFonts = std::make_unique<PrivateFontCollection>();
    const fs::path fontDir = appDir / L"fonts";
    for (const wchar_t* filename : {L"grass-flower.otf", L"jost-book.ttf", L"jost-medium.ttf", L"inter-light.ttf"}) {
        const fs::path file = fontDir / filename;
        if (fs::is_regular_file(file)) gPrivateFonts->AddFontFile(file.c_str());
    }
}

void LoadTaskbarIcons() {
    static constexpr std::array<const wchar_t*, 6> filenames = {
        L"protect.png", L"details.png", L"settings.png", L"choose-jar.png", L"output.png", L"map.png"
    };
    // Source PNGs stay beside the app. The toolbar samples the smooth MSDF
    // made from these same icons, so the 24px raster is not drawn directly.
    static constexpr std::array<const wchar_t*, 6> sourceFilenames = {
        L"security-safe.png", L"more-square.png", L"setting-2.png",
        L"info-circle.png", L"folder-open.png", L"location.png"
    };
    const fs::path appDir = AppDirectory();
    if (appDir.empty()) return;
    const fs::path iconDir = appDir / L"icons" / L"msdf";
    const fs::path sourceDir = appDir / L"icons" / L"source";
    for (size_t i = 0; i < filenames.size(); ++i) {
        const fs::path file = iconDir / filenames[i];
        if (fs::is_regular_file(file)) {
            Bitmap source(file.c_str());
            if (source.GetLastStatus() == Ok) {
                const int width = static_cast<int>(source.GetWidth());
                const int height = static_cast<int>(source.GetHeight());
                if (width > 0 && height > 0) {
                    Rect bounds(0, 0, width, height);
                    BitmapData data{};
                    if (source.LockBits(&bounds, ImageLockModeRead, PixelFormat32bppARGB, &data) == Ok) {
                        MsdfIcon& icon = gTaskbarIcons[i];
                        icon.width = width;
                        icon.height = height;
                        icon.pixels.resize(static_cast<size_t>(width) * height);
                        for (int y = 0; y < height; ++y) {
                            const BYTE* row = static_cast<const BYTE*>(data.Scan0) + y * data.Stride;
                            for (int x = 0; x < width; ++x) {
                                const BYTE* pixel = row + x * 4;
                                icon.pixels[static_cast<size_t>(y) * width + x] = {pixel[2], pixel[1], pixel[0]};
                            }
                        }
                        source.UnlockBits(&data);
                    }
                }
            }
        }

        const fs::path maskFile = sourceDir / sourceFilenames[i];
        if (!fs::is_regular_file(maskFile)) continue;
        Bitmap mask(maskFile.c_str());
        if (mask.GetLastStatus() != Ok) continue;
        const int width = static_cast<int>(mask.GetWidth());
        const int height = static_cast<int>(mask.GetHeight());
        if (width <= 0 || height <= 0) continue;
        Rect bounds(0, 0, width, height);
        BitmapData data{};
        if (mask.LockBits(&bounds, ImageLockModeRead, PixelFormat32bppARGB, &data) != Ok) continue;
        MsdfIcon& icon = gTaskbarIcons[i];
        icon.sourceWidth = width;
        icon.sourceHeight = height;
        icon.sourceMask.resize(static_cast<size_t>(width) * height);
        for (int y = 0; y < height; ++y) {
            const BYTE* row = static_cast<const BYTE*>(data.Scan0) + y * data.Stride;
            for (int x = 0; x < width; ++x) {
                const BYTE* pixel = row + x * 4;
                icon.sourceMask[static_cast<size_t>(y) * width + x] = pixel[3];
            }
        }
        mask.UnlockBits(&data);
    }
}

std::wstring QuoteArg(const std::wstring& arg) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++slashes;
        } else if (ch == L'\"') {
            result.append(slashes * 2 + 1, L'\\');
            result.push_back(ch);
            slashes = 0;
        } else {
            result.append(slashes, L'\\');
            slashes = 0;
            result.push_back(ch);
        }
    }
    result.append(slashes * 2, L'\\');
    result.push_back(L'\"');
    return result;
}

bool ReadEnvironmentVariable(const wchar_t* name, std::wstring& value) {
    std::wstring buffer(32768, L'\0');
    const DWORD length = GetEnvironmentVariableW(name, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) return false;
    buffer.resize(length);
    value = std::move(buffer);
    return true;
}

bool FindJavaExecutable(std::wstring& javaPath) {
    const auto findInDirectory = [&javaPath](const std::wstring& directory) {
        if (directory.empty()) return false;
        fs::path candidate(directory);
        if (!candidate.is_absolute()) return false;
        candidate /= L"java.exe";
        std::error_code error;
        if (!fs::is_regular_file(candidate, error) || error) return false;
        javaPath = candidate.lexically_normal().wstring();
        return true;
    };

    std::wstring javaHome;
    if (ReadEnvironmentVariable(L"JAVA_HOME", javaHome) && findInDirectory(javaHome)) return true;

    std::wstring pathValue;
    if (!ReadEnvironmentVariable(L"PATH", pathValue)) return false;
    size_t start = 0;
    while (start <= pathValue.size()) {
        const size_t end = pathValue.find(L';', start);
        std::wstring directory = pathValue.substr(start,
            end == std::wstring::npos ? std::wstring::npos : end - start);
        if (directory.size() >= 2 && directory.front() == L'"' && directory.back() == L'"') {
            directory = directory.substr(1, directory.size() - 2);
        }
        // Empty PATH components mean the current directory on Windows. Skip
        // them so a java.exe beside the launcher cannot shadow the intended JRE.
        if (findInDirectory(directory)) return true;
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return false;
}

std::wstring Timestamp() {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    wchar_t value[40]{};
    swprintf_s(value, L"%04u%02u%02u-%02u%02u%02u", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    return value;
}

bool BrowseJar(HWND owner, fs::path& selected) {
    IFileOpenDialog* dialog = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
    if (FAILED(hr)) return false;
    COMDLG_FILTERSPEC filters[] = {{L"Java archive (*.jar)", L"*.jar"}};
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM);
    dialog->SetFileTypes(1, filters);
    dialog->SetTitle(L"Choose a Minecraft JAR");
    hr = dialog->Show(owner);
    if (SUCCEEDED(hr)) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dialog->GetResult(&item))) {
            PWSTR name = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &name))) {
                selected = name;
                CoTaskMemFree(name);
            }
            item->Release();
        }
    }
    dialog->Release();
    return !selected.empty();
}

bool BrowseSave(HWND owner, const std::wstring& title, const std::wstring& defaultName, fs::path& selected) {
    IFileSaveDialog* dialog = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
    if (FAILED(hr)) return false;
    COMDLG_FILTERSPEC filters[] = {{L"Java archive (*.jar)", L"*.jar"}};
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dialog->SetFileTypes(1, filters);
    dialog->SetDefaultExtension(L"jar");
    dialog->SetFileName(defaultName.c_str());
    dialog->SetTitle(title.c_str());
    hr = dialog->Show(owner);
    if (SUCCEEDED(hr)) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dialog->GetResult(&item))) {
            PWSTR name = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &name))) {
                selected = name;
                CoTaskMemFree(name);
            }
            item->Release();
        }
    }
    dialog->Release();
    return !selected.empty();
}

bool BrowseFolder(HWND owner, fs::path& selected) {
    IFileOpenDialog* dialog = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
    if (FAILED(hr)) return false;
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dialog->SetTitle(L"Choose a folder for the name map");
    hr = dialog->Show(owner);
    if (SUCCEEDED(hr)) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dialog->GetResult(&item))) {
            PWSTR name = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &name))) {
                selected = name;
                CoTaskMemFree(name);
            }
            item->Release();
        }
    }
    dialog->Release();
    return !selected.empty();
}

void SetInputPath(const fs::path& path) {
    if (path.empty() || !fs::is_regular_file(path) || CompareStringOrdinal(path.extension().c_str(), -1, L".jar", -1, TRUE) != CSTR_EQUAL) {
        g.status = L"Select an existing .jar file.";
        return;
    }
    g.input = fs::absolute(path);
    fs::path stem = g.input;
    stem.replace_extension();
    g.output = stem.parent_path() / (stem.filename().wstring() + L"-protected.jar");
    wchar_t profile[32768]{};
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", profile, static_cast<DWORD>(std::size(profile)));
    fs::path mapDir = n > 0 ? fs::path(profile) / L".minecraft-protect" / L"maps" : fs::temp_directory_path() / L"minecraft-protect" / L"maps";
    g.mapping = mapDir / (stem.filename().wstring() + L"-" + Timestamp() + L".map");
    g.status = L"JAR added. Check the output and name map paths.";
    g.log = L"Ready: " + g.input.filename().wstring();
    RefreshTaskbar();
}

void PostText(HWND hwnd, UINT message, std::wstring* text) {
    if (!IsWindow(hwnd) || !PostMessageW(hwnd, message, 0, reinterpret_cast<LPARAM>(text))) delete text;
}

void RunEngine(HWND hwnd, fs::path input, fs::path output, fs::path mapping) {
    const fs::path appDir = AppDirectory();
    if (appDir.empty()) {
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not determine the application directory."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    const fs::path jar = appDir / L"MinecraftProtect.jar";
    const fs::path lib = appDir / L"lib";
    const std::vector<fs::path> libraries = {
        lib / L"asm-9.11.1.jar", lib / L"asm-tree-9.11.1.jar",
        lib / L"asm-commons-9.11.1.jar", lib / L"asm-analysis-9.11.1.jar"
    };
    if (!fs::is_regular_file(jar)) {
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Bundled MinecraftProtect.jar was not found next to the application."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    for (const auto& library : libraries) {
        if (!fs::is_regular_file(library)) {
            PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Missing dependency: " + library.filename().wstring()));
            PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
            return;
        }
    }
    std::wstring javaPath;
    if (!FindJavaExecutable(javaPath)) {
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Java 17 or later was not found. Install it and add java.exe to PATH."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    std::wstring classPath = jar.wstring();
    for (const auto& library : libraries) classPath += L";" + library.wstring();
    std::wstring command = QuoteArg(javaPath) + L" -Dfile.encoding=UTF-8 -cp " + QuoteArg(classPath) +
        L" ua.mcprotect.obfuscator.ProtectCli --input " + QuoteArg(input.wstring()) +
        L" --output " + QuoteArg(output.wstring()) + L" --map " + QuoteArg(mapping.wstring());

    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &security, 0)) {
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not open the obfuscator output stream."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    if (!SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(writePipe);
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not secure the Java process output pipe."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    HANDLE nullInput = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &security,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (nullInput == INVALID_HANDLE_VALUE) {
        CloseHandle(writePipe);
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not prepare input for the Java process."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    SIZE_T attributeListBytes = 0;
    if (InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeListBytes)
        || GetLastError() != ERROR_INSUFFICIENT_BUFFER || attributeListBytes == 0) {
        CloseHandle(nullInput);
        CloseHandle(writePipe);
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not configure Java process handle isolation."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    auto attributeList = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        HeapAlloc(GetProcessHeap(), 0, attributeListBytes));
    if (!attributeList) {
        CloseHandle(nullInput);
        CloseHandle(writePipe);
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not allocate Java process startup data."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    if (!InitializeProcThreadAttributeList(attributeList, 1, 0, &attributeListBytes)) {
        HeapFree(GetProcessHeap(), 0, attributeList);
        CloseHandle(nullInput);
        CloseHandle(writePipe);
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not initialize Java process handle isolation."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    const std::array<HANDLE, 2> inheritedHandles{writePipe, nullInput};
    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   const_cast<HANDLE*>(inheritedHandles.data()),
                                   inheritedHandles.size() * sizeof(HANDLE), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attributeList);
        HeapFree(GetProcessHeap(), 0, attributeList);
        CloseHandle(nullInput);
        CloseHandle(writePipe);
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not restrict Java process handles."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.hStdInput = nullInput;
    startup.StartupInfo.hStdOutput = writePipe;
    startup.StartupInfo.hStdError = writePipe;
    startup.lpAttributeList = attributeList;
    PROCESS_INFORMATION process{};
    std::vector<wchar_t> mutableCommand(command.begin(), command.end());
    mutableCommand.push_back(L'\0');
    BOOL created = CreateProcessW(javaPath.c_str(), mutableCommand.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                                  nullptr, appDir.c_str(), &startup.StartupInfo, &process);
    DeleteProcThreadAttributeList(attributeList);
    HeapFree(GetProcessHeap(), 0, attributeList);
    CloseHandle(nullInput);
    CloseHandle(writePipe);
    if (!created) {
        CloseHandle(readPipe);
        PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(L"Could not start the Java obfuscation engine."));
        PostMessageW(hwnd, WM_APP_BACKEND_DONE, 2, 0);
        return;
    }
    constexpr size_t kMaxEngineOutputBytes = 2u * 1024u * 1024u;
    std::string bytes;
    bool outputTruncated = false;
    char buffer[2048];
    DWORD read = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
        const size_t remaining = kMaxEngineOutputBytes - bytes.size();
        const size_t captured = std::min(static_cast<size_t>(read), remaining);
        if (captured > 0) bytes.append(buffer, captured);
        if (captured < read) outputTruncated = true;
    }
    CloseHandle(readPipe);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exitCode = 2;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    int chars = MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    std::wstring outputText;
    if (chars > 0) {
        outputText.resize(chars);
        MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()), outputText.data(), chars);
    } else {
        outputText = L"The engine finished without a text report.";
    }
    if (outputTruncated) {
        outputText += L"\n\n[Output truncated at 2 MiB.]";
    }
    PostText(hwnd, WM_APP_BACKEND_LOG, new std::wstring(std::move(outputText)));
    PostMessageW(hwnd, WM_APP_BACKEND_DONE, exitCode, 0);
}



void DrawBackdrop(Graphics& graphics, int width, int height) {
    SolidBrush base(kPage);
    graphics.FillRectangle(&base, 0, 0, width, height);
}

void DrawMsdfIcon(Graphics& graphics, int index, float centerX, float top, Color color, float iconSize);

void DrawWordmark(Graphics& graphics, float x = 24, float y = 24) {
    FillRound(graphics, R(x, y, 38, 38), kInk, 10);
    Text(graphics, L"MP", R(x, y, 38, 38), 12, Color(255, 255, 255, 255), true, StringAlignmentCenter);
    Text(graphics, L"Minecraft Protect", R(x + 50, y - 1, 174, 22), 15, kInk, true);
    Text(graphics, L"JAR protection", R(x + 50, y + 20, 174, 18), 11, kMuted);
}

bool TaskbarItemEnabled(int index) {
    if (index < 3) return true;
    if (index == 3) return !g.busy;
    if (index == 4) return !g.input.empty() && fs::is_directory(g.input.parent_path());
    if (index == 5) return !g.mapping.empty() && fs::is_regular_file(g.mapping);
    return false;
}

void DrawSmoothLabel(Graphics& graphics, const std::wstring& value, const RectF& rect, float size, Color color) {
    FontFamily family(L"Segoe UI");
    if (family.GetLastStatus() != Ok) return;
    StringFormat format;
    format.SetAlignment(StringAlignmentCenter);
    format.SetLineAlignment(StringAlignmentCenter);
    format.SetFormatFlags(StringFormatFlagsNoWrap);
    format.SetTrimming(StringTrimmingEllipsisCharacter);
    GraphicsPath path;
    path.AddString(value.c_str(), static_cast<INT>(value.size()), &family, FontStyleRegular, size, rect, &format);
    SolidBrush brush(color);
    graphics.FillPath(&brush, &path);
}

void DrawMsdfIcon(Graphics& graphics, int index, float centerX, float top, Color color, float iconSize) {
    if (index < 0 || index >= static_cast<int>(gTaskbarIcons.size())) return;
    const MsdfIcon& source = gTaskbarIcons[static_cast<size_t>(index)];
    if (source.width <= 0 || source.height <= 0 || source.pixels.empty()) return;

    const int size = std::max(16, static_cast<int>(std::lround(iconSize)));
    constexpr int supersample = 3;
    const int samples = size * supersample;
    Bitmap icon(size, size, PixelFormat32bppPARGB);
    Rect bounds(0, 0, size, size);
    BitmapData output{};
    if (icon.LockBits(&bounds, ImageLockModeWrite, PixelFormat32bppARGB, &output) != Ok) return;

    auto sampleChannel = [&](float x, float y, int channel) {
        x = std::clamp(x, 0.0f, static_cast<float>(source.width - 1));
        y = std::clamp(y, 0.0f, static_cast<float>(source.height - 1));
        const int x0 = static_cast<int>(std::floor(x));
        const int y0 = static_cast<int>(std::floor(y));
        const int x1 = std::min(x0 + 1, source.width - 1);
        const int y1 = std::min(y0 + 1, source.height - 1);
        const float tx = x - x0;
        const float ty = y - y0;
        const auto value = [&](int px, int py) {
            return static_cast<float>(source.pixels[static_cast<size_t>(py) * source.width + px][channel]);
        };
        const float upper = value(x0, y0) + (value(x1, y0) - value(x0, y0)) * tx;
        const float lower = value(x0, y1) + (value(x1, y1) - value(x0, y1)) * tx;
        return upper + (lower - upper) * ty;
    };
    std::vector<float> coverage(static_cast<size_t>(samples) * samples);
    for (int y = 0; y < samples; ++y) {
        for (int x = 0; x < samples; ++x) {
            const float sourceX = (x + 0.5f) * source.width / samples - 0.5f;
            const float sourceY = (y + 0.5f) * source.height / samples - 0.5f;
            std::array<float, 3> channels = {
                sampleChannel(sourceX, sourceY, 0),
                sampleChannel(sourceX, sourceY, 1),
                sampleChannel(sourceX, sourceY, 2)
            };
            std::sort(channels.begin(), channels.end());
            const float signedDistance = (channels[1] - 127.5f) * (kMsdfRangeTexels / 255.0f);
            const float screenDistance = signedDistance * static_cast<float>(samples) / static_cast<float>(source.width);
            coverage[static_cast<size_t>(y) * samples + x] = std::clamp(screenDistance + 0.5f, 0.0f, 1.0f);
        }
    }

    for (int y = 0; y < size; ++y) {
        BYTE* row = static_cast<BYTE*>(output.Scan0) + y * output.Stride;
        for (int x = 0; x < size; ++x) {
            float sum = 0.0f;
            for (int oy = 0; oy < supersample; ++oy) {
                const float* sampleRow = coverage.data() + (static_cast<size_t>(y) * supersample + oy) * samples;
                for (int ox = 0; ox < supersample; ++ox) sum += sampleRow[static_cast<size_t>(x) * supersample + ox];
            }
            const float covered = sum / static_cast<float>(supersample * supersample);
            const BYTE alpha = static_cast<BYTE>(std::lround(covered * color.GetA()));
            BYTE* pixel = row + x * 4;
            pixel[0] = static_cast<BYTE>(color.GetB() * alpha / 255);
            pixel[1] = static_cast<BYTE>(color.GetG() * alpha / 255);
            pixel[2] = static_cast<BYTE>(color.GetR() * alpha / 255);
            pixel[3] = alpha;
        }
    }
    icon.UnlockBits(&output);
    const GraphicsState previous = graphics.Save();
    graphics.SetInterpolationMode(InterpolationModeNearestNeighbor);
    graphics.SetCompositingMode(CompositingModeSourceOver);
    graphics.DrawImage(&icon, static_cast<INT>(std::lround(centerX - size / 2.0f)), static_cast<INT>(std::lround(top)), size, size);
    graphics.Restore(previous);
}

void DrawTaskbarIcon(Graphics& graphics, int index, float centerX, float top, Color color) {
    DrawMsdfIcon(graphics, index, centerX, top, color, 32.0f);
}

void DrawTaskbar(Graphics& graphics, int width, int height) {
    const wchar_t* labels[] = {L"Protect", L"Details", L"Settings", L"Choose JAR", L"Output", L"Map"};
    const float slotWidth = static_cast<float>(width) / 6.0f;
    for (int i = 0; i < 6; ++i) {
        const float x = slotWidth * i;
        const RectF item = R(x + 4, 4, slotWidth - 8, static_cast<float>(height - 8));
        const bool enabled = TaskbarItemEnabled(i);
        const bool selected = i < 3 && g.tab == i;
        if (selected) FillRound(graphics, item, Color(52, 58, 130, 192), 15);
        else if (gTaskbarHovered == i) FillRound(graphics, item, Color(16, 255, 255, 255), 15);

        Color iconColor = selected ? Color(255, 137, 193, 245) : Color(255, 218, 225, 233);
        Color labelColor = selected ? Color(255, 244, 247, 251) : Color(255, 204, 211, 220);
        if (!enabled) {
            iconColor = Color(145, 142, 151, 162);
            labelColor = Color(155, 159, 168, 178);
        }
        const float centerX = x + slotWidth * 0.5f;
        DrawTaskbarIcon(graphics, i, centerX, item.Y + 5, iconColor);
        DrawSmoothLabel(graphics, labels[i], R(item.X + 1, item.Y + 38, item.Width - 2, 24), 13.0f, labelColor);
    }
}

int TaskbarHitTest(int x, int y, int width, int height) {
    if (y < 4 || y > height - 4 || x < 0 || x >= width) return -1;
    const float slotWidth = static_cast<float>(width) / 6.0f;
    const int index = static_cast<int>(x / slotWidth);
    return index >= 0 && index < 6 && TaskbarItemEnabled(index) ? index : -1;
}

void RefreshTaskbar() {
    if (gTaskbar) InvalidateRect(gTaskbar, nullptr, FALSE);
}

void ReleaseTaskbarSurface() {
    if (gTaskbarSurface.dc && gTaskbarSurface.previous) SelectObject(gTaskbarSurface.dc, gTaskbarSurface.previous);
    if (gTaskbarSurface.bitmap) DeleteObject(gTaskbarSurface.bitmap);
    if (gTaskbarSurface.dc) DeleteDC(gTaskbarSurface.dc);
    gTaskbarSurface = {};
}

bool EnsureTaskbarSurface(int width, int height) {
    if (width <= 0 || height <= 0) return false;
    if (gTaskbarSurface.bits && gTaskbarSurface.width == width && gTaskbarSurface.height == height) return true;
    ReleaseTaskbarSurface();
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    void* bits = nullptr;
    HBITMAP bitmap = memory ? CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
    ReleaseDC(nullptr, screen);
    if (!memory || !bitmap || !bits) {
        if (bitmap) DeleteObject(bitmap);
        if (memory) DeleteDC(memory);
        return false;
    }
    gTaskbarSurface.dc = memory;
    gTaskbarSurface.bitmap = bitmap;
    gTaskbarSurface.previous = SelectObject(memory, bitmap);
    gTaskbarSurface.bits = bits;
    gTaskbarSurface.width = width;
    gTaskbarSurface.height = height;
    gTaskbarSurface.stride = width * 4;
    return true;
}

void EnableAcrylic(HWND window, DWORD tint) {
    // Fully extend the frame so the client stays transparent and the acrylic
    // blur, not an opaque GDI fill, is the toolbar background.
    MARGINS margins{-1, -1, -1, -1};
    DwmExtendFrameIntoClientArea(window, &margins);
    BOOL disableTransitions = TRUE;
    DwmSetWindowAttribute(window, 3, &disableTransitions, sizeof(disableTransitions)); // DWMWA_TRANSITIONS_FORCEDISABLED
    int systemBackdrop = 3; // DWMSBT_TRANSIENTWINDOW (acrylic, medium blur)
    DwmSetWindowAttribute(window, 38, &systemBackdrop, sizeof(systemBackdrop));
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    auto setComposition = user32 ? reinterpret_cast<SetWindowCompositionAttributeFn>(GetProcAddress(user32, "SetWindowCompositionAttribute")) : nullptr;
    if (!setComposition) return;
    AccentPolicy acrylic{ACCENT_ENABLE_ACRYLICBLURBEHIND, 2, tint, 0};
    WindowCompositionAttributeData data{WCA_ACCENT_POLICY, &acrylic, sizeof(acrylic)};
    setComposition(window, &data);
}

void PositionTaskbar() {
    if (!g.window || !gTaskbar) return;
    if (g.welcome || IsIconic(g.window)) {
        if (IsWindowVisible(gTaskbar)) ShowWindow(gTaskbar, SW_HIDE);
        return;
    }
    RECT client{};
    GetClientRect(g.window, &client);
    POINT bottomLeft{client.left, client.bottom};
    ClientToScreen(g.window, &bottomLeft);
    const int x = bottomLeft.x + ((client.right - client.left) - TASKBAR_WIDTH) / 2;
    const int y = bottomLeft.y - TASKBAR_HEIGHT - 12;
    RECT current{};
    const bool hasPosition = GetWindowRect(gTaskbar, &current) != FALSE;
    const bool wasVisible = IsWindowVisible(gTaskbar) != FALSE;
    if (!hasPosition || current.left != x || current.top != y ||
        current.right - current.left != TASKBAR_WIDTH || current.bottom - current.top != TASKBAR_HEIGHT || !wasVisible) {
        SetWindowPos(gTaskbar, nullptr, x, y, TASKBAR_WIDTH, TASKBAR_HEIGHT,
            SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_NOCOPYBITS | (wasVisible ? 0 : SWP_SHOWWINDOW));
    }
}

LRESULT CALLBACK TaskbarWindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(hwnd, &paint);
        RECT client{};
        GetClientRect(hwnd, &client);
        const int width = client.right - client.left;
        const int height = client.bottom - client.top;
        if (width > 0 && height > 0 && EnsureTaskbarSurface(width, height)) {
            // GDI+ cannot draw into a bitmap while a DC has it selected.
            SelectObject(gTaskbarSurface.dc, gTaskbarSurface.previous);
            {
                Bitmap surface(width, height, gTaskbarSurface.stride, PixelFormat32bppPARGB, static_cast<BYTE*>(gTaskbarSurface.bits));
                Graphics graphics(&surface);
                graphics.SetCompositingMode(CompositingModeSourceOver);
                graphics.SetCompositingQuality(CompositingQualityHighQuality);
                graphics.SetSmoothingMode(SmoothingModeAntiAlias);
                graphics.SetTextRenderingHint(TextRenderingHintAntiAlias);
                graphics.Clear(Color(0, 0, 0, 0));
                DrawTaskbar(graphics, width, height);
                graphics.Flush(FlushIntentionSync);
            }
            gTaskbarSurface.previous = SelectObject(gTaskbarSurface.dc, gTaskbarSurface.bitmap);

            BP_PAINTPARAMS params{};
            params.cbSize = sizeof(params);
            params.dwFlags = BPPF_NOCLIP | BPPF_ERASE;
            HDC buffered = nullptr;
            HPAINTBUFFER buffer = BeginBufferedPaint(dc, &client, BPBF_COMPOSITED, &params, &buffered);
            BLENDFUNCTION blend{AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
            if (buffer && buffered) {
                AlphaBlend(buffered, 0, 0, width, height, gTaskbarSurface.dc, 0, 0, width, height, blend);
                EndBufferedPaint(buffer, TRUE);
            } else {
                AlphaBlend(dc, 0, 0, width, height, gTaskbarSurface.dc, 0, 0, width, height, blend);
            }
        }
        EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_DESTROY:
        ReleaseTaskbarSurface();
        return DefWindowProcW(hwnd, message, wParam, lParam);
    case WM_MOUSEMOVE: {
        if (!gTaskbarMouseTracked) {
            TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, hwnd, 0};
            TrackMouseEvent(&track);
            gTaskbarMouseTracked = true;
        }
        RECT client{};
        GetClientRect(hwnd, &client);
        const int item = TaskbarHitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), client.right, client.bottom);
        if (item != gTaskbarHovered) {
            gTaskbarHovered = item;
            SetCursor(LoadCursorW(nullptr, item >= 0 ? IDC_HAND : IDC_ARROW));
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        gTaskbarMouseTracked = false;
        gTaskbarHovered = -1;
        SetCursor(LoadCursorW(nullptr, IDC_ARROW));
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_LBUTTONUP: {
        RECT client{};
        GetClientRect(hwnd, &client);
        const int action = TaskbarHitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), client.right, client.bottom);
        if (action >= 0 && action < 3) {
            g.tab = action;
            if (g.window) InvalidateRect(g.window, nullptr, FALSE);
        } else if (action == 3) {
            ChooseInput(g.window);
        } else if (action == 4 && !g.input.empty()) {
            const std::wstring folder = g.output.empty() ? g.input.parent_path().wstring() : g.output.parent_path().wstring();
            ShellExecuteW(g.window, L"open", folder.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (action == 5 && !g.mapping.empty()) {
            const std::wstring mapFile = g.mapping.wstring();
            ShellExecuteW(g.window, L"open", mapFile.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
        RefreshTaskbar();
        if (g.window) InvalidateRect(g.window, nullptr, FALSE);
        return 0;
    }
    default:
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
}

void DrawCard(Graphics& graphics, const RectF& rect, float radius = 16.0f) {
    FillRound(graphics, rect, kCard, radius);
    StrokeRound(graphics, rect, kStroke, radius);
}

void DrawButton(Graphics& graphics, const RectF& rect, const std::wstring& label, bool primary,
                bool enabled = true, int hitId = -1) {
    bool hover = hitId >= 0 && g.hovered == hitId;
    Color fill = primary ? (hover ? Color(255, 0, 88, 180) : kBlue)
                         : (hover ? Color(255, 235, 235, 239) : kRaised);
    if (primary && !enabled) fill = Color(255, 166, 177, 190);
    FillRound(graphics, rect, fill, 9);
    if (!primary) StrokeRound(graphics, rect, kStroke, 9);
    Text(graphics, label, rect, 13, primary ? Color(255, 255, 255, 255) : kInk, primary, StringAlignmentCenter);
}

void DrawField(Graphics& graphics, const RectF& rect, const std::wstring& title,
               const std::wstring& value, const std::wstring& action, int id) {
    Text(graphics, title, R(rect.X, rect.Y, rect.Width, 20), 12, kSecondary);
    RectF field = R(rect.X, rect.Y + 24, rect.Width, 44);
    FillRound(graphics, field, kRaised, 9);
    StrokeRound(graphics, field, kStroke, 9);
    Text(graphics, value, R(field.X + 12, field.Y, field.Width - 110, field.Height), 12,
         value.find(L"No file") == 0 || value.find(L"Choose a JAR") != std::wstring::npos ? kMuted : kInk,
         false, StringAlignmentNear);
    DrawButton(graphics, R(field.X + field.Width - 98, field.Y + 4, 90, 36), action, false, true, id);
}

void DrawRule(Graphics& graphics, float x1, float y, float x2) {
    Line(graphics, x1, y, x2, y, Color(255, 230, 230, 234));
}

void DrawPageTitle(Graphics& graphics, const std::wstring& title, const std::wstring& subtitle) {
    Text(graphics, title, R(40, 28, 840, 42), 29, kInk, false, StringAlignmentNear);
    Text(graphics, subtitle, R(274, 74, 900, 24), 14, kMuted);
}

void DrawResourcePreview(Graphics& graphics, const RectF& rect) {
    FillRound(graphics, rect, kRaised, 12);
    StrokeRound(graphics, rect, Color(255, 232, 232, 236), 12);
    Text(graphics, L"Before", R(rect.X + 14, rect.Y + 12, rect.Width - 28, 18), 11, kMuted);
    DrawMsdfIcon(graphics, 1, rect.X + 26.5f, rect.Y + 36, kMuted, 22.0f);
    Text(graphics, L"VisualModule.class", R(rect.X + 45, rect.Y + 37, rect.Width - 58, 25), 12, kSecondary,
         false, StringAlignmentNear);
    DrawRule(graphics, rect.X + 14, rect.Y + 72, rect.X + rect.Width - 14);
    Text(graphics, L"After", R(rect.X + 14, rect.Y + 81, rect.Width - 28, 18), 11, kMuted);
    DrawMsdfIcon(graphics, 0, rect.X + 26.5f, rect.Y + 104, kBlue, 22.0f);
    Text(graphics, L"a/b.class", R(rect.X + 45, rect.Y + 105, rect.Width - 58, 25), 12, kInk,
         false, StringAlignmentNear);
    DrawRule(graphics, rect.X + 14, rect.Y + 140, rect.X + rect.Width - 14);
    Circle(graphics, rect.X + 16, rect.Y + 157, 6, kGreen);
    Text(graphics, L"assets/modid/textures/ui.png", R(rect.X + 30, rect.Y + 148, rect.Width - 42, 21), 11, kSecondary,
         false, StringAlignmentNear);
    Text(graphics, L"Path and file bytes stay the same.", R(rect.X + 30, rect.Y + 169, rect.Width - 42, 18), 10, kMuted);
}

void DrawProtectTab(Graphics& graphics, int width, int height) {
    DrawPageTitle(graphics, L"Protect a Minecraft JAR", L"Renames selected classes and encrypts strings. Resource files are copied unchanged.");
    const float bodyY = 128;
    const float bodyH = std::max(540.0f, static_cast<float>(height) - bodyY - 128.0f);
    const float contentW = static_cast<float>(width) - 80.0f;
    const float leftW = std::min(604.0f, contentW - 320.0f);
    RectF main = R(40, bodyY, leftW, bodyH);
    RectF aside = R(main.X + main.Width + 20, bodyY, contentW - leftW - 20, bodyH);
    DrawCard(graphics, main);
    DrawCard(graphics, aside);

    Text(graphics, L"Input JAR", R(main.X + 24, main.Y + 20, main.Width - 48, 25), 17, kInk);
    Text(graphics, L"Drop a JAR here or browse for one.", R(main.X + 24, main.Y + 49, main.Width - 48, 22), 13, kMuted);
    RectF drop = R(main.X + 24, main.Y + 82, main.Width - 48, 112);
    FillRound(graphics, drop, kRaised, 12);
    StrokeRound(graphics, drop, Color(255, 218, 218, 223), 12);
    DrawMsdfIcon(graphics, 3, drop.X + 30, drop.Y + 32, kMuted, 26.0f);
    Text(graphics, g.input.empty() ? L"Drop a JAR to select it" : BaseName(g.input),
         R(drop.X + 50, drop.Y + 20, drop.Width - 190, 25), 14, kInk, false, StringAlignmentNear);
    Text(graphics, g.input.empty() ? L"Files stay on this computer." : TruncatePath(g.input, 48),
         R(drop.X + 50, drop.Y + 48, drop.Width - 190, 23), 12, kMuted);
    DrawButton(graphics, R(drop.X + drop.Width - 142, drop.Y + 36, 126, 40), L"Browse", false, true, 1);

    const float fieldW = main.Width - 48;
    DrawField(graphics, R(main.X + 24, main.Y + 214, fieldW, 68), L"Output JAR",
              g.output.empty() ? L"Saved beside the input JAR" : TruncatePath(g.output, 48), L"Change", 2);
    DrawField(graphics, R(main.X + 24, main.Y + 294, fieldW, 68), L"Name map",
              g.mapping.empty() ? L"Choose a JAR to set this path" : TruncatePath(g.mapping, 48), L"Folder", 3);

    DrawRule(graphics, main.X + 24, main.Y + 386, main.X + main.Width - 24);
    Text(graphics, L"Resources", R(main.X + 24, main.Y + 402, 176, 22), 13, kSecondary);
    Text(graphics, L"Textures, models, and sounds are copied unchanged.", R(main.X + 24, main.Y + 427, fieldW, 23), 12, kMuted);

    const float buttonY = main.Y + main.Height - 64;
    Text(graphics, g.status, R(main.X + 24, buttonY + 2, main.Width - 230, 40), 12, g.busy ? kBlue : kMuted);
    DrawButton(graphics, R(main.X + main.Width - 190, buttonY, 166, 44),
               g.busy ? L"Processing…" : L"Protect JAR", true, !g.busy, 4);

    Text(graphics, L"Resource paths stay the same", R(aside.X + 20, aside.Y + 20, aside.Width - 40, 24), 16, kInk);
    Text(graphics, L"Example", R(aside.X + 20, aside.Y + 48, aside.Width - 40, 21), 12, kMuted);
    DrawResourcePreview(graphics, R(aside.X + 20, aside.Y + 82, aside.Width - 40, 202));
    DrawRule(graphics, aside.X + 20, aside.Y + 306, aside.X + aside.Width - 20);
    Text(graphics, L"What changes", R(aside.X + 20, aside.Y + 322, aside.Width - 40, 24), 14, kInk);
    Text(graphics, L"Class and private member names", R(aside.X + 20, aside.Y + 358, aside.Width - 40, 22), 12, kSecondary);
    Text(graphics, L"Bytecode references are updated.", R(aside.X + 20, aside.Y + 380, aside.Width - 40, 19), 11, kMuted);
    Text(graphics, L"String constants", R(aside.X + 20, aside.Y + 418, aside.Width - 40, 22), 12, kSecondary);
    Text(graphics, L"Encrypted before the JAR is written.", R(aside.X + 20, aside.Y + 440, aside.Width - 40, 19), 11, kMuted);
}

void DrawEngineTab(Graphics& graphics, int width, int height) {
    DrawPageTitle(graphics, L"Protection details", L"What the obfuscator changes, and what it copies as-is.");
    const float contentW = static_cast<float>(width) - 80.0f;
    RectF list = R(40, 128, 604, std::max(540.0f, static_cast<float>(height) - 256.0f));
    RectF aside = R(list.X + list.Width + 20, list.Y, contentW - list.Width - 20, list.Height);
    DrawCard(graphics, list);
    DrawCard(graphics, aside);
    Text(graphics, L"Bytecode", R(list.X + 24, list.Y + 20, list.Width - 48, 26), 17, kInk);
    const wchar_t* titles[] = {L"Class names", L"Private fields and methods", L"String constants", L"Output check"};
    const wchar_t* details[] = {
        L"Package-private classes are renamed using Minecraft metadata.",
        L"Bytecode references are updated when private names change.",
        L"String constants use AES-GCM. Textures and config files are copied as-is.",
        L"Classes are read back and checked before the JAR is saved."
    };
    float rowY = list.Y + 68;
    for (int i = 0; i < 4; ++i) {
        if (i > 0) DrawRule(graphics, list.X + 24, rowY, list.X + list.Width - 24);
        Text(graphics, titles[i], R(list.X + 24, rowY + 10, list.Width - 48, 24), 14, kInk);
        Text(graphics, details[i], R(list.X + 24, rowY + 34, list.Width - 48, 38), 12, kMuted);
        rowY += 94;
    }
    DrawRule(graphics, list.X + 24, rowY + 2, list.X + list.Width - 24);
    Text(graphics, L"Resources", R(list.X + 24, rowY + 16, list.Width - 48, 22), 13, kSecondary);
    Text(graphics, L"Files under assets/ and data/ are copied byte for byte.", R(list.X + 24, rowY + 41, list.Width - 48, 24), 12, kMuted);

    Text(graphics, L"Resource paths", R(aside.X + 20, aside.Y + 20, aside.Width - 40, 24), 16, kInk);
    Text(graphics, L"Minecraft loads textures and models from their paths inside the JAR.", R(aside.X + 20, aside.Y + 48, aside.Width - 40, 38), 12, kMuted);
    DrawResourcePreview(graphics, R(aside.X + 20, aside.Y + 102, aside.Width - 40, 202));
    Text(graphics, L"The name map is saved outside the JAR.", R(aside.X + 20, aside.Y + 328, aside.Width - 40, 42), 12, kSecondary);
}

void DrawSettingsTab(Graphics& graphics, int width, int height) {
    DrawPageTitle(graphics, L"Settings", L"Output locations and runtime requirements.");
    const float contentW = static_cast<float>(width) - 80.0f;
    RectF paths = R(40, 128, 604, std::max(540.0f, static_cast<float>(height) - 256.0f));
    RectF runtime = R(paths.X + paths.Width + 20, paths.Y, contentW - paths.Width - 20, paths.Height);
    DrawCard(graphics, paths);
    DrawCard(graphics, runtime);
    Text(graphics, L"File locations", R(paths.X + 24, paths.Y + 20, paths.Width - 48, 26), 17, kInk);
    Text(graphics, L"Name map", R(paths.X + 24, paths.Y + 72, paths.Width - 48, 20), 12, kSecondary);
    RectF map = R(paths.X + 24, paths.Y + 98, paths.Width - 48, 48);
    FillRound(graphics, map, kRaised, 9);
    StrokeRound(graphics, map, kStroke, 9);
    Text(graphics, g.mapping.empty() ? L"%USERPROFILE%\\.minecraft-protect\\maps" : g.mapping.parent_path().wstring(),
          R(map.X + 12, map.Y, map.Width - 130, map.Height), 12, kSecondary,
          false, StringAlignmentNear);
    DrawButton(graphics, R(map.X + map.Width - 110, map.Y + 6, 98, 36), L"Change", false, true, 5);
    DrawRule(graphics, paths.X + 24, paths.Y + 176, paths.X + paths.Width - 24);
    Text(graphics, L"Output JAR", R(paths.X + 24, paths.Y + 198, paths.Width - 48, 20), 12, kSecondary);
    Text(graphics, L"Saved beside the input JAR unless you choose another location.", R(paths.X + 24, paths.Y + 226, paths.Width - 48, 38), 12, kMuted);
    DrawRule(graphics, paths.X + 24, paths.Y + 286, paths.X + paths.Width - 24);
    Text(graphics, L"Existing files", R(paths.X + 24, paths.Y + 310, paths.Width - 48, 22), 13, kInk);
    Text(graphics, L"The run stops if the output JAR or name map already exists.", R(paths.X + 24, paths.Y + 338, paths.Width - 48, 36), 12, kMuted);

    Text(graphics, L"Runtime", R(runtime.X + 20, runtime.Y + 20, runtime.Width - 40, 24), 16, kInk);
    Circle(graphics, runtime.X + 22, runtime.Y + 68, 8, kGreen);
    Text(graphics, L"Java engine runs on this computer.", R(runtime.X + 40, runtime.Y + 60, runtime.Width - 60, 24), 12, kSecondary);
    Text(graphics, L"Java 17 or later must be available on PATH.", R(runtime.X + 20, runtime.Y + 99, runtime.Width - 40, 42), 12, kMuted);
    DrawRule(graphics, runtime.X + 20, runtime.Y + 160, runtime.X + runtime.Width - 20);
    Text(graphics, L"Name map", R(runtime.X + 20, runtime.Y + 181, runtime.Width - 40, 22), 13, kInk);
    Text(graphics, L"Keep this file. It records the original and renamed symbols.",
         R(runtime.X + 20, runtime.Y + 211, runtime.Width - 40, 64), 12, kMuted);
}

float Ease(float value) {
    float x = std::clamp(value, 0.0f, 1.0f);
    return x * x * (3.0f - 2.0f * x);
}

void DrawHelloPhrase(Graphics& graphics, int width, int height, const std::wstring& phrase, float alpha, float reveal, bool drawPen) {
    // Keep the welcome greeting in Inter Light, independent of the
    // workspace typography used after the intro.
    FontFamily greetingFont(L"Inter Light", gPrivateFonts.get());
    RectF phraseRect(0.0f, height * 0.34f, static_cast<float>(width), 110.0f);
    GraphicsPath path;
    StringFormat centered;
    centered.SetAlignment(StringAlignmentCenter);
    centered.SetLineAlignment(StringAlignmentCenter);
    path.AddString(phrase.c_str(), static_cast<INT>(phrase.size()), &greetingFont, FontStyleRegular, 72.0f, phraseRect, &centered);
    RectF bounds;
    path.GetBounds(&bounds);
    GraphicsState state = graphics.Save();
    graphics.SetClip(RectF(0.0f, 0.0f, bounds.X + bounds.Width * reveal + 5.0f, static_cast<float>(height)), CombineModeIntersect);
    SolidBrush ink(Color(static_cast<BYTE>(std::clamp(alpha, 0.0f, 1.0f) * 255.0f), 29, 35, 43));
    graphics.FillPath(&ink, &path);
    graphics.Restore(state);
    if (drawPen && reveal < 0.995f && alpha > 0.05f) {
        Circle(graphics, bounds.X + bounds.Width * reveal - 3.0f, bounds.Y + bounds.Height * 0.48f, 7.0f, kBlue);
    }
}

void DrawWelcome(Graphics& graphics, int width, int height) {
    DrawBackdrop(graphics, width, height);
    DrawWordmark(graphics);
    const ULONGLONG elapsed = GetTickCount64() - g.launchedAt;
    const std::vector<std::wstring> words = {L"Hello", L"Hola", L"Bonjour", L"Привіт", L"Hello"};
    const ULONGLONG sequenceTime = elapsed > 250 ? elapsed - 250 : 0;
    constexpr ULONGLONG slot = 1100;
    size_t index = static_cast<size_t>(std::min<ULONGLONG>(words.size() - 1, sequenceTime / slot));
    ULONGLONG local = sequenceTime % slot;
    float reveal = index == 0 ? Ease(static_cast<float>(local) / 680.0f) : 1.0f;
    if (index + 1 < words.size() && local >= slot - 260) {
        float crossfade = Ease(static_cast<float>(local - (slot - 260)) / 260.0f);
        DrawHelloPhrase(graphics, width, height, words[index], 1.0f - crossfade, 1.0f, false);
        DrawHelloPhrase(graphics, width, height, words[index + 1], crossfade, 1.0f, false);
    } else {
        DrawHelloPhrase(graphics, width, height, words[index], 1.0f, reveal, index == 0);
    }
    float copyAlpha = Ease(static_cast<float>(elapsed) / 1200.0f);
    Color copyInk(static_cast<BYTE>(copyAlpha * 255), 29, 35, 43);
    Text(graphics, L"Minecraft Protect", R(0, height * 0.55f, static_cast<float>(width), 38), 21, copyInk, false, StringAlignmentCenter, L"grass flower");
    Text(graphics, L"Local obfuscation for Minecraft JARs", R(0, height * 0.55f + 42, static_cast<float>(width), 28), 13, Color(static_cast<BYTE>(copyAlpha * 220), 110, 110, 115), false, StringAlignmentCenter, L"grass flower");
    RectF start(width * 0.5f - 105, height - 118.0f, 210, 48);
    DrawButton(graphics, start, L"Continue  →", true);
    Text(graphics, L"Press Enter or Space", R(width * 0.5f - 100, height - 63.0f, 200, 19), 10, kMuted, false, StringAlignmentCenter);
}

void DrawMain(Graphics& graphics, int width, int height) {
    DrawBackdrop(graphics, width, height);
    if (g.tab == TAB_PROTECT) DrawProtectTab(graphics, width, height);
    else if (g.tab == TAB_ENGINE) DrawEngineTab(graphics, width, height);
    else DrawSettingsTab(graphics, width, height);
}

void Paint(HWND hwnd) {
    PAINTSTRUCT paint{};
    HDC target = BeginPaint(hwnd, &paint);
    RECT client{};
    GetClientRect(hwnd, &client);
    const int width = client.right - client.left;
    const int height = client.bottom - client.top;
    HDC dc = EnsurePaintBuffer(target, width, height);
    Graphics graphics(dc);
    graphics.SetSmoothingMode(SmoothingModeAntiAlias);
    graphics.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    graphics.SetCompositingQuality(CompositingQualityHighQuality);
    graphics.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    if (g.welcome) DrawWelcome(graphics, width, height);
    else DrawMain(graphics, width, height);
    if (dc != target) BitBlt(target, 0, 0, width, height, dc, 0, 0, SRCCOPY);
    EndPaint(hwnd, &paint);
}

int HitTest(int x, int y, int width, int height) {
    if (g.welcome) {
        return x >= width / 2 - 125 && x <= width / 2 + 125 && y >= height - 135 && y <= height - 72 ? 10 : -1;
    }
    const float contentW = static_cast<float>(width) - 80.0f;
    const float leftW = std::min(604.0f, contentW - 320.0f);
    const float mainX = 40.0f;
    const float bodyY = 128.0f;
    const float bodyH = std::max(540.0f, static_cast<float>(height) - bodyY - 128.0f);
    if (g.tab == TAB_PROTECT && !g.busy) {
        const float dropX = mainX + 24;
        const float dropY = bodyY + 82;
        const float dropW = leftW - 48;
        if (x >= dropX && x <= dropX + dropW && y >= dropY && y <= dropY + 112) return 1;
        const float fieldX = mainX + 24;
        const float fieldW = leftW - 48;
        const float outY = bodyY + 214 + 24;
        const float mapY = bodyY + 294 + 24;
        const float buttonX = fieldX + fieldW - 98;
        if (x >= buttonX && x <= fieldX + fieldW && y >= outY + 4 && y <= outY + 40) return 2;
        if (x >= buttonX && x <= fieldX + fieldW && y >= mapY + 4 && y <= mapY + 40) return 3;
        const float actionY = bodyY + bodyH - 64;
        if (x >= mainX + leftW - 190 && x <= mainX + leftW - 24 && y >= actionY && y <= actionY + 44) return 4;
    }
    if (g.tab == TAB_SETTINGS) {
        const float pathsX = 40.0f;
        const float pathsW = 604.0f;
        if (x >= pathsX + pathsW - 134 && x <= pathsX + pathsW - 36 &&
            y >= bodyY + 104 && y <= bodyY + 140) return 5;
    }
    return -1;
}

void BeginObfuscation(HWND hwnd) {
    if (g.busy) return;
    if (g.input.empty() || !fs::is_regular_file(g.input)) {
        g.status = L"Select an existing Minecraft JAR first.";
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    if (g.output.empty() || g.mapping.empty() || g.output == g.mapping || g.input == g.output || g.input == g.mapping) {
        g.status = L"The input JAR, output JAR, and name map must be different files.";
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    if (fs::exists(g.output) || fs::exists(g.mapping)) {
        g.status = L"The output JAR or name map already exists. Choose a new path.";
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    g.busy = true;
    g.status = L"Obfuscating and checking classes…";
    g.log = L"Starting the local engine…";
    RefreshTaskbar();
    InvalidateRect(hwnd, nullptr, FALSE);
    std::thread(RunEngine, hwnd, g.input, g.output, g.mapping).detach();
}

void ChooseInput(HWND hwnd) {
    fs::path selected;
    if (BrowseJar(hwnd, selected)) {
        SetInputPath(selected);
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_CREATE:
        g.window = hwnd;
        gTaskbar = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"MinecraftProtectTaskbarWindow", L"",
            WS_POPUP, 0, 0, TASKBAR_WIDTH, TASKBAR_HEIGHT, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (gTaskbar) {
            DWM_WINDOW_CORNER_PREFERENCE taskbarCorner = DWMWCP_ROUND;
            DwmSetWindowAttribute(gTaskbar, DWMWA_WINDOW_CORNER_PREFERENCE, &taskbarCorner, sizeof(taskbarCorner));
            HRGN roundedTaskbar = CreateRoundRectRgn(0, 0, TASKBAR_WIDTH + 1, TASKBAR_HEIGHT + 1, 54, 54);
            if (roundedTaskbar && SetWindowRgn(gTaskbar, roundedTaskbar, TRUE) == 0) DeleteObject(roundedTaskbar);
            const COLORREF noBorder = 0xFFFFFFFE; // DWMWA_COLOR_NONE on Windows 11.
            DwmSetWindowAttribute(gTaskbar, 34, &noBorder, sizeof(noBorder)); // DWMWA_BORDER_COLOR
            EnableAcrylic(gTaskbar, 0x80161C28);
            PositionTaskbar();
        }
        DragAcceptFiles(hwnd, TRUE);
        SetTimer(hwnd, 1, 16, nullptr);
        return 0;
    case WM_TIMER:
        if (g.welcome) {
            if (GetTickCount64() - g.launchedAt >= 7600) {
                g.welcome = false;
                KillTimer(hwnd, 1);
                PositionTaskbar();
            }
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_PAINT:
        Paint(hwnd);
        return 0;
    case WM_SIZE:
        PositionTaskbar();
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_MOVE:
        PositionTaskbar();
        return 0;
    case WM_GETMINMAXINFO: {
        auto* limits = reinterpret_cast<MINMAXINFO*>(lParam);
        limits->ptMinTrackSize.x = 1100;
        limits->ptMinTrackSize.y = 820;
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEMOVE: {
        if (!g.mouseTracked) {
            TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, hwnd, 0};
            TrackMouseEvent(&track);
            g.mouseTracked = true;
        }
        int width = LOWORD(lParam);
        int height = HIWORD(lParam);
        int hovered = HitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), width, height);
        if (hovered != g.hovered) {
            g.hovered = hovered;
            SetCursor(LoadCursorW(nullptr, hovered >= 0 ? IDC_HAND : IDC_ARROW));
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        g.mouseTracked = false;
        g.hovered = -1;
        SetCursor(LoadCursorW(nullptr, IDC_ARROW));
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_LBUTTONUP: {
        int width = 0, height = 0;
        RECT client{};
        GetClientRect(hwnd, &client);
        width = client.right;
        height = client.bottom;
        int action = HitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), width, height);
        if (action == 10) {
            g.welcome = false;
            KillTimer(hwnd, 1);
            PositionTaskbar();
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (action >= 20 && action <= 22) {
            g.tab = action - 20;
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (action == 1) ChooseInput(hwnd);
        else if (action == 2 && !g.output.empty()) {
            fs::path selected;
            if (BrowseSave(hwnd, L"Save protected JAR", g.output.filename().wstring(), selected)) g.output = selected;
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (action == 3 || action == 5) {
            fs::path folder;
            if (BrowseFolder(hwnd, folder)) {
                if (!g.mapping.empty()) g.mapping = folder / g.mapping.filename();
                else g.mapping = folder / (L"minecraft-project-" + Timestamp() + L".map");
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        } else if (action == 4) BeginObfuscation(hwnd);
        return 0;
    }
    case WM_DROPFILES: {
        HDROP drop = reinterpret_cast<HDROP>(wParam);
        wchar_t path[32768]{};
        if (DragQueryFileW(drop, 0, path, static_cast<UINT>(std::size(path))) > 0) {
            SetInputPath(fs::path(path));
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        DragFinish(drop);
        return 0;
    }
    case WM_KEYDOWN:
        if (g.welcome && (wParam == VK_RETURN || wParam == VK_SPACE)) {
            g.welcome = false;
            KillTimer(hwnd, 1);
            PositionTaskbar();
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (!g.welcome && wParam == VK_RETURN && g.tab == TAB_PROTECT) {
            BeginObfuscation(hwnd);
            return 0;
        }
        return 0;
    case WM_APP_BACKEND_LOG: {
        std::unique_ptr<std::wstring> text(reinterpret_cast<std::wstring*>(lParam));
        if (text) g.log = *text;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_APP_BACKEND_DONE:
        g.busy = false;
        if (wParam == 0) g.status = L"Done. The protected JAR passed validation.";
        else g.status = L"Could not finish. Check the error details.";
        RefreshTaskbar();
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_CLOSE:
        if (g.busy) {
            int answer = MessageBoxW(hwnd, L"Protection is still running. Close the app? The Java process will finish the current run.",
                                     L"Minecraft Protect", MB_ICONQUESTION | MB_YESNO);
            if (answer != IDYES) return 0;
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        if (gTaskbar) {
            DestroyWindow(gTaskbar);
            gTaskbar = nullptr;
        }
        ReleasePaintBuffer();
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
}
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    GdiplusStartupInput gdiplusInput;
    if (GdiplusStartup(&gdiToken, &gdiplusInput, nullptr) != Ok) return 1;
    LoadPrivateFonts();
    LoadTaskbarIcons();
    BufferedPaintInit();
    HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(com)) {
        BufferedPaintUnInit();
        gPrivateFonts.reset();
        GdiplusShutdown(gdiToken);
        return 1;
    }
    WNDCLASSEXW taskbarClass{};
    taskbarClass.cbSize = sizeof(taskbarClass);
    taskbarClass.hInstance = instance;
    taskbarClass.lpfnWndProc = TaskbarWindowProc;
    taskbarClass.lpszClassName = L"MinecraftProtectTaskbarWindow";
    taskbarClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    taskbarClass.hbrBackground = nullptr;
    taskbarClass.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&taskbarClass);

    WNDCLASSEXW cls{};
    cls.cbSize = sizeof(cls);
    cls.hInstance = instance;
    cls.lpfnWndProc = WindowProc;
    cls.lpszClassName = L"MinecraftProtectDesktopWindow";
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cls.hbrBackground = nullptr;
    cls.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&cls);
    HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, cls.lpszClassName, L"Minecraft Protect",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1240, 820, nullptr, nullptr, instance, nullptr);
    if (!hwnd) {
        CoUninitialize();
        BufferedPaintUnInit();
        gPrivateFonts.reset();
        GdiplusShutdown(gdiToken);
        return 1;
    }
    DWM_WINDOW_CORNER_PREFERENCE corner = DWMWCP_ROUND;
    DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(corner));
    DWM_SYSTEMBACKDROP_TYPE backdrop = DWMSBT_TRANSIENTWINDOW;
    DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &backdrop, sizeof(backdrop));
    if (HMODULE user32 = GetModuleHandleW(L"user32.dll")) {
        auto setComposition = reinterpret_cast<SetWindowCompositionAttributeFn>(GetProcAddress(user32, "SetWindowCompositionAttribute"));
        if (setComposition) {
            AccentPolicy acrylic{ACCENT_ENABLE_ACRYLICBLURBEHIND, 2, 0xCCF8F9FB, 0};
            WindowCompositionAttributeData data{WCA_ACCENT_POLICY, &acrylic, sizeof(acrylic)};
            setComposition(hwnd, &data);
        }
    }
    BOOL darkTitle = FALSE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &darkTitle, sizeof(darkTitle));
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);
    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    CoUninitialize();
    ReleaseTaskbarSurface();
    BufferedPaintUnInit();
    gPrivateFonts.reset();
    GdiplusShutdown(gdiToken);
    return static_cast<int>(message.wParam);
}
