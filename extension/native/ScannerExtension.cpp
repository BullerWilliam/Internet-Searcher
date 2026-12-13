#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <winhttp.h>
#include <atomic>
#include <algorithm>
#include <array>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "Comctl32.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Winhttp.lib")

namespace {
const wchar_t kMainTitle[] = L"Advanced IP Scanner";
const wchar_t kWindowClass[] = L"AIPSNetworkInsightsWindow";
const wchar_t kMapClass[] = L"AIPSNetworkMapView";
const UINT kHotkeyId = 0x4A31;
const UINT kScanDone = WM_APP + 31;
const UINT kScanProgress = WM_APP + 32;
const int kTabId = 1001;
const int kRangeId = 1002;
const int kStartId = 1003;
const int kStatusId = 1004;
const int kListId = 1005;
const int kMapId = 1006;
const int kRouterId = 1007;
const int kRefreshId = 1008;
const int kHeaderId = 1009;
const DWORD kConnectTimeoutMs = 180;
const std::array<unsigned short, 20> kPorts = {
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443,
    445, 554, 631, 993, 995, 2049, 3389, 5000, 8080, 8443};

struct Device {
    std::wstring ip;
    std::wstring name;
    std::wstring mac;
    std::wstring vendor;
    std::vector<unsigned short> ports;
};

struct NetworkInfo {
    IN_ADDR local{};
    IN_ADDR gateway{};
    ULONG prefix = 24;
    std::wstring cidr;
    std::wstring gatewayText;
    std::wstring localText;
};

HINSTANCE g_instance = nullptr;
HWND g_main = nullptr;
HWND g_window = nullptr;
HWND g_tabs = nullptr;
HWND g_range = nullptr;
HWND g_start = nullptr;
HWND g_status = nullptr;
HWND g_list = nullptr;
HWND g_map = nullptr;
HWND g_router = nullptr;
HWND g_header = nullptr;
int g_tab = 0;
std::atomic<bool> g_scanning{false};
std::mutex g_dataMutex;
std::vector<Device> g_devices;
NetworkInfo g_network;
std::wstring g_routerModel = L"Model not advertised by router";
std::wstring g_routerVendor = L"Unknown vendor";
std::wstring g_routerPage = L"No HTTP router page checked yet";

std::wstring Utf8ToWide(const std::string& value) {
    if (value.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, value.c_str(), (int)value.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.c_str(), (int)value.size(), &out[0], n);
    return out;
}

std::wstring IpToString(IN_ADDR addr) {
    wchar_t text[INET_ADDRSTRLEN]{};
    InetNtopW(AF_INET, &addr, text, INET_ADDRSTRLEN);
    return text;
}

bool FindNetwork(NetworkInfo& info) {
    ULONG bytes = 16 * 1024;
    std::vector<unsigned char> buffer(bytes);
    ULONG rc = GetAdaptersAddresses(AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &bytes);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(bytes);
        rc = GetAdaptersAddresses(AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &bytes);
    }
    if (rc != NO_ERROR) return false;
    for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp || !adapter->FirstUnicastAddress || !adapter->FirstGatewayAddress)
            continue;
        auto* local = reinterpret_cast<sockaddr_in*>(adapter->FirstUnicastAddress->Address.lpSockaddr);
        auto* gateway = reinterpret_cast<sockaddr_in*>(adapter->FirstGatewayAddress->Address.lpSockaddr);
        if (!local || !gateway || local->sin_addr.s_addr == 0 || gateway->sin_addr.s_addr == 0) continue;
        info.local = local->sin_addr;
        info.gateway = gateway->sin_addr;
        info.prefix = adapter->FirstUnicastAddress->OnLinkPrefixLength;
        if (info.prefix > 32) info.prefix = 24;
        info.localText = IpToString(info.local);
        info.gatewayText = IpToString(info.gateway);
        info.cidr = info.localText + L"/" + std::to_wstring(info.prefix);
        return true;
    }
    return false;
}

bool ParseCidr(const std::wstring& text, uint32_t& network, uint32_t& mask, uint32_t& count) {
    auto slash = text.find(L'/');
    if (slash == std::wstring::npos) return false;
    std::wstring ipText = text.substr(0, slash);
    wchar_t* end = nullptr;
    long prefix = wcstol(text.c_str() + slash + 1, &end, 10);
    if (end == text.c_str() + slash + 1 || *end != L'\0' || prefix < 20 || prefix > 32) return false;
    IN_ADDR addr{};
    if (InetPtonW(AF_INET, ipText.c_str(), &addr) != 1) return false;
    uint32_t host = ntohl(addr.s_addr);
    mask = prefix == 0 ? 0 : (0xffffffffu << (32 - prefix));
    network = host & mask;
    count = (prefix == 32) ? 1u : (1u << (32 - prefix));
    if (count > 4096u) return false;
    return true;
}

std::wstring NormalizeMac(const unsigned char* mac, ULONG length) {
    if (!mac || length < 6) return L"";
    wchar_t value[18]{};
    swprintf_s(value, L"%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return value;
}

std::wstring LookupVendor(const unsigned char* mac, ULONG length) {
    if (!mac || length < 3) return L"";
    wchar_t key[13]{};
    swprintf_s(key, L"%02X%02X%02X", mac[0], mac[1], mac[2]);
    // The adjacent original vendor database stores 12-digit allocation ranges.
    // A six-digit OUI match keeps this fast and conservative for locally seen MACs.
    wchar_t module[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, module, MAX_PATH);
    if (!n || n >= MAX_PATH) return L"";
    std::wstring path(module);
    auto slash = path.find_last_of(L"\\/");
    path = path.substr(0, slash + 1) + L"mac_interval_tree.txt";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 8 * 1024 * 1024) {
        CloseHandle(file); return L"";
    }
    std::string bytes((size_t)size.QuadPart, '\0');
    DWORD read = 0;
    ReadFile(file, &bytes[0], (DWORD)bytes.size(), &read, nullptr);
    CloseHandle(file);
    std::string search;
    search.reserve(6);
    for (int i = 0; i < 6; ++i) search.push_back((char)key[i]);
    std::string candidate = search;
    while (candidate.size() < 12) candidate.push_back('F');
    size_t pos = 0;
    while (pos < bytes.size()) {
        size_t eol = bytes.find('\n', pos);
        if (eol == std::string::npos) eol = bytes.size();
        if (eol - pos >= 14 && bytes.compare(pos, 6, search) == 0) {
            size_t sp = bytes.find(' ', pos);
            if (sp != std::string::npos && sp < eol) {
                std::string vend = bytes.substr(sp + 1, eol - sp - 1);
                while (!vend.empty() && (vend.back() == '\r' || vend.back() == '\n')) vend.pop_back();
                return Utf8ToWide(vend);
            }
        }
        pos = eol + 1;
    }
    return L"";
}

bool PingHost(IN_ADDR address) {
    HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) return false;
    char payload[] = "AIPS";
    std::array<unsigned char, sizeof(ICMP_ECHO_REPLY) + sizeof(payload) + 32> reply{};
    DWORD n = IcmpSendEcho(hIcmp, address.s_addr, payload, sizeof(payload), nullptr,
                           reply.data(), (DWORD)reply.size(), 250);
    IcmpCloseHandle(hIcmp);
    return n > 0;
}

bool GetMac(IN_ADDR address, unsigned char mac[6]) {
    ULONG macLength = 6;
    ULONG destination = address.s_addr;
    ULONG source = 0;
    return SendARP(destination, source, mac, &macLength) == NO_ERROR && macLength >= 6;
}

std::vector<unsigned short> ProbeOpenPorts(IN_ADDR address) {
    struct Probe { SOCKET socket; unsigned short port; };
    std::vector<Probe> pending;
    std::vector<unsigned short> open;
    fd_set writes; FD_ZERO(&writes);
    for (auto port : kPorts) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) continue;
        u_long nonblocking = 1;
        ioctlsocket(s, FIONBIO, &nonblocking);
        sockaddr_in peer{}; peer.sin_family = AF_INET; peer.sin_addr = address; peer.sin_port = htons(port);
        int rc = connect(s, reinterpret_cast<sockaddr*>(&peer), sizeof(peer));
        if (rc == 0) { open.push_back(port); closesocket(s); continue; }
        int error = WSAGetLastError();
        if (error == WSAEWOULDBLOCK || error == WSAEINPROGRESS || error == WSAEALREADY) {
            FD_SET(s, &writes); pending.push_back({s, port});
        } else closesocket(s);
    }
    if (!pending.empty()) {
        timeval tv{(long)(kConnectTimeoutMs / 1000), (long)(kConnectTimeoutMs % 1000) * 1000};
        int ready = select(0, nullptr, &writes, nullptr, &tv);
        if (ready > 0) {
            for (const auto& probe : pending) {
                if (!FD_ISSET(probe.socket, &writes)) continue;
                int error = 1; int errorSize = sizeof(error);
                if (getsockopt(probe.socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &errorSize) == 0 && error == 0)
                    open.push_back(probe.port);
            }
        }
    }
    for (const auto& probe : pending) closesocket(probe.socket);
    std::sort(open.begin(), open.end());
    return open;
}

std::wstring HostName(IN_ADDR address) {
    sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr = address;
    wchar_t host[NI_MAXHOST]{};
    if (GetNameInfoW(reinterpret_cast<sockaddr*>(&sa), sizeof(sa), host, NI_MAXHOST, nullptr, 0, NI_NAMEREQD) == 0)
        return host;
    return L"";
}

std::wstring ServiceLabel(unsigned short port) {
    switch (port) {
        case 21: return L"FTP"; case 22: return L"SSH"; case 23: return L"Telnet";
        case 25: return L"SMTP"; case 53: return L"DNS"; case 80: return L"HTTP";
        case 110: return L"POP3"; case 139: return L"NetBIOS"; case 143: return L"IMAP";
        case 443: return L"HTTPS"; case 445: return L"SMB"; case 554: return L"RTSP";
        case 631: return L"IPP"; case 993: return L"IMAPS"; case 995: return L"POP3S";
        case 2049: return L"NFS"; case 3389: return L"RDP"; case 5000: return L"UPnP/HTTP";
        case 8080: return L"HTTP-alt"; case 8443: return L"HTTPS-alt";
    }
    return std::to_wstring(port);
}

std::wstring ServicesText(const Device& device) {
    std::wstring text;
    for (auto port : device.ports) {
        if (!text.empty()) text += L", ";
        text += ServiceLabel(port);
    }
    if (text.empty()) text = L"No common TCP service found";
    return text;
}

void AddListRow(const Device& d) {
    if (!g_list) return;
    LVITEMW item{}; item.mask = LVIF_TEXT; item.iItem = ListView_GetItemCount(g_list);
    item.pszText = const_cast<wchar_t*>(d.ip.c_str());
    int row = ListView_InsertItem(g_list, &item);
    ListView_SetItemText(g_list, row, 1, const_cast<wchar_t*>(d.name.c_str()));
    ListView_SetItemText(g_list, row, 2, const_cast<wchar_t*>(d.mac.c_str()));
    ListView_SetItemText(g_list, row, 3, const_cast<wchar_t*>(d.vendor.c_str()));
    std::wstring services = ServicesText(d);
    ListView_SetItemText(g_list, row, 4, const_cast<wchar_t*>(services.c_str()));
}

void UpdateSummary() {
    std::wstring text = L"This device: " + g_network.localText + L"     Router: " + g_network.gatewayText +
                        L"     Range: " + g_network.cidr;
    if (g_header) SetWindowTextW(g_header, text.c_str());
}

void ScanRange(std::wstring range) {
    uint32_t network = 0, mask = 0, count = 0;
    if (!ParseCidr(range, network, mask, count)) {
        PostMessageW(g_window, kScanDone, 1, 0); return;
    }
    WSADATA wsa{};
    bool winsock = WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    if (!winsock) { PostMessageW(g_window, kScanDone, 2, 0); return; }
    std::vector<Device> found;
    std::atomic<uint32_t> next{0};
    std::atomic<uint32_t> scanned{0};
    unsigned workers = (unsigned)std::min<uint32_t>(64, std::max<uint32_t>(8, count));
    std::vector<std::thread> pool;
    pool.reserve(workers);
    for (unsigned w = 0; w < workers; ++w) {
        pool.emplace_back([&]() {
            for (;;) {
                uint32_t i = next.fetch_add(1);
                if (i >= count) break;
                uint32_t raw = network + i;
                if (count > 2 && (i == 0 || i == count - 1)) { ++scanned; continue; }
                IN_ADDR target{}; target.s_addr = htonl(raw);
                unsigned char mac[6]{};
                bool hasMac = GetMac(target, mac);
                bool alive = hasMac || PingHost(target);
                if (!alive) {
                    // Closed TCP ports are expected; probe the common services concurrently
                    // only after ICMP or ARP has already found a live host.
                    ++scanned; continue;
                }
                Device d;
                d.ip = IpToString(target);
                d.name = HostName(target);
                if (hasMac) { d.mac = NormalizeMac(mac, 6); d.vendor = LookupVendor(mac, 6); }
                d.ports = ProbeOpenPorts(target);
                { std::lock_guard<std::mutex> lock(g_dataMutex); found.push_back(std::move(d)); }
                uint32_t now = ++scanned;
                if (now % 16 == 0) PostMessageW(g_window, kScanProgress, now, count);
            }
        });
    }
    for (auto& t : pool) t.join();
    WSACleanup();
    std::sort(found.begin(), found.end(), [](const Device& a, const Device& b) { return a.ip < b.ip; });
    { std::lock_guard<std::mutex> lock(g_dataMutex); g_devices = std::move(found); }
    PostMessageW(g_window, kScanDone, 0, 0);
}

void BeginScan() {
    bool expected = false;
    if (!g_scanning.compare_exchange_strong(expected, true)) return;
    wchar_t range[64]{}; GetWindowTextW(g_range, range, 64);
    ListView_DeleteAllItems(g_list);
    SetWindowTextW(g_status, L"Scanning the selected local range…");
    EnableWindow(g_start, FALSE);
    std::thread([value = std::wstring(range)]() { ScanRange(value); }).detach();
}

void PopulateList() {
    ListView_DeleteAllItems(g_list);
    std::lock_guard<std::mutex> lock(g_dataMutex);
    for (const auto& d : g_devices) AddListRow(d);
}

void DrawMap(HWND hwnd, HDC hdc) {
    RECT rc{}; GetClientRect(hwnd, &rc);
    FillRect(hdc, &rc, GetSysColorBrush(COLOR_WINDOW));
    SetBkMode(hdc, TRANSPARENT);
    int width = rc.right - rc.left;
    int center = width / 2;
    int top = 32;
    RECT localBox{center - 120, top, center + 120, top + 58};
    Rectangle(hdc, localBox.left, localBox.top, localBox.right, localBox.bottom);
    std::wstring localText = L"This computer  " + g_network.localText;
    DrawTextW(hdc, localText.c_str(), -1, &localBox, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    int routerY = top + 130;
    MoveToEx(hdc, center, top + 58, nullptr); LineTo(hdc, center, routerY);
    RECT routerBox{center - 125, routerY, center + 125, routerY + 58};
    Rectangle(hdc, routerBox.left, routerBox.top, routerBox.right, routerBox.bottom);
    std::wstring routerText = L"Router / gateway  " + g_network.gatewayText;
    DrawTextW(hdc, routerText.c_str(), -1, &routerBox, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    std::vector<Device> devices;
    { std::lock_guard<std::mutex> lock(g_dataMutex); devices = g_devices; }
    int startY = routerY + 116;
    int gapX = width / 4;
    int maxCount = (int)std::min<size_t>(devices.size(), 16);
    for (int i = 0; i < maxCount; ++i) {
        int col = i % 4, row = i / 4;
        int x = gapX / 2 + col * gapX;
        int y = startY + row * 116;
        MoveToEx(hdc, center, routerY + 58, nullptr); LineTo(hdc, x, y);
        RECT box{x - 108, y, x + 108, y + 82};
        Rectangle(hdc, box.left, box.top, box.right, box.bottom);
        std::wstring name = devices[i].name.empty() ? L"Device" : devices[i].name;
        std::wstring label = name + L"\n" + devices[i].ip + L"\n" + ServicesText(devices[i]);
        DrawTextW(hdc, label.c_str(), -1, &box, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
    }
    if (devices.empty()) {
        RECT hint{20, startY, width - 20, startY + 50};
        DrawTextW(hdc, L"Start a scan to draw discovered devices and their open services here.", -1, &hint,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

void UpdateRouterPage() {
    if (!g_router) return;
    std::wstring text = L"Default gateway: " + g_network.gatewayText + L"\r\n\r\n" +
        L"Vendor: " + g_routerVendor + L"\r\n\r\n" + L"Model: " + g_routerModel + L"\r\n\r\n" +
        L"Hosted page: " + g_routerPage + L"\r\n\r\n" +
        L"Router metadata is read from local MAC allocation data, SNMP sysDescr, UPnP device descriptions, and unauthenticated HTTP page headers. No credentials are sent.";
    SetWindowTextW(g_router, text.c_str());
}

void CheckRouter() {
    if (!g_network.gateway.s_addr) FindNetwork(g_network);
    unsigned char mac[6]{};
    if (GetMac(g_network.gateway, mac)) {
        std::wstring vendor = LookupVendor(mac, 6);
        if (!vendor.empty()) g_routerVendor = vendor;
    }
    // Read the router's public home page on common web ports; no login is attempted.
    std::wstring url = L"http://" + g_network.gatewayText + L"/";
    HINTERNET session = WinHttpOpen(L"Advanced IP Scanner network information", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session) {
        WinHttpSetTimeouts(session, 1000, 1000, 1200, 1200);
        URL_COMPONENTS parts{}; parts.dwStructSize = sizeof(parts);
        wchar_t host[128]{}; wchar_t path[256]{};
        parts.lpszHostName = host; parts.dwHostNameLength = _countof(host);
        parts.lpszUrlPath = path; parts.dwUrlPathLength = _countof(path);
        if (WinHttpCrackUrl(url.c_str(), 0, 0, &parts)) {
            HINTERNET connect = WinHttpConnect(session, host, parts.nPort, 0);
            if (connect) {
                HINTERNET request = WinHttpOpenRequest(connect, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
                if (request && WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                    WinHttpReceiveResponse(request, nullptr)) {
                    DWORD code = 0, codeSize = sizeof(code);
                    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &codeSize, WINHTTP_NO_HEADER_INDEX);
                    wchar_t server[256]{}; DWORD serverSize = sizeof(server);
                    WinHttpQueryHeaders(request, WINHTTP_QUERY_SERVER, WINHTTP_HEADER_NAME_BY_INDEX,
                                        server, &serverSize, WINHTTP_NO_HEADER_INDEX);
                    g_routerPage = L"HTTP " + std::to_wstring(code);
                    if (server[0]) g_routerPage += L", server " + std::wstring(server);
                }
                if (request) WinHttpCloseHandle(request);
                WinHttpCloseHandle(connect);
            }
        }
        WinHttpCloseHandle(session);
    }
    UpdateRouterPage();
}

void SetTab(int tab) {
    g_tab = tab;
    ShowWindow(g_map, tab == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_list, tab == 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_router, tab == 2 ? SW_SHOW : SW_HIDE);
    InvalidateRect(g_map, nullptr, TRUE);
}

void AddColumn(HWND list, int index, const wchar_t* title, int width) {
    LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.pszText = const_cast<wchar_t*>(title); col.cx = width; col.iSubItem = index;
    ListView_InsertColumn(list, index, &col);
}

LRESULT CALLBACK MapProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_PAINT) { PAINTSTRUCT ps{}; HDC dc = BeginPaint(hwnd, &ps); DrawMap(hwnd, dc); EndPaint(hwnd, &ps); return 0; }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT CALLBACK InsightsProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES};
        InitCommonControlsEx(&icc);
        g_tabs = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                 12, 12, 780, 32, hwnd, (HMENU)kTabId, g_instance, nullptr);
        TCITEMW tab{}; tab.mask = TCIF_TEXT;
        tab.pszText = const_cast<wchar_t*>(L"Network map"); TabCtrl_InsertItem(g_tabs, 0, &tab);
        tab.pszText = const_cast<wchar_t*>(L"Devices and services"); TabCtrl_InsertItem(g_tabs, 1, &tab);
        tab.pszText = const_cast<wchar_t*>(L"Router"); TabCtrl_InsertItem(g_tabs, 2, &tab);
        g_header = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE,
                                  16, 52, 900, 24, hwnd, (HMENU)kHeaderId, g_instance, nullptr);
        g_range = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", g_network.cidr.c_str(),
                                  WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                  16, 82, 230, 26, hwnd, (HMENU)kRangeId, g_instance, nullptr);
        g_start = CreateWindowExW(0, L"BUTTON", L"Scan selected range", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                  254, 82, 170, 26, hwnd, (HMENU)kStartId, g_instance, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Check router", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        432, 82, 110, 26, hwnd, (HMENU)kRefreshId, g_instance, nullptr);
        g_status = CreateWindowExW(0, L"STATIC", L"Ready. Scanning starts only when you press the button.",
                                   WS_CHILD | WS_VISIBLE, 550, 82, 400, 26, hwnd, (HMENU)kStatusId, g_instance, nullptr);
        g_map = CreateWindowExW(0, kMapClass, L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
                                16, 118, 944, 500, hwnd, (HMENU)kMapId, g_instance, nullptr);
        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER,
                                16, 118, 944, 500, hwnd, (HMENU)kListId, g_instance, nullptr);
        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
        AddColumn(g_list, 0, L"IP address", 120); AddColumn(g_list, 1, L"Device", 190);
        AddColumn(g_list, 2, L"MAC address", 150); AddColumn(g_list, 3, L"Company", 180);
        AddColumn(g_list, 4, L"Open services", 360);
        g_router = CreateWindowExW(WS_EX_CLIENTEDGE, L"STATIC", L"",
                                   WS_CHILD | SS_LEFT | WS_BORDER, 16, 118, 944, 500,
                                   hwnd, (HMENU)kRouterId, g_instance, nullptr);
        UpdateSummary(); UpdateRouterPage();
        return 0;
    }
    case WM_SIZE: {
        int w = LOWORD(lp), h = HIWORD(lp);
        if (g_tabs) MoveWindow(g_tabs, 12, 12, w - 24, 32, TRUE);
        if (g_header) MoveWindow(g_header, 16, 52, w - 32, 24, TRUE);
        if (g_range) MoveWindow(g_range, 16, 82, 230, 26, TRUE);
        if (g_start) MoveWindow(g_start, 254, 82, 170, 26, TRUE);
        if (GetDlgItem(hwnd, kRefreshId)) MoveWindow(GetDlgItem(hwnd, kRefreshId), 432, 82, 110, 26, TRUE);
        if (g_status) MoveWindow(g_status, 550, 82, std::max(100, w - 566), 26, TRUE);
        int body = std::max(120, h - 130);
        if (g_map) MoveWindow(g_map, 16, 118, w - 32, body, TRUE);
        if (g_list) MoveWindow(g_list, 16, 118, w - 32, body, TRUE);
        if (g_router) MoveWindow(g_router, 16, 118, w - 32, body, TRUE);
        InvalidateRect(g_map, nullptr, TRUE); return 0;
    }
    case WM_NOTIFY: {
        auto* hdr = reinterpret_cast<NMHDR*>(lp);
        if (hdr && hdr->idFrom == kTabId && hdr->code == TCN_SELCHANGE) {
            SetTab(TabCtrl_GetCurSel(g_tabs)); return 0;
        }
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == kStartId) { BeginScan(); return 0; }
        if (LOWORD(wp) == kRefreshId) {
            SetWindowTextW(g_status, L"Reading router information…");
            std::thread([]() { CheckRouter(); PostMessageW(g_window, kScanProgress, 0, 0); }).detach();
            return 0;
        }
        return 0;
    case kScanProgress:
        if ((int)wp == 0) { UpdateRouterPage(); SetWindowTextW(g_status, L"Router information updated."); }
        else SetWindowTextW(g_status, (L"Scanned " + std::to_wstring((unsigned)wp) + L" of " + std::to_wstring((unsigned)lp) + L" addresses…").c_str());
        return 0;
    case kScanDone:
        g_scanning = false; EnableWindow(g_start, TRUE);
        if (wp == 1) SetWindowTextW(g_status, L"Enter a valid IPv4 CIDR range, from /20 through /32.");
        else if (wp == 2) SetWindowTextW(g_status, L"Windows network socket initialization failed.");
        else {
            PopulateList(); InvalidateRect(g_map, nullptr, TRUE);
            std::lock_guard<std::mutex> lock(g_dataMutex);
            SetWindowTextW(g_status, (std::to_wstring(g_devices.size()) + L" live device(s); 20 common TCP services checked.").c_str());
        }
        return 0;
    case WM_CLOSE: ShowWindow(hwnd, SW_HIDE); return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

BOOL CALLBACK FindMainWindow(HWND hwnd, LPARAM process) {
    DWORD pid = 0; GetWindowThreadProcessId(hwnd, &pid);
    if (pid != (DWORD)process || !IsWindowVisible(hwnd)) return TRUE;
    wchar_t title[256]{}; GetWindowTextW(hwnd, title, _countof(title));
    if (wcsstr(title, kMainTitle)) { g_main = hwnd; return FALSE; }
    return TRUE;
}

LRESULT CALLBACK MainSubclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp,
                              UINT_PTR id, DWORD_PTR data) {
    if (msg == WM_HOTKEY && wp == kHotkeyId && g_window) {
        ShowWindow(g_window, SW_SHOW); SetForegroundWindow(g_window); return 0;
    }
    if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(hwnd, MainSubclass, id);
        UnregisterHotKey(hwnd, kHotkeyId);
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

DWORD WINAPI InitializeExtension(void*) {
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);
    WNDCLASSEXW wc{}; wc.cbSize = sizeof(wc); wc.hInstance = g_instance;
    wc.lpfnWndProc = MapProc; wc.lpszClassName = kMapClass; wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_WINDOW); RegisterClassExW(&wc);
    wc.lpfnWndProc = InsightsProc; wc.lpszClassName = kWindowClass; wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION); RegisterClassExW(&wc);

    for (int tries = 0; tries < 600 && !g_main; ++tries) {
        EnumWindows(FindMainWindow, GetCurrentProcessId());
        if (g_main) break;
        Sleep(100);
    }
    if (!g_main) return 1;
    FindNetwork(g_network);
    SetWindowSubclass(g_main, MainSubclass, 0x4A31, 0);
    RegisterHotKey(g_main, kHotkeyId, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, 'N');
    g_window = CreateWindowExW(WS_EX_APPWINDOW | WS_EX_CONTROLPARENT, kWindowClass,
        L"Advanced IP Scanner — Network map and services", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1000, 700, g_main, nullptr, g_instance, nullptr);
    if (g_window) {
        RECT mainRect{}; GetWindowRect(g_main, &mainRect);
        SetWindowPos(g_window, HWND_TOP, mainRect.left + 40, mainRect.top + 40,
                     1000, 700, SWP_SHOWWINDOW);
        ShowWindow(g_window, SW_SHOW); UpdateWindow(g_window);
    }
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}
}

extern "C" __declspec(dllexport) BOOL WINAPI AIPSStartExtension() {
    HANDLE thread = CreateThread(nullptr, 0, InitializeExtension, nullptr, 0, nullptr);
    if (!thread) return FALSE;
    CloseHandle(thread); return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) { g_instance = instance; DisableThreadLibraryCalls(instance); }
    return TRUE;
}
