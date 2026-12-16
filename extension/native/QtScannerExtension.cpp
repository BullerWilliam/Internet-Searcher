#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0601
#define FD_SETSIZE 256
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <winspool.h>
#include <shellapi.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <wlanapi.h>
#include <winhttp.h>
#include <wincodec.h>
#include <windns.h>
#include <bluetoothapis.h>
#include <lm.h>
#include <wincrypt.h>
#include <QtCore/QCoreApplication>
#include <QtCore/QTimer>
#include <QtCore/QString>
#include <QtCore/QObject>
#include <QtCore/QStringList>
#include <QtCore/QEvent>
#include <QtCore/QSignalBlocker>
#include <QtCore/QTemporaryDir>
#include <QtCore/QFileInfo>
#include <QtCore/QDir>
#include <QtCore/QVector>
#include <QtWidgets/QApplication>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QGridLayout>
#include <QtWidgets/QLayout>
#include <QtWidgets/QFormLayout>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QFrame>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QToolBar>
#include <QtWidgets/QLabel>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QTableWidgetItem>
#include <QtWidgets/QListWidget>
#include <QtWidgets/QTableView>
#include <QtWidgets/QTreeView>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QAbstractItemView>
#include <QtWidgets/QStyledItemDelegate>
#include <QtWidgets/QAbstractButton>
#include <QtWidgets/QProgressBar>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QGraphicsView>
#include <QtWidgets/QGraphicsScene>
#include <QtWidgets/QGraphicsTextItem>
#include <QtWidgets/QGraphicsPixmapItem>
#include <QtWidgets/QGraphicsPathItem>
#include <QtWidgets/QGraphicsItem>
#include <QtWidgets/QGraphicsSceneMouseEvent>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QDialog>
#include <QtWidgets/QScrollArea>
#include <QtWidgets/QSpinBox>
#include <QtWidgets/QGroupBox>
#include <QtWidgets/QDialogButtonBox>
#include <QtWidgets/QTextBrowser>
#include <QtWidgets/QPlainTextEdit>
#include <QtWidgets/QMenu>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QToolButton>
#include <QtWidgets/QAction>
#include <QtWidgets/QScrollBar>
#include <QtWidgets/QStyle>
#include <QtGui/QDesktopServices>
#include <QtGui/QPixmap>
#include <QtGui/QIcon>
#include <QtGui/QImage>
#include <QtGui/QTextDocument>
#include <QtGui/QTextCursor>
#include <QtGui/QTextCharFormat>
#include <QtGui/QAbstractTextDocumentLayout>
#include <QtCore/QUrl>
#include <QtGui/QPen>
#include <QtGui/QBrush>
#include <QtGui/QFont>
#include <QtGui/QFontMetrics>
#include <QtGui/QPainter>
#include <QtGui/QPainterPath>
#include <QtGui/QColor>
#include <QtGui/QMouseEvent>
#include <QtGui/QWheelEvent>
#include <QtGui/QStandardItemModel>
#include <QtGui/QKeyEvent>
#include <QtGui/QResizeEvent>
#include <QtCore/QAbstractItemModel>
#include <QtCore/QSortFilterProxyModel>
#include <QtCore/QRegularExpression>
#include <QtCore/QBuffer>
#include <QtCore/QCryptographicHash>
#include <QtCore/QMetaObject>
#include <QtCore/QSettings>
#include <QtCore/QDateTime>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QJsonParseError>
#include <QtCore/QSaveFile>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QByteArray>
#include <cstdio>
#include <cmath>
#include <cwctype>
#include <future>
#include <memory>
#include <limits>
#include <atomic>
#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Wlanapi.lib")
#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Winhttp.lib")
#pragma comment(lib, "Netapi32.lib")
#pragma comment(lib, "Bthprops.lib")
#pragma comment(lib, "Winspool.lib")
#pragma comment(lib, "Shell32.lib")

namespace {
constexpr DWORD kHostedPageTimeoutMs=120000;
constexpr DWORD kHostedPreviewFetchTimeoutMs=10000;
const wchar_t kMainTitle[] = L"Advanced IP Scanner";
const wchar_t kExtendedTitle[] = L"Advanced IP Scanner Extended";
const UINT kInstallMessage = WM_APP + 0x5A0;
const UINT kBridgeMessage = WM_APP + 0x5A1;
const UINT kScanFinishedMessage = WM_APP + 0x5A2;
const UINT kRouterFinishedMessage = WM_APP + 0x5A3;
const UINT kScanStatusMessage = WM_APP + 0x5A4;
const UINT kDevicesChangedMessage = WM_APP + 0x5A5;
const UINT kHostedPreviewReadyMessage = WM_APP + 0x5A6;
const wchar_t kPipeName[] = L"\\\\.\\pipe\\AdvancedIPScannerInsights";
const std::vector<unsigned short> kPorts = {
    21, 22, 23, 25, 53, 80, 81, 88, 110, 135, 139, 143, 389, 443, 445, 465,
    515, 554, 587, 631, 636, 902, 993, 995, 1433, 1723, 1883, 2000, 2049, 2869,
    3000, 3283, 3306, 3389, 4899, 5000, 5001, 5357, 5432, 5555, 5678, 5800,
    5900, 5901, 5938, 5985, 5986, 6000, 62078, 6379, 8000, 8008, 8080, 8081,
    8443, 8554, 8888, 9090, 9100, 21115, 21116, 21117, 21118, 21119};
std::mutex g_settingsMutex;
std::set<unsigned short> g_enabledPorts(kPorts.begin(),kPorts.end());
std::atomic<bool> g_useOriginalEngine{true},g_icmpDiscovery{true},g_tcpPresenceDiscovery{true};
std::atomic<bool> g_upnpDiscovery{true},g_mdnsDiscovery{true},g_wsdDiscovery{true},g_udpDiscovery{true},g_arpDiscovery{true};
std::atomic<bool> g_bluetoothScan{false};
std::atomic<bool> g_hostnameDiscovery{true},g_hostedPageScan{true},g_sharedFolderScan{true},g_printerMetadataScan{true};
std::atomic<bool> g_routerMetadataScan{true},g_pagePreviewCapture{true},g_pauseRequested{false};
std::atomic<bool> g_connectionAutoPause{false},g_connectionAvailable{true};
std::atomic<bool> g_checkBlockedUrls{true},g_cancelRequested{false};
std::atomic<unsigned> g_trancoSiteLimit{1000};
std::atomic<bool> g_scanning{false};
std::atomic<bool> g_newColoring{false};
std::atomic<bool> g_showTimedOutMapPages{true};
std::atomic<bool> g_optimizeSpeed{true};
std::atomic<bool> g_nameDns{true},g_nameNetbios{true},g_nameLlmnr{true},g_nameMdns{true},g_nameSnmp{true},g_nameSmb{true},g_nameBanners{true};
std::atomic<bool> g_lenovoDiscovery{true},g_smartboardDiscovery{true};
std::atomic<bool> g_osChromeOS{true},g_osHarmonyOS{true},g_osTizen{true},g_osFireOS{true},g_osWearOS{true},g_osTvOS{true},g_osWatchOS{true},g_osWebOS{true},g_osFreeRTOS{true},g_osFreeBSD{true};
std::atomic<bool> g_osIOS{true},g_osMacOS{true},g_osWindows{true},g_osAndroid{true},g_osLinux{true};
std::mutex g_pauseMutex;
std::condition_variable g_pauseCondition;
std::atomic<bool> g_pauseReplay{false};
struct TrackedHttpRequest { HINTERNET handle=nullptr;std::atomic<bool> closed{false}; };
std::mutex g_activeHttpMutex;
std::vector<std::shared_ptr<TrackedHttpRequest>> g_activeHttpRequests;
std::mutex g_activeScanProcessMutex;
std::set<HANDLE> g_activeScanProcesses;
std::shared_ptr<TrackedHttpRequest> TrackHttpRequest(HINTERNET handle) {
    if(!handle||!g_scanning.load())return {};
    auto tracked=std::make_shared<TrackedHttpRequest>();tracked->handle=handle;
    std::lock_guard<std::mutex> lock(g_activeHttpMutex);
    if(g_cancelRequested.load()){tracked->closed=true;WinHttpCloseHandle(handle);}else g_activeHttpRequests.push_back(tracked);
    return tracked;
}
bool HttpRequestOpen(const std::shared_ptr<TrackedHttpRequest>& tracked) {return !tracked||!tracked->closed.load();}
void CloseHttpRequest(HINTERNET handle,const std::shared_ptr<TrackedHttpRequest>& tracked) {
    if(!handle)return;if(!tracked){WinHttpCloseHandle(handle);return;}
    bool close=!tracked->closed.exchange(true);
    {std::lock_guard<std::mutex> lock(g_activeHttpMutex);g_activeHttpRequests.erase(std::remove(g_activeHttpRequests.begin(),g_activeHttpRequests.end(),tracked),g_activeHttpRequests.end());}
    if(close)WinHttpCloseHandle(handle);
}
void CancelActiveHttpRequests() {
    std::lock_guard<std::mutex> lock(g_activeHttpMutex);
    for(const auto& tracked:g_activeHttpRequests)if(tracked&&!tracked->closed.exchange(true))WinHttpCloseHandle(tracked->handle);
    g_activeHttpRequests.clear();
}
void CancelActiveScanProcesses() {
    std::lock_guard<std::mutex> lock(g_activeScanProcessMutex);
    for(HANDLE process:g_activeScanProcesses)if(process)TerminateProcess(process,ERROR_CANCELLED);
}

struct Device {
    std::wstring ip, name, type, os, mac, vendor, model, user, printerInfo;
    std::vector<unsigned short> ports;
    std::vector<std::wstring> pages, shares, sharedFiles, detailLines;
    unsigned char ttl = 0;
    bool online = true;
    bool observed = true;
    bool detailsScanned = false;
    bool portsScanned = false;
    bool bluetooth = false;
};
struct HostedPageMetadata {
    std::wstring title;
    QImage preview;
    QImage icon;
    bool queued = false;
    bool iconQueued = false;
};
struct HostedPageIconJob { std::wstring url,html;uint64_t generation=0; };
struct NetworkInfo {
    IN_ADDR local{}, gateway{};
    ULONG prefix = 24;
    ULONG interfaceIndex = 0;
    GUID interfaceGuid{};
    bool wifi = false, connectionMonitorAvailable = false;
    std::wstring cidr, localText, gatewayText;
};
struct AddressChunk { uint32_t first=0,last=0; };
struct BridgeCommand { std::string action; std::wstring argument; };
struct DeviceCounterRule { QString field,operation,value; };
struct DeviceCounter { QString name;std::vector<DeviceCounterRule> rules; };

HWND g_main = nullptr;
WNDPROC g_originalWndProc = nullptr;
QMainWindow* g_mainWidget = nullptr;
QTabWidget* g_mainTabs = nullptr;
QLineEdit* g_rangeEdit = nullptr;
QLabel* g_statusLabel = nullptr;
QStatusBar* g_statusBar = nullptr;
QProgressBar* g_scanProgressBar = nullptr;
QLabel* g_scanProgressLabel = nullptr;
QWidget* g_scanProgressWidget = nullptr;
QLabel* g_invisibleWindowsLabel = nullptr;
bool g_createdStatusBar = false;
QGraphicsScene* g_mapScene = nullptr;
QGraphicsView* g_mapView = nullptr;
class MapCardItem;
MapCardItem* g_mapRouterCard = nullptr;
std::map<std::wstring,MapCardItem*> g_mapDeviceCards;
std::vector<std::wstring> g_mapDeviceCardOrder;
std::map<std::wstring,std::wstring> g_mapDeviceFingerprints;
std::map<std::wstring,std::vector<MapCardItem*>> g_mapHostedPageCards;
std::map<std::wstring,std::vector<MapCardItem*>> g_mapDevicePageCards;
std::map<std::wstring,std::vector<std::wstring>> g_mapDevicePageKeys;
qreal g_mapDeviceStartY=0,g_mapDeviceCardWidth=170,g_mapDeviceMargin=18,g_mapDeviceGap=12;
int g_mapDeviceColumns=1;
const qreal kMapScanRowStep=760;
QTextBrowser* g_routerInfo = nullptr;
QLabel* g_routerStatusLabel = nullptr;
QLineEdit* g_routerBlockedSearch = nullptr;
QLabel* g_routerSiteProgressLabel = nullptr;
QProgressBar* g_routerSiteProgressBar = nullptr;
QPushButton* g_routerButton = nullptr;
QAbstractButton* g_globalScanButton = nullptr;
QCheckBox* g_newColoringToggle = nullptr;
QPushButton* g_printToPrinterButton = nullptr;
QPushButton* g_openPrinterPageButton = nullptr;
QPushButton* g_clearScanButton = nullptr;
QWidget* g_deviceCounterContainer = nullptr;
QHBoxLayout* g_deviceCounterLayout = nullptr;
std::vector<QLabel*> g_deviceCounterLabels;
QWidget* g_resultsPage = nullptr;
QAbstractItemView* g_resultsView = nullptr;
std::wstring g_resultsViewClass, g_resultsViewName;
std::wstring g_resultsLastRowPreview;
std::atomic<unsigned> g_resultsSourceRows{0};
std::atomic<bool> g_resultsViewAvailable{false};
std::atomic<bool> g_scanUiActive{false},g_bottomProgressVisible{false};
std::atomic<unsigned> g_bottomProgressValue{0},g_bottomProgressMaximum{0};
QAbstractButton* g_originalScanButton = nullptr;
QAbstractButton* g_ipMaskButton = nullptr;
QAbstractButton* g_cMaskButton = nullptr;
QAbstractButton* g_pauseButton = nullptr;
QAbstractButton* g_originalPauseButton = nullptr;
QToolBar* g_optionsToolbar = nullptr;
QCheckBox* g_showOfflineToggle = nullptr;
std::wstring g_originalScanButtonText, g_originalScanButtonName, g_originalRangeControlName, g_originalRangeControlText;
std::wstring g_scanButtonUiText=L"Scan";
std::wstring g_mcpScanRangeOverride;
std::wstring g_mcpFilePath;
class AugmentedResultsModel;
class ResultsSortProxy;
AugmentedResultsModel* g_servicesProxy = nullptr;
ResultsSortProxy* g_resultsSortProxy = nullptr;
QTableWidget* g_printerTable = nullptr;
int g_resultsTabIndex = -1;
QString g_uiTab = QStringLiteral("Results");
NetworkInfo g_network;
std::atomic<uint64_t> g_scanGeneration{0};
std::atomic<bool> g_deviceRefreshPending{false};
std::atomic<unsigned> g_scanProgress{0};
std::atomic<unsigned> g_scanTotal{0};
std::atomic<int> g_scanPhase{0};
std::atomic<unsigned> g_invisibleWindowCount{0};
std::mutex g_dataMutex;
std::vector<Device> g_devices;
std::vector<DeviceCounter> g_deviceCounters;
std::wstring g_scanMessage = L"Ready. Start a scan from the original Results toolbar.";
std::wstring g_scanRange;
std::wstring g_routerVendor = L"Unknown vendor";
std::wstring g_routerModel;
std::wstring g_routerCheckStatus = L"Router has not been checked.";
std::vector<std::wstring> g_routerPages;
std::vector<std::wstring> g_routerAccessChecks;
std::wstring g_routerSiteListVersion=L"Not checked";
int g_mapTabIndex = -1, g_routerTabIndex = -1, g_printerTabIndex = -1;
std::atomic<bool> g_showOfflineDevices{false};
std::atomic<bool> g_useIpMask{true},g_useClassC{true};
std::atomic<bool> g_extensionReady{false};
std::atomic<bool> g_routerChecking{false};
std::atomic<unsigned> g_routerSiteCheckProgress{0},g_routerSiteCheckTotal{0},g_routerSiteTimeoutCount{0},g_routerSiteBlockedCount{0};
std::atomic<bool> g_routerSiteCheckRunning{false};
std::atomic<unsigned> g_resultsProxyRows{0};
std::atomic<unsigned> g_resultsProxyColumns{0};
std::atomic<unsigned> g_resultsVisibleRows{0};
std::atomic<bool> g_resultsWidgetVisible{false};
std::wstring g_routerResponseTime = L"Not measured";
std::wstring g_routerMac;
std::vector<std::wstring> g_routerMetadata;
void CheckRouter(uint32_t first=0,uint32_t last=0);
std::map<QString, QPointF> g_mapPositions;
std::atomic<bool> g_mapUserNavigated{false};
bool g_mapLayoutUpdating=false;
bool g_mapViewInitialized=false;
std::map<std::wstring, HostedPageMetadata> g_hostedPageMetadata;
std::map<std::wstring,std::wstring> g_hostedPageHtml;
std::mutex g_previewMutex;
std::condition_variable g_previewReady;
std::deque<std::pair<std::wstring,uint64_t>> g_previewQueue;
std::once_flag g_previewWorkersOnce;
std::mutex g_iconQueueMutex;
std::condition_variable g_iconQueueReady;
std::deque<HostedPageIconJob> g_iconQueue;
std::once_flag g_iconWorkersOnce;
std::atomic<unsigned> g_mapNodeCount{0},g_mapConnectorCount{0},g_mapPageCount{0},g_mapLockedNodeCount{0};
std::wstring g_mapLastMovedNode;
double g_mapLastX=0,g_mapLastY=0;

std::wstring ServicesText(const Device& device);
uint32_t IPv4Number(const std::wstring& text) { IN_ADDR address{};return InetPtonW(AF_INET,text.c_str(),&address)==1?ntohl(address.s_addr):UINT32_MAX; }
std::wstring InferDeviceType(const Device& device);
std::wstring DetectOperatingSystem(const Device& device);
std::wstring DisplayDeviceName(const Device& device);
QString Q(const std::wstring& value);
QVariant ExternalIconData(const QString& ip);
int ServiceCountForIp(const QString& ip);
bool IsFallbackName(const std::wstring& name, const std::wstring& ip);
bool IsInferredName(const Device& device);
bool IsGenericPageTitle(const std::wstring& title);

class AugmentedResultsModel final : public QAbstractTableModel {
public:
    explicit AugmentedResultsModel(QObject* parent=nullptr):QAbstractTableModel(parent){}
    void SetSource(QAbstractItemModel* source) {
        if(m_source==source)return;
        m_source=source;
        if(m_source) {
            auto refresh=[this](){Refresh();};
            QObject::connect(m_source,&QAbstractItemModel::dataChanged,this,refresh);
            QObject::connect(m_source,&QAbstractItemModel::modelReset,this,refresh);
            QObject::connect(m_source,&QAbstractItemModel::rowsInserted,this,refresh);
            QObject::connect(m_source,&QAbstractItemModel::rowsRemoved,this,refresh);
            QObject::connect(m_source,&QAbstractItemModel::columnsInserted,this,refresh);
            QObject::connect(m_source,&QAbstractItemModel::columnsRemoved,this,refresh);
        }
        Refresh();
    }
    int rowCount(const QModelIndex& parent=QModelIndex()) const override {
        return parent.isValid()?0:(m_source?m_source->rowCount():0)+(int)m_appended.size();
    }
    int columnCount(const QModelIndex& parent=QModelIndex()) const override {
        return parent.isValid()?0:(m_source?m_source->columnCount():0)+3;
    }
    QVariant data(const QModelIndex& index,int role=Qt::DisplayRole) const override {
        if(!index.isValid())return QVariant();
        const int sourceColumns=m_source?m_source->columnCount():0;
        const int sourceRows=m_source?m_source->rowCount():0;
        if(index.row()<sourceRows) {
            QString sourceIp=SourceIp(index.row());Device resolved;bool hasResolved=false;
            if(!sourceIp.isEmpty()){std::lock_guard<std::mutex> lock(g_dataMutex);auto found=std::find_if(g_devices.begin(),g_devices.end(),[&](const Device& device){return Q(device.ip)==sourceIp;});if(found!=g_devices.end()){resolved=*found;hasResolved=true;}}
            if(role==Qt::UserRole+1)return sourceIp;
            if(role==Qt::UserRole+2)return hasResolved?resolved.online:DeviceIsOnline(sourceIp);
            if(role==Qt::UserRole+3)return ServiceCountForIp(sourceIp);
            if(role==Qt::ToolTipRole&&hasResolved&&index.column()<sourceColumns){std::wstring details=L"Name: "+DisplayDeviceName(resolved)+L"\nIP: "+resolved.ip+L"\nCompany: "+(resolved.vendor.empty()?L"Unknown":resolved.vendor)+L"\nModel: "+(resolved.model.empty()?L"Unknown":resolved.model)+L"\nServices: "+ServicesText(resolved);for(const auto& item:resolved.detailLines)details+=L"\n"+item;return Q(details);}
            if(index.column()==sourceColumns)return role==Qt::DisplayRole&&hasResolved?Q(DetectOperatingSystem(resolved)):QVariant();
            if(index.column()==sourceColumns+1)return role==Qt::DisplayRole?ServiceForIp(sourceIp):role==Qt::ToolTipRole?QVariant(QStringLiteral("Click to open available services and hosted pages.")):QVariant();
            if(index.column()==sourceColumns+2)return role==Qt::DecorationRole?ExternalIconData(sourceIp):role==Qt::ToolTipRole?QVariant(QStringLiteral("Right-click to open a hosted page with a detected tab icon.")):QVariant();
            if(index.column()<sourceColumns) {
                QString header=m_source->headerData(index.column(),Qt::Horizontal,Qt::DisplayRole).toString().toUpper();
                bool online=hasResolved?resolved.online:DeviceIsOnline(sourceIp);
                if(IsStatusHeader(header)){
                    if(role==Qt::DisplayRole)return online?QStringLiteral("Online"):QStringLiteral("Offline");
                    if(role==Qt::ForegroundRole)return QBrush(online?QColor(30,137,72):QColor(190,55,55));
                    if(role==Qt::FontRole){QFont font; if(online)font.setBold(true);return font;}
                }
                if(role==Qt::DisplayRole&&hasResolved){QString header=m_source->headerData(index.column(),Qt::Horizontal,Qt::DisplayRole).toString().toUpper();
                    if(header.contains(QStringLiteral("NAME"))||header.contains(QStringLiteral("DEVICE"))||header.contains(QStringLiteral("HOST")))return Q(DisplayDeviceName(resolved));
                    if(header.contains(QStringLiteral("TYPE"))&&resolved.type!=L"Network device")return Q(InferDeviceType(resolved));
                    if(header.contains(QStringLiteral("OPERATING"))||header==QStringLiteral("OS"))return Q(DetectOperatingSystem(resolved));
                    if(header.contains(QStringLiteral("MAC"))&&!resolved.mac.empty())return Q(resolved.mac);
                    if((header.contains(QStringLiteral("COMPANY"))||header.contains(QStringLiteral("MANUFACTURER"))||header.contains(QStringLiteral("VENDOR")))&&!resolved.vendor.empty())return Q(resolved.vendor);
                    if(header.contains(QStringLiteral("MODEL"))&&!resolved.model.empty())return Q(resolved.model);
                    if(header.contains(QStringLiteral("USER"))&&!resolved.user.empty())return Q(resolved.user);
                    if(IsStatusHeader(header))return resolved.online?QStringLiteral("Alive"):QStringLiteral("Offline");
                }
                return m_source->data(m_source->index(index.row(),index.column()),role);
            }
            return QVariant();
        }
        const int position=index.row()-sourceRows;
        if(position<0||position>=(int)m_appended.size())return QVariant();
        const Device& device=m_appended[(size_t)position];
        if(device.bluetooth&&role==Qt::BackgroundRole)return QBrush(QColor(238,238,238));
        if(role==Qt::UserRole+1)return Q(device.ip);
        if(role==Qt::UserRole+2)return device.online;
        if(role==Qt::UserRole+3)return (int)device.ports.size();
        if(index.column()==sourceColumns)return role==Qt::DisplayRole&&!device.bluetooth?Q(DetectOperatingSystem(device)):QVariant();
        if(index.column()==sourceColumns+1){if(role==Qt::DisplayRole)return Q(ServicesText(device));if(role==Qt::ToolTipRole)return QStringLiteral("Click to open available services and hosted pages.");if(role==Qt::ForegroundRole)return QBrush(QColor(0,92,170));if(role==Qt::FontRole){QFont font;font.setUnderline(true);return font;}return QVariant();}
        if(index.column()==sourceColumns+2)return role==Qt::DecorationRole?ExternalIconData(Q(device.ip)):role==Qt::ToolTipRole?QVariant(QStringLiteral("Right-click to open a hosted page with a detected tab icon.")):QVariant();
        if(role==Qt::ToolTipRole) {
            if(device.bluetooth)return QStringLiteral("Name: ")+Q(DisplayDeviceName(device))+QStringLiteral("\nMAC address: ")+Q(device.mac);
            std::wstring addressLabel=L"IP: "+device.ip;
            std::wstring details=L"Name: "+DisplayDeviceName(device)+(IsInferredName(device)?L" (not reported by the device)":L"")+L"\n"+addressLabel+L"\nType: "+InferDeviceType(device)+L"\nCompany: "+(device.vendor.empty()?L"Unknown":device.vendor)+L"\nModel: "+(device.model.empty()?L"Unknown":device.model)+L"\nServices: "+ServicesText(device);for(const auto& item:device.detailLines)details+=L"\n"+item;
            for(const auto& page:device.pages)details+=L"\nHosted page: "+page;
            for(const auto& share:device.shares)details+=L"\nShared folder: \\\\"+device.ip+L"\\"+share;
            return Q(details);
        }
        if(IsStatusColumn(index.column())){
            if(role==Qt::DisplayRole)return device.online?QStringLiteral("Online"):QStringLiteral("Offline");
            if(role==Qt::ForegroundRole)return QBrush(device.online?QColor(30,137,72):QColor(190,55,55));
            if(role==Qt::FontRole){QFont font;if(device.online)font.setBold(true);return font;}
        }
        if(role!=Qt::DisplayRole)return QVariant();
        QString header=m_source?m_source->headerData(index.column(),Qt::Horizontal,Qt::DisplayRole).toString().toUpper():QString();
        if(header.contains(QStringLiteral("MAC")))return Q(device.mac);
        if(header.contains(QStringLiteral("IP"))||header.contains(QStringLiteral("ADDRESS")))return device.bluetooth?QString():Q(device.ip);
        if(header.contains(QStringLiteral("NAME"))||header.contains(QStringLiteral("DEVICE"))||header.contains(QStringLiteral("HOST")))return Q(DisplayDeviceName(device));
        if(header.contains(QStringLiteral("TYPE")))return device.bluetooth?QString():Q(InferDeviceType(device));
        if(header.contains(QStringLiteral("OPERATING"))||header==QStringLiteral("OS"))return device.bluetooth?QString():Q(DetectOperatingSystem(device));
        if(header.contains(QStringLiteral("COMPANY"))||header.contains(QStringLiteral("MANUFACTURER"))||header.contains(QStringLiteral("VENDOR")))return device.bluetooth?QString():Q(device.vendor);
        if(header.contains(QStringLiteral("USER")))return Q(device.user);
        if(IsStatusHeader(header))return device.online?QStringLiteral("Alive"):QStringLiteral("Offline");
        return QString();
    }
    QVariant headerData(int section,Qt::Orientation orientation,int role=Qt::DisplayRole) const override {
        if(orientation==Qt::Horizontal&&role==Qt::DisplayRole&&m_source&&section==m_source->columnCount())return QStringLiteral("Operating system");
        if(orientation==Qt::Horizontal&&role==Qt::DisplayRole&&m_source&&section==m_source->columnCount()+1)return QStringLiteral("Open services");
        if(orientation==Qt::Horizontal&&role==Qt::DisplayRole&&m_source&&section==m_source->columnCount()+2)return QStringLiteral("External icons");
        if(orientation==Qt::Vertical&&m_source&&section>=m_source->rowCount()&&role==Qt::DisplayRole)return QString::number(section+1);
        return m_source?m_source->headerData(section,orientation,role):QVariant();
    }
    Qt::ItemFlags flags(const QModelIndex& index) const override {
        if(m_source&&index.row()<m_source->rowCount()&&index.column()<m_source->columnCount())return m_source->flags(m_source->index(index.row(),index.column()));
        return Qt::ItemIsEnabled|Qt::ItemIsSelectable;
    }
    int SourceRowCount() const { return m_source?m_source->rowCount():0; }
    std::map<QString,QString> CommentsByIp() const {
        std::map<QString,QString> comments;if(!m_source)return comments;int commentsColumn=-1;
        for(int column=0;column<m_source->columnCount();++column){QString header=m_source->headerData(column,Qt::Horizontal,Qt::DisplayRole).toString().trimmed().toUpper();if(header==QStringLiteral("COMMENT")||header==QStringLiteral("COMMENTS")){commentsColumn=column;break;}}
        if(commentsColumn<0)return comments;for(int row=0;row<m_source->rowCount();++row){QString ip=SourceIp(row);if(ip.isEmpty())continue;QString text=m_source->data(m_source->index(row,commentsColumn),Qt::DisplayRole).toString().trimmed();if(!text.isEmpty())comments[ip]=text;}return comments;
    }
    QString IpForRow(int row) const {
        const int sourceRows=m_source?m_source->rowCount():0;
        if(row<sourceRows)return SourceIp(row);
        int position=row-sourceRows;return position>=0&&position<(int)m_appended.size()?Q(m_appended[(size_t)position].ip):QString();
    }
    void Refresh() { std::vector<Device> updated=AppendedDevices();beginResetModel();m_appended=std::move(updated);endResetModel(); }
private:
    static bool IsStatusHeader(const QString& header) { return header.contains(QStringLiteral("STATUS"))||header.contains(QStringLiteral("ALIVE"))||header.contains(QStringLiteral("STATE")); }
    bool IsStatusColumn(int column) const { return m_source&&column<m_source->columnCount()&&IsStatusHeader(m_source->headerData(column,Qt::Horizontal,Qt::DisplayRole).toString().toUpper()); }
    bool DeviceIsOnline(const QString& ip) const { if(ip.isEmpty())return true;std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& device:g_devices)if(Q(device.ip)==ip)return device.online;return true; }
    QString ServiceForIp(const QString& ip) const {
        if(ip.isEmpty())return QString();std::lock_guard<std::mutex> lock(g_dataMutex);
        for(const auto& device:g_devices)if(Q(device.ip)==ip)return Q(ServicesText(device));
        return g_scanning.load()?QStringLiteral("Scanning…"):QString();
    }
    QString SourceIp(int row) const {
        if(!m_source||row<0)return QString();
        for(int column=0;column<m_source->columnCount();++column) {
            QString header=m_source->headerData(column,Qt::Horizontal,Qt::DisplayRole).toString().toUpper();
            if(header.contains(QStringLiteral("IP"))||header.contains(QStringLiteral("ADDRESS"))) {
                QString value=m_source->data(m_source->index(row,column),Qt::DisplayRole).toString().trimmed();
                if(value.count(QLatin1Char('.'))==3)return value;
            }
        }
        for(int column=0;column<m_source->columnCount();++column) {
            QString value=m_source->data(m_source->index(row,column),Qt::DisplayRole).toString().trimmed();
            if(value.count(QLatin1Char('.'))==3)return value;
        }
        return QString();
    }
    std::vector<Device> AppendedDevices() const {
        std::vector<Device> devices;{std::lock_guard<std::mutex> lock(g_dataMutex);devices=g_devices;}
        if(!m_source||devices.empty())return devices;std::vector<QString> existing;
        for(int row=0;row<m_source->rowCount();++row){QString ip=SourceIp(row);if(!ip.isEmpty())existing.push_back(ip);}
        devices.erase(std::remove_if(devices.begin(),devices.end(),[&](const Device& device){return std::find(existing.begin(),existing.end(),Q(device.ip))!=existing.end();}),devices.end());return devices;
    }
    QAbstractItemModel* m_source=nullptr;
    std::vector<Device> m_appended;
};

void DrawRouterRowDivider(QPainter* painter,const QStyleOptionViewItem& option,const QModelIndex& index) {
    if(!painter||!index.isValid()||index.row()<1||!index.model())return;
    QString previousIp=index.model()->index(index.row()-1,0,index.parent()).data(Qt::UserRole+1).toString();
    if(previousIp!=Q(g_network.gatewayText))return;
    painter->save();painter->setPen(QPen(QColor(84,105,128),2));painter->drawLine(option.rect.left(),option.rect.top(),option.rect.right(),option.rect.top());painter->restore();
}
class RouterDividerDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter,const QStyleOptionViewItem& option,const QModelIndex& index) const override {QStyledItemDelegate::paint(painter,option,index);DrawRouterRowDivider(painter,option,index);}
};
class StatusDotDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter,const QStyleOptionViewItem& option,const QModelIndex& index) const override {
        QStyleOptionViewItem adjusted=option;initStyleOption(&adjusted,index);adjusted.rect.adjust(16,0,0,0);QStyledItemDelegate::paint(painter,adjusted,index);
        painter->save();painter->setRenderHint(QPainter::Antialiasing,true);painter->setPen(Qt::NoPen);painter->setBrush(index.data(Qt::UserRole+2).toBool()?QColor(35,155,79):QColor(205,58,58));painter->drawEllipse(QRectF(option.rect.left()+5,option.rect.center().y()-4,8,8));painter->restore();DrawRouterRowDivider(painter,option,index);
    }
};
bool IsResultsStatusHeader(const QString& header) { return header.contains(QStringLiteral("STATUS"))||header.contains(QStringLiteral("ALIVE"))||header.contains(QStringLiteral("STATE")); }

class ResultsSortProxy final : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    using QSortFilterProxyModel::invalidateFilter;
    void sort(int column,Qt::SortOrder order=Qt::AscendingOrder) override {
        const bool directionOrColumnChanged=m_sortColumn!=column||m_sortOrder!=order;
        m_sortColumn=column;m_sortOrder=order;
        QSortFilterProxyModel::sort(column,Qt::AscendingOrder);
        if(directionOrColumnChanged)invalidate();
    }
protected:
    bool filterAcceptsRow(int sourceRow,const QModelIndex& sourceParent) const override {
        if(!sourceModel())return true;
        QString ip=sourceModel()->data(sourceModel()->index(sourceRow,0,sourceParent),Qt::UserRole+1).toString();
        if(ip==Q(g_network.gatewayText))return true;
        if(g_showOfflineDevices.load())return true;
        return sourceModel()->data(sourceModel()->index(sourceRow,0,sourceParent),Qt::UserRole+2).toBool();
    }
    bool lessThan(const QModelIndex& left,const QModelIndex& right) const override {
        const QString leftIp=sourceModel()->data(sourceModel()->index(left.row(),0,left.parent()),Qt::UserRole+1).toString();
        const QString rightIp=sourceModel()->data(sourceModel()->index(right.row(),0,right.parent()),Qt::UserRole+1).toString();
        const bool leftRouter=leftIp==Q(g_network.gatewayText),rightRouter=rightIp==Q(g_network.gatewayText);
        if(leftRouter!=rightRouter)return leftRouter;
        QString header=sourceModel()->headerData(left.column(),Qt::Horizontal,Qt::DisplayRole).toString().toUpper();
        if(header.contains(QStringLiteral("STATUS"))||header.contains(QStringLiteral("ALIVE"))||header.contains(QStringLiteral("STATE"))){
            bool a=sourceModel()->data(sourceModel()->index(left.row(),0,left.parent()),Qt::UserRole+2).toBool();
            bool b=sourceModel()->data(sourceModel()->index(right.row(),0,right.parent()),Qt::UserRole+2).toBool();if(a!=b)return a&&!b;
        }
        if(header.contains(QStringLiteral("SERVICE"))){
            int a=sourceModel()->data(left,Qt::UserRole+3).toInt(),b=sourceModel()->data(right,Qt::UserRole+3).toInt();
            if(a!=b)return m_sortOrder==Qt::AscendingOrder?a<b:a>b;
            QString an=sourceModel()->data(left,Qt::DisplayRole).toString(),bn=sourceModel()->data(right,Qt::DisplayRole).toString();return QString::localeAwareCompare(an,bn)<0;
        }
        QString a=sourceModel()->data(left,Qt::DisplayRole).toString().trimmed(),b=sourceModel()->data(right,Qt::DisplayRole).toString().trimmed();
        auto unknown=[](const QString& value,const QString& ip){QString lower=value.toLower();return value.isEmpty()||lower==QStringLiteral("unknown")||lower==QStringLiteral("unknown vendor")||lower==QStringLiteral("unknown device")||value.compare(ip,Qt::CaseInsensitive)==0||lower==QStringLiteral("00:00:00:00:00:00");};
        bool identityColumn=header.contains(QStringLiteral("OPERATING"))||header==QStringLiteral("OS")||header.contains(QStringLiteral("COMPANY"))||header.contains(QStringLiteral("MANUFACTURER"))||header.contains(QStringLiteral("VENDOR"))||header.contains(QStringLiteral("MAC"))||header.contains(QStringLiteral("NAME"))||header.contains(QStringLiteral("DEVICE"))||header.contains(QStringLiteral("HOST"));
        if(identityColumn){bool au=unknown(a,leftIp),bu=unknown(b,rightIp);if(au!=bu)return !au;}
        if(header.contains(QStringLiteral("IP"))||header.contains(QStringLiteral("ADDRESS"))){uint32_t an=IPv4Number(a.toStdWString()),bn=IPv4Number(b.toStdWString());if(an!=UINT32_MAX&&bn!=UINT32_MAX)return m_sortOrder==Qt::AscendingOrder?an<bn:an>bn;}
        int comparison=QString::localeAwareCompare(a,b);return m_sortOrder==Qt::AscendingOrder?comparison<0:comparison>0;
    }
private:
    Qt::SortOrder m_sortOrder=Qt::AscendingOrder;
    int m_sortColumn=-1;
};

std::wstring Utf8ToWide(const std::string& value) {
    if (value.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), (int)value.size(), nullptr, 0);
    UINT codePage = CP_UTF8; DWORD flags = MB_ERR_INVALID_CHARS;
    if (n <= 0) { codePage = CP_ACP; flags = 0; n = MultiByteToWideChar(codePage, flags, value.data(), (int)value.size(), nullptr, 0); }
    if (n <= 0) return L"";
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(codePage, flags, value.data(), (int)value.size(), &out[0], n);
    return out;
}
std::wstring OemToWide(const std::string& value) {
    if(value.empty())return L"";int length=MultiByteToWideChar(CP_OEMCP,0,value.data(),(int)value.size(),nullptr,0);if(length<=0)return L"";
    std::wstring out((size_t)length,L'\0');if(!MultiByteToWideChar(CP_OEMCP,0,value.data(),(int)value.size(),&out[0],length))return L"";return out;
}
std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, value.data(), (int)value.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    if (n) WideCharToMultiByte(CP_UTF8, 0, value.data(), (int)value.size(), &out[0], n, nullptr, nullptr);
    return out;
}
std::string JsonEscape(const std::wstring& value) {
    std::string input = WideToUtf8(value), out; out.reserve(input.size() + 8);
    for (unsigned char ch : input) {
        switch (ch) {
        case '"': out += "\\\""; break; case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break; case '\r': out += "\\r"; break; case '\t': out += "\\t"; break;
        default: if (ch < 0x20) { char tmp[7]; sprintf_s(tmp, "\\u%04x", ch); out += tmp; } else out.push_back((char)ch);
        }
    }
    return out;
}
std::wstring Trim(std::wstring text) {
    auto first = text.find_first_not_of(L" \t\r\n");
    if (first == std::wstring::npos) return L"";
    auto last = text.find_last_not_of(L" \t\r\n");
    return text.substr(first, last - first + 1);
}
bool IsFallbackName(const std::wstring& name,const std::wstring& ip) {
    std::wstring candidate=Trim(name),address=Trim(ip);
    if(candidate.empty()||candidate==address)return true;
    std::transform(candidate.begin(),candidate.end(),candidate.begin(),towlower);
    return candidate==L"unknown"||candidate==L"unknown device"||candidate==L"unknown host"||candidate==L"device"||candidate==L"network device"||candidate==L"localhost"||IsGenericPageTitle(candidate);
}
bool IsValidDeviceName(const std::wstring& raw) {
    std::wstring name=Trim(raw);if(name.empty()||name.size()>128)return false;
    for(wchar_t ch:name)if(iswcntrl(ch)||ch==L'_'||ch==L'\0')return false;
    return true;
}
QString Q(const std::wstring& value) { return QString::fromStdWString(value); }
QString Q(const std::string& value) { return QString::fromUtf8(value.c_str(), (int)value.size()); }
std::wstring IpToString(IN_ADDR addr) {
    wchar_t text[INET_ADDRSTRLEN]{}; InetNtopW(AF_INET, &addr, text, INET_ADDRSTRLEN); return text;
}

bool AdapterGuid(const char* adapterName, GUID& guid) {
    if(!adapterName||!*adapterName)return false;
    wchar_t text[128]{};int length=MultiByteToWideChar(CP_ACP,0,adapterName,-1,text,(int)std::size(text));
    if(length<=1)return false;
    std::wstring value(text);
    if(value.front()!=L'{')value=L"{"+value+L"}";
    return CLSIDFromString(value.data(),&guid)==S_OK;
}

bool FindNetwork(NetworkInfo& info) {
    ULONG bytes = 16 * 1024;
    std::vector<unsigned char> buffer(bytes);
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &bytes);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(bytes);
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &bytes);
    }
    if (rc != NO_ERROR) return false;
    IP_ADAPTER_ADDRESSES* best = nullptr;
    for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            !adapter->FirstUnicastAddress || !adapter->FirstGatewayAddress) continue;
        auto* local = reinterpret_cast<sockaddr_in*>(adapter->FirstUnicastAddress->Address.lpSockaddr);
        auto* gateway = reinterpret_cast<sockaddr_in*>(adapter->FirstGatewayAddress->Address.lpSockaddr);
        if (!local || !gateway || !local->sin_addr.s_addr || !gateway->sin_addr.s_addr) continue;
        if (!best || adapter->Ipv4Metric < best->Ipv4Metric) best = adapter;
    }
    if (!best) return false;
    auto* local = reinterpret_cast<sockaddr_in*>(best->FirstUnicastAddress->Address.lpSockaddr);
    auto* gateway = reinterpret_cast<sockaddr_in*>(best->FirstGatewayAddress->Address.lpSockaddr);
    info.local = local->sin_addr; info.gateway = gateway->sin_addr;
    info.prefix = best->FirstUnicastAddress->OnLinkPrefixLength;
    info.interfaceIndex = best->IfIndex;
    info.wifi = best->IfType == IF_TYPE_IEEE80211;
    info.connectionMonitorAvailable = AdapterGuid(best->AdapterName,info.interfaceGuid);
    if (info.prefix < 20 || info.prefix > 32) info.prefix = 24;
    info.localText = IpToString(info.local); info.gatewayText = IpToString(info.gateway);
    info.cidr = info.localText + L"/" + std::to_wstring(info.prefix);
    return true;
}

bool NetworkConnectionAvailable() {
    if(!g_network.connectionMonitorAvailable)return true;
    HANDLE client=nullptr;DWORD negotiatedVersion=0;
    bool wlanStateKnown=false,connected=false;
    if(g_network.wifi&&WlanOpenHandle(2,nullptr,&negotiatedVersion,&client)==ERROR_SUCCESS){
        PWLAN_INTERFACE_INFO_LIST interfaces=nullptr;
        DWORD status=WlanEnumInterfaces(client,nullptr,&interfaces);
        if(status==ERROR_SUCCESS&&interfaces){
            for(DWORD i=0;i<interfaces->dwNumberOfItems;++i){
                const WLAN_INTERFACE_INFO& item=interfaces->InterfaceInfo[i];
                if(IsEqualGUID(item.InterfaceGuid,g_network.interfaceGuid)){
                    wlanStateKnown=true;connected=item.isState==wlan_interface_state_connected;
                    break;
                }
            }
        }
        if(interfaces)WlanFreeMemory(interfaces);
        WlanCloseHandle(client,nullptr);
    }
    if(wlanStateKnown&&!connected)return false;

    ULONG bytes=16*1024;std::vector<unsigned char> buffer(bytes);
    ULONG flags=GAA_FLAG_INCLUDE_GATEWAYS|GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER;
    ULONG result=GetAdaptersAddresses(AF_INET,flags,nullptr,reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),&bytes);
    if(result==ERROR_BUFFER_OVERFLOW){buffer.resize(bytes);result=GetAdaptersAddresses(AF_INET,flags,nullptr,reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),&bytes);}
    if(result!=NO_ERROR)return false;
    for(auto* adapter=reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());adapter;adapter=adapter->Next){
        GUID guid{};
        if(!AdapterGuid(adapter->AdapterName,guid)||!IsEqualGUID(guid,g_network.interfaceGuid))continue;
        if(adapter->OperStatus!=IfOperStatusUp||!adapter->FirstUnicastAddress||!adapter->FirstGatewayAddress)return false;
        auto* local=reinterpret_cast<sockaddr_in*>(adapter->FirstUnicastAddress->Address.lpSockaddr);
        auto* gateway=reinterpret_cast<sockaddr_in*>(adapter->FirstGatewayAddress->Address.lpSockaddr);
        return local&&gateway&&local->sin_addr.s_addr&&gateway->sin_addr.s_addr;
    }
    return false;
}
bool ParseCidr(const std::wstring& text, uint32_t& network, uint32_t& mask, uint32_t& count) {
    auto slash = text.find(L'/'); if (slash == std::wstring::npos) return false;
    std::wstring ipText = text.substr(0, slash); wchar_t* end = nullptr;
    long prefix = wcstol(text.c_str() + slash + 1, &end, 10);
    if (end == text.c_str() + slash + 1 || *end || prefix < 20 || prefix > 32) return false;
    IN_ADDR address{}; if (InetPtonW(AF_INET, ipText.c_str(), &address) != 1) return false;
    uint32_t host = ntohl(address.s_addr); mask = (0xffffffffu << (32 - prefix));
    network = host & mask; count = prefix == 32 ? 1u : (1u << (32 - prefix));
    return count <= 4096u;
}
bool ParseScanRange(const std::wstring& input, uint32_t& first, uint32_t& last) {
    std::wstring text=Trim(input);uint32_t network=0,mask=0,count=0;
    if(text.find(L'/')!=std::wstring::npos){if(!ParseCidr(text,network,mask,count))return false;long prefix=wcstol(text.c_str()+text.find(L'/')+1,nullptr,10);first=(count==1||prefix>=31)?network:network+1;last=count==1?network:(prefix>=31?network+count-1:network+count-2);return true;}
    size_t dash=text.find(L'-');std::wstring left=dash==std::wstring::npos?text:text.substr(0,dash),right=dash==std::wstring::npos?text:text.substr(dash+1);IN_ADDR a{},b{};
    if(InetPtonW(AF_INET,Trim(left).c_str(),&a)!=1||InetPtonW(AF_INET,Trim(right).c_str(),&b)!=1)return false;
    first=ntohl(a.s_addr);last=ntohl(b.s_addr);if(first>last)std::swap(first,last);return last-first<5000u;
}
std::wstring ToOriginalRange(const std::wstring& cidr) {
    uint32_t network=0, mask=0, count=0;
    if (!ParseCidr(cidr, network, mask, count)) return L"";
    bool includeEdges = cidr.substr(cidr.find(L'/') + 1) >= L"31";
    uint32_t first = count == 1 || includeEdges ? network : network + 1;
    uint32_t last = count == 1 ? network : includeEdges ? network + count - 1 : network + count - 2;
    IN_ADDR a{}, b{}; a.s_addr=htonl(first); b.s_addr=htonl(last);
    return count == 1 ? IpToString(a) : IpToString(a) + L"-" + IpToString(b);
}
std::wstring NormalizeMac(const std::wstring& text) { return text; }
std::wstring LookupVendor(const unsigned char* mac, ULONG length) {
    if (!mac || length < 3) return L"";
    wchar_t module[MAX_PATH]{}; DWORD n = GetModuleFileNameW(nullptr, module, MAX_PATH);
    if (!n || n >= MAX_PATH) return L"";
    std::wstring path(module); path = path.substr(0, path.find_last_of(L"\\/")) + L"\\mac_interval_tree.txt";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER size{}; if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 8 * 1024 * 1024) { CloseHandle(file); return L""; }
    std::string bytes((size_t)size.QuadPart, '\0'); DWORD read=0; ReadFile(file,&bytes[0],(DWORD)bytes.size(),&read,nullptr); CloseHandle(file);
    wchar_t key[13]{}; swprintf_s(key,L"%02X%02X%02X%02X%02X%02X",mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
    std::string target; for(int i=0;i<12;++i) target.push_back((char)key[i]);
    std::wstring best; size_t bestPrefix=0,pos=0;
    while(pos<bytes.size()) {
        size_t eol=bytes.find('\n',pos); if(eol==std::string::npos)eol=bytes.size();
        if(eol-pos>=14) {
            size_t prefix=12,end=pos+12; while(prefix&&(bytes[end-1]=='F'||bytes[end-1]=='f'))--prefix;
            if((prefix==6||prefix==7||prefix==9)&&prefix>bestPrefix&&target.compare(0,prefix,bytes,pos,prefix)==0) {
                size_t sp=bytes.find(' ',pos); if(sp!=std::string::npos&&sp<eol) { best=Utf8ToWide(bytes.substr(sp+1,eol-sp-1)); bestPrefix=prefix; }
            }
        }
        pos=eol+1;
    }
    if(!best.empty())return Trim(best);
    const std::array<std::pair<const char*,const wchar_t*>,1> currentVendorAssignments={{{"A842A1",L"TP-Link Systems Inc"}}};
    for(const auto& assignment:currentVendorAssignments)if(target.compare(0,6,assignment.first,6)==0)return assignment.second;
    return L"";
}
std::wstring ServiceLabel(unsigned short port) {
    switch(port) {
    case 21:return L"FTP"; case 22:return L"SSH"; case 23:return L"Telnet"; case 25:return L"SMTP";
    case 53:return L"DNS"; case 80:return L"HTTP"; case 81:return L"HTTP-alt"; case 88:return L"Kerberos";
    case 110:return L"POP3"; case 135:return L"MS RPC"; case 139:return L"NetBIOS"; case 143:return L"IMAP";
    case 389:return L"LDAP"; case 443:return L"HTTPS"; case 445:return L"SMB"; case 465:return L"SMTPS";
    case 515:return L"LPR printer"; case 554:return L"RTSP"; case 587:return L"SMTP submission";
    case 631:return L"IPP printer"; case 636:return L"LDAPS"; case 902:return L"VMware";
    case 993:return L"IMAPS"; case 995:return L"POP3S"; case 1433:return L"Microsoft SQL";
    case 1723:return L"PPTP"; case 1883:return L"MQTT"; case 2000:return L"SCCP"; case 2049:return L"NFS";
    case 2869:return L"UPnP eventing"; case 3000:return L"Web service"; case 3306:return L"MySQL";
    case 3283:return L"Apple Remote Desktop"; case 3389:return L"RDP"; case 4899:return L"Radmin";
    case 5000:return L"UPnP/HTTP"; case 5001:return L"NAS HTTPS"; case 5555:return L"Android debug bridge";
    case 5357:return L"Web Services for Devices"; case 5432:return L"PostgreSQL"; case 5678:return L"MikroTik";
    case 5800:return L"VNC web"; case 5900:return L"VNC"; case 5901:return L"VNC display 1";
    case 5938:return L"TeamViewer"; case 5985:return L"WinRM"; case 5986:return L"WinRM HTTPS";
    case 6000:return L"X11 remote display"; case 62078:return L"Apple device control"; case 6379:return L"Redis";
    case 3689:case 5297:case 5298:return L"Prowise casting control";
    case 4660:return L"Prowise TCP/IP control"; case 664:return L"DASH / AMT HTTPS";
    case 7000:case 7100:return L"AirPlay"; case 8009:return L"Google Cast";
    case 7236:case 7250:return L"Miracast";
    case 8082:return L"Prowise Reflect WebSocket"; case 8085:return L"Prowise Reflect socket";
    case 16992:return L"Intel AMT HTTP"; case 16993:return L"Intel AMT HTTPS";
    case 16994:return L"Intel AMT redirection"; case 16995:return L"Intel AMT TLS redirection";
    case 8000:return L"HTTP-alt"; case 8008:return L"HTTP device service"; case 8080:return L"HTTP-alt";
    case 8081:return L"HTTP-alt"; case 8443:return L"HTTPS-alt"; case 8554:return L"RTSP-alt";
    case 8888:return L"HTTP-alt"; case 9090:return L"Web admin"; case 9100:return L"Raw printer";
    case 21115:case 21116:case 21117:case 21118:case 21119:return L"RustDesk remote control";
    default:return std::to_wstring(port);
    }
}
std::wstring ServicesText(const Device& d) {
    std::wstring text; for(auto port:d.ports){if(!text.empty())text+=L", ";text+=ServiceLabel(port);}
    return text;
}
bool HostedPageConflictsWithService(const std::vector<unsigned short>& ports,const std::wstring& url) {
    QUrl page(Q(url));if(!page.isValid()||page.host().isEmpty())return false;bool secure=page.scheme().compare(QStringLiteral("https"),Qt::CaseInsensitive)==0;unsigned short port=(unsigned short)page.port(secure?443:80);
    if(std::find(ports.begin(),ports.end(),port)==ports.end())return false;std::wstring service=ServiceLabel(port);std::transform(service.begin(),service.end(),service.begin(),towlower);
    return service.find(L"http")==std::wstring::npos&&service.find(L"web")==std::wstring::npos;
}
int ServiceCountForIp(const QString& ip) {if(ip.isEmpty())return 0;std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& device:g_devices)if(Q(device.ip)==ip)return (int)device.ports.size();return 0;}
bool HasPort(const Device& device,unsigned short port){return std::find(device.ports.begin(),device.ports.end(),port)!=device.ports.end();}
std::vector<unsigned short> ConfiguredPorts() {
    std::lock_guard<std::mutex> lock(g_settingsMutex);
    return std::vector<unsigned short>(g_enabledPorts.begin(),g_enabledPorts.end());
}
std::vector<unsigned short> SupplementalPorts() {
    std::vector<unsigned short> ports;
    if(g_lenovoDiscovery.load())ports.insert(ports.end(),{664,16992,16993,16994,16995});
    if(g_smartboardDiscovery.load())ports.insert(ports.end(),{4660,3689,5297,5298,554,7000,7100,7236,7250,8008,8009,8082,8085,8443});
    std::sort(ports.begin(),ports.end());ports.erase(std::unique(ports.begin(),ports.end()),ports.end());return ports;
}
std::vector<unsigned short> ScanPorts() {
    std::vector<unsigned short> ports=ConfiguredPorts(),supplemental=SupplementalPorts();
    ports.insert(ports.end(),supplemental.begin(),supplemental.end());std::sort(ports.begin(),ports.end());ports.erase(std::unique(ports.begin(),ports.end()),ports.end());return ports;
}
bool IsInferredName(const Device& device) {
    if(!IsValidDeviceName(device.name)||IsFallbackName(device.name,device.ip))return true;
    std::wstring name=Trim(device.name),vendor=Trim(device.vendor);auto lower=[](std::wstring value){std::transform(value.begin(),value.end(),value.begin(),towlower);return value;};
    std::wstring normalized=lower(name),vendorNormalized=lower(vendor);if(!vendorNormalized.empty()&&normalized==vendorNormalized)return true;
    const std::wstring suffix=L" device";if(normalized.size()>suffix.size()&&normalized.compare(normalized.size()-suffix.size(),suffix.size(),suffix)==0){std::wstring base=normalized.substr(0,normalized.size()-suffix.size());if(!vendorNormalized.empty()&&base==vendorNormalized)return true;for(unsigned short port:device.ports)if(base==lower(ServiceLabel(port)))return true;}
    for(unsigned short port:device.ports)if(normalized==lower(ServiceLabel(port)))return true;
    return false;
}
std::wstring InferDeviceType(const Device& d) {
    if(d.bluetooth)return L"Bluetooth device";
    if(d.ip==g_network.gatewayText)return L"Router / gateway";
    std::wstring identity=d.name+L" "+d.type+L" "+d.vendor;std::transform(identity.begin(),identity.end(),identity.begin(),towlower);
    if(identity.find(L"printer")!=std::wstring::npos||HasPort(d,515)||HasPort(d,631)||HasPort(d,9100))return L"Printer";
    if(HasPort(d,554)||HasPort(d,8554))return L"Camera / media device";
    if(!d.shares.empty()||HasPort(d,2049))return L"File server / NAS";
    return d.type.empty()?L"Network device":d.type;
}
std::wstring DetectOperatingSystem(const Device& d) {
    std::wstring identity=d.name+L" "+d.type+L" "+d.vendor+L" "+d.os;std::transform(identity.begin(),identity.end(),identity.begin(),towlower);
    if(identity.find(L"tvos")!=std::wstring::npos||identity.find(L"tv os")!=std::wstring::npos||identity.find(L"apple tv")!=std::wstring::npos||identity.find(L"appletv")!=std::wstring::npos)return g_osTvOS.load()?L"tvOS":L"";
    if(identity.find(L"watchos")!=std::wstring::npos||identity.find(L"watch os")!=std::wstring::npos||identity.find(L"apple watch")!=std::wstring::npos)return g_osWatchOS.load()?L"watchOS":L"";
    if(identity.find(L"chromeos")!=std::wstring::npos||identity.find(L"chrome os")!=std::wstring::npos||identity.find(L"chromebook")!=std::wstring::npos)return g_osChromeOS.load()?L"ChromeOS":L"";
    if(identity.find(L"harmonyos")!=std::wstring::npos||identity.find(L"harmony os")!=std::wstring::npos||identity.find(L"harmony")!=std::wstring::npos)return g_osHarmonyOS.load()?L"HarmonyOS":L"";
    if(identity.find(L"tizen")!=std::wstring::npos)return g_osTizen.load()?L"Tizen OS":L"";
    if(identity.find(L"fireos")!=std::wstring::npos||identity.find(L"fire os")!=std::wstring::npos||identity.find(L"fire tv")!=std::wstring::npos||identity.find(L"amazon fire")!=std::wstring::npos)return g_osFireOS.load()?L"Fire OS":L"";
    if(identity.find(L"wearos")!=std::wstring::npos||identity.find(L"wear os")!=std::wstring::npos)return g_osWearOS.load()?L"Wear OS":L"";
    if(identity.find(L"webos")!=std::wstring::npos||identity.find(L"web os")!=std::wstring::npos)return g_osWebOS.load()?L"webOS":L"";
    if(identity.find(L"freertos")!=std::wstring::npos||identity.find(L"free rtos")!=std::wstring::npos)return g_osFreeRTOS.load()?L"FreeRTOS":L"";
    if(identity.find(L"freebsd")!=std::wstring::npos||identity.find(L"free bsd")!=std::wstring::npos)return g_osFreeBSD.load()?L"FreeBSD":L"";
    if(identity.find(L"ios")!=std::wstring::npos||identity.find(L"iphone")!=std::wstring::npos||identity.find(L"ipad")!=std::wstring::npos||HasPort(d,62078))return g_osIOS.load()?L"iOS":L"";
    if(identity.find(L"macos")!=std::wstring::npos||identity.find(L"mac os")!=std::wstring::npos||identity.find(L"macbook")!=std::wstring::npos||identity.find(L"imac")!=std::wstring::npos||identity.find(L"macintosh")!=std::wstring::npos||identity.find(L"apple")!=std::wstring::npos||identity.find(L"bonjour")!=std::wstring::npos||HasPort(d,3283))return g_osMacOS.load()?L"macOS":L"";
    if(identity.find(L"windows")!=std::wstring::npos||HasPort(d,135)||HasPort(d,139)||HasPort(d,445)||HasPort(d,3389)||HasPort(d,5985)||HasPort(d,5986)||(d.ttl>100&&d.ttl<=128))return g_osWindows.load()?L"Windows":L"";
    if(identity.find(L"android")!=std::wstring::npos||identity.find(L"pixel")!=std::wstring::npos||identity.find(L"galaxy")!=std::wstring::npos||identity.find(L"chromecast")!=std::wstring::npos||identity.find(L"xiaomi")!=std::wstring::npos||identity.find(L"samsung")!=std::wstring::npos||HasPort(d,5555))return g_osAndroid.load()?L"Android":L"";
    if(identity.find(L"osmc")!=std::wstring::npos||identity.find(L"linux")!=std::wstring::npos||identity.find(L"raspberry")!=std::wstring::npos||identity.find(L"ubuntu")!=std::wstring::npos||identity.find(L"debian")!=std::wstring::npos||identity.find(L"synology")!=std::wstring::npos||identity.find(L"openwrt")!=std::wstring::npos||identity.find(L"dd-wrt")!=std::wstring::npos||identity.find(L"asuswrt")!=std::wstring::npos||identity.find(L"routeros")!=std::wstring::npos||identity.find(L"mikrotik")!=std::wstring::npos||identity.find(L"ubiquiti")!=std::wstring::npos||identity.find(L"opnsense")!=std::wstring::npos||identity.find(L"pfsense")!=std::wstring::npos)return g_osLinux.load()?L"Linux":L"";
    if(d.ttl>0&&d.ttl<=64)return g_osLinux.load()?L"Linux":L"";
    if(HasPort(d,22)||HasPort(d,2049))return g_osLinux.load()?L"Linux":L"";
    return L"";
}
std::wstring DisplayDeviceName(const Device& device) {
    if(!IsInferredName(device))return Trim(device.name);
    return device.ip;
}
void AddUnique(std::vector<std::wstring>& values,const std::vector<std::wstring>& additions){for(const auto& item:additions)if(std::find(values.begin(),values.end(),item)==values.end())values.push_back(item);}
QString PageUrl(const std::wstring& page);
QString PageRedirectUrl(const std::wstring& page);
int PageCode(const std::wstring& page);
QString CanonicalUrlKey(const QString& text) {
    QUrl url(text);if(!url.isValid()||url.host().isEmpty())return QString();
    url.setScheme(url.scheme().toLower());url.setHost(url.host().toLower());url.setFragment(QString());
    if((url.scheme()==QStringLiteral("http")&&url.port()==80)||(url.scheme()==QStringLiteral("https")&&url.port()==443))url.setPort(-1);
    if(url.path().isEmpty())url.setPath(QStringLiteral("/"));return url.toString(QUrl::NormalizePathSegments|QUrl::FullyEncoded);
}
QString CanonicalPageKey(const std::wstring& page) { QString redirected=PageRedirectUrl(page);return CanonicalUrlKey(redirected.isEmpty()?PageUrl(page):redirected); }
std::wstring HttpPageRecord(const std::wstring& url,const std::wstring& status,const std::wstring& finalUrl) {
    const std::wstring& effectiveUrl=finalUrl.empty()?url:finalUrl;
    return effectiveUrl+L" (HTTP "+status+L")";
}
void NormalizePageRecords(std::vector<std::wstring>& pages) {
    std::vector<std::wstring> unique;std::unordered_map<std::wstring,size_t> indices;
    for(const auto& page:pages){int code=PageCode(page);bool timeout=Q(page).contains(QStringLiteral("timeout"),Qt::CaseInsensitive);if((!code&&!timeout)||code==404)continue;QString redirected=PageRedirectUrl(page);std::wstring effective=redirected.isEmpty()?page:HttpPageRecord(redirected.toStdWString(),std::to_wstring(code),L"");QString keyText=CanonicalUrlKey(PageUrl(effective));if(keyText.isEmpty())continue;std::wstring key=keyText.toStdWString();auto found=indices.find(key);if(found==indices.end()){indices.emplace(key,unique.size());unique.push_back(std::move(effective));}else if(PageCode(unique[found->second])!=200&&code==200)unique[found->second]=std::move(effective);}
    pages=std::move(unique);
}
std::vector<unsigned short> ProbeOpenPorts(IN_ADDR address) {
    struct Probe { SOCKET socket; unsigned short port; };
    std::vector<Probe> pending; std::vector<unsigned short> open; fd_set writes; FD_ZERO(&writes);
    for(auto port:ScanPorts()) {
        SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP); if(s==INVALID_SOCKET)continue;
        u_long nonblocking=1; ioctlsocket(s,FIONBIO,&nonblocking);
        sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(port);
        int rc=connect(s,reinterpret_cast<sockaddr*>(&peer),sizeof(peer));
        if(rc==0){open.push_back(port);closesocket(s);continue;}
        int error=WSAGetLastError();
        if(error==WSAEWOULDBLOCK||error==WSAEINPROGRESS||error==WSAEALREADY){FD_SET(s,&writes);pending.push_back({s,port});}
        else closesocket(s);
    }
    if(!pending.empty()) {
        timeval tv{0,180000}; int ready=select(0,nullptr,&writes,nullptr,&tv);
        if(ready>0)for(const auto& p:pending)if(FD_ISSET(p.socket,&writes)){int e=1,n=sizeof(e);if(getsockopt(p.socket,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&n)==0&&e==0)open.push_back(p.port);}
    }
    for(const auto& p:pending)closesocket(p.socket);std::sort(open.begin(),open.end());return open;
}
bool PingHost(IN_ADDR address) {
    HANDLE handle=IcmpCreateFile();if(handle==INVALID_HANDLE_VALUE)return false;
    char payload='A';unsigned char reply[sizeof(ICMP_ECHO_REPLY)+16]{};DWORD count=IcmpSendEcho(handle,address.S_un.S_addr,&payload,1,nullptr,reply,sizeof(reply),180);
    IcmpCloseHandle(handle);return count>0;
}
bool PingHost(IN_ADDR address,HANDLE handle,unsigned char* ttlOut=nullptr) {
    if(handle==INVALID_HANDLE_VALUE)return false;char payload='A';unsigned char reply[sizeof(ICMP_ECHO_REPLY)+16]{};
    DWORD count=IcmpSendEcho(handle,address.S_un.S_addr,&payload,1,nullptr,reply,sizeof(reply),180);if(!count)return false;if(ttlOut)*ttlOut=reinterpret_cast<ICMP_ECHO_REPLY*>(reply)->Options.Ttl;return true;
}
bool ProbePresencePorts(IN_ADDR address,bool includeStandard=true) {
    std::vector<unsigned short> ports;if(includeStandard)ports={21,22,23,53,80,139,443,445,515,554,631,1883,2049,3389,5357,5985,9100};
    std::vector<unsigned short> supplemental=SupplementalPorts();ports.insert(ports.end(),supplemental.begin(),supplemental.end());
    std::sort(ports.begin(),ports.end());ports.erase(std::unique(ports.begin(),ports.end()),ports.end());
    std::vector<SOCKET> pending;fd_set writes;FD_ZERO(&writes);
    for(unsigned short port:ports){SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s==INVALID_SOCKET)continue;u_long nonblocking=1;ioctlsocket(s,FIONBIO,&nonblocking);sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(port);int rc=connect(s,reinterpret_cast<sockaddr*>(&peer),sizeof(peer));if(rc==0){closesocket(s);for(SOCKET item:pending)closesocket(item);return true;}int error=WSAGetLastError();if(error==WSAEWOULDBLOCK||error==WSAEINPROGRESS||error==WSAEALREADY){FD_SET(s,&writes);pending.push_back(s);}else closesocket(s);}
    bool found=false;if(!pending.empty()){timeval timeout{0,90000};if(select(0,nullptr,&writes,nullptr,&timeout)>0)for(SOCKET s:pending)if(FD_ISSET(s,&writes)){int error=1,length=sizeof(error);if(getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&length)==0&&error==0){found=true;break;}}}
    for(SOCKET s:pending)closesocket(s);return found;
}
std::wstring HostName(IN_ADDR address) {
    sockaddr_in sa{};sa.sin_family=AF_INET;sa.sin_addr=address;wchar_t host[NI_MAXHOST]{};
    return GetNameInfoW(reinterpret_cast<sockaddr*>(&sa),sizeof(sa),host,NI_MAXHOST,nullptr,0,NI_NAMEREQD)==0?host:L"";
}
std::wstring DnsReverseHostName(IN_ADDR address) {
    unsigned char octets[4]{};memcpy(octets,&address.s_addr,4);
    std::wstring query=std::to_wstring(octets[3])+L"."+std::to_wstring(octets[2])+L"."+std::to_wstring(octets[1])+L"."+std::to_wstring(octets[0])+L".in-addr.arpa";
    PDNS_RECORDW records=nullptr;DNS_STATUS status=DnsQuery_W(query.c_str(),DNS_TYPE_PTR,DNS_QUERY_STANDARD,nullptr,&records,nullptr);
    std::wstring name;
    if(status==0)for(PDNS_RECORDW record=records;record;record=record->pNext)if(record->wType==DNS_TYPE_PTR&&record->Data.PTR.pNameHost){
        name=Trim(record->Data.PTR.pNameHost);if(!name.empty())break;
    }
    if(records)DnsRecordListFree(records,DnsFreeRecordList);
    std::wstring lower=name;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);
    if(lower.size()>6&&lower.compare(lower.size()-6,6,L".local")==0)name.resize(name.size()-6);
    return IsValidDeviceName(name)&&!IsFallbackName(name,IpToString(address))?name:L"";
}
std::wstring ReadTcpGreeting(IN_ADDR address,unsigned short port) {
    SOCKET socketHandle=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(socketHandle==INVALID_SOCKET)return L"";
    u_long nonblocking=1;ioctlsocket(socketHandle,FIONBIO,&nonblocking);sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(port);
    int rc=connect(socketHandle,reinterpret_cast<sockaddr*>(&peer),sizeof(peer));if(rc==SOCKET_ERROR&&WSAGetLastError()!=WSAEWOULDBLOCK&&WSAGetLastError()!=WSAEINPROGRESS){closesocket(socketHandle);return L"";}
    fd_set writable;FD_ZERO(&writable);FD_SET(socketHandle,&writable);timeval connectTimeout{0,350000};if(select(0,nullptr,&writable,nullptr,&connectTimeout)<=0){closesocket(socketHandle);return L"";}
    int error=1,errorLength=sizeof(error);if(getsockopt(socketHandle,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&errorLength)!=0||error!=0){closesocket(socketHandle);return L"";}
    fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval readTimeout{0,350000};std::string bytes;
    if(select(0,&readable,nullptr,nullptr,&readTimeout)>0){char buffer[1024]{};int received=recv(socketHandle,buffer,sizeof(buffer)-1,0);if(received>0)bytes.assign(buffer,(size_t)received);}
    closesocket(socketHandle);if(bytes.empty())return L"";std::wstring value=Trim(Utf8ToWide(bytes));if(value.empty())return L"";size_t lineEnd=value.find_first_of(L"\r\n");if(lineEnd!=std::wstring::npos)value.resize(lineEnd);return Trim(value);
}
std::wstring BannerHostName(IN_ADDR address,const std::vector<unsigned short>& ports) {
    const unsigned short candidates[]={21,25,22};QRegularExpression hostname(QStringLiteral("\\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\b"));
    for(unsigned short port:candidates){if(std::find(ports.begin(),ports.end(),port)==ports.end())continue;std::wstring greeting=Trim(ReadTcpGreeting(address,port)),lower=greeting;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);if(lower.rfind(L"ssh-",0)==0)continue;QRegularExpressionMatch match=hostname.match(Q(greeting));if(match.hasMatch()){std::wstring name=match.captured(0).toStdWString();if(name.size()<128&&IsValidDeviceName(name))return name;}}
    return L"";
}
std::wstring SnmpSystemName(IN_ADDR address,bool description=false,DWORD timeoutMs=450) {
    using Bytes=std::vector<unsigned char>;
    auto appendLength=[](Bytes& out,size_t length){
        if(length<128){out.push_back((unsigned char)length);return;}
        unsigned char encoded[sizeof(size_t)]{};size_t count=0;
        while(length){encoded[count++]=(unsigned char)(length&0xff);length>>=8;}
        out.push_back((unsigned char)(0x80|count));while(count)out.push_back(encoded[--count]);
    };
    auto tlv=[&](unsigned char tag,const Bytes& value){Bytes out;out.push_back(tag);appendLength(out,value.size());out.insert(out.end(),value.begin(),value.end());return out;};
    auto integer=[&](long value){Bytes encoded;do{encoded.insert(encoded.begin(),(unsigned char)(value&0xff));value>>=8;}while(value>0);if(encoded.empty())encoded.push_back(0);if(encoded[0]&0x80)encoded.insert(encoded.begin(),0);return tlv(0x02,encoded);};
    auto add=[](Bytes& target,const Bytes& value){target.insert(target.end(),value.begin(),value.end());};
    long requestId=(long)(GetTickCount()&0x7fffffff);
    Bytes oid=description?Bytes{0x2b,0x06,0x01,0x02,0x01,0x01,0x01,0x00}:Bytes{0x2b,0x06,0x01,0x02,0x01,0x01,0x05,0x00};
    Bytes bindingValue;add(bindingValue,tlv(0x06,oid));add(bindingValue,tlv(0x05,Bytes{}));
    Bytes bindings;add(bindings,tlv(0x30,bindingValue));
    Bytes pduValue;add(pduValue,integer(requestId));add(pduValue,integer(0));add(pduValue,integer(0));add(pduValue,tlv(0x30,bindings));
    Bytes messageValue;add(messageValue,integer(0));add(messageValue,tlv(0x04,Bytes{'p','u','b','l','i','c'}));add(messageValue,tlv(0xa0,pduValue));
    Bytes request=tlv(0x30,messageValue);
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return L"";
    sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(161);
    if(sendto(socketHandle,(const char*)request.data(),(int)request.size(),0,reinterpret_cast<sockaddr*>(&peer),sizeof(peer))==SOCKET_ERROR){closesocket(socketHandle);return L"";}
    fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(timeoutMs/1000),(long)((timeoutMs%1000)*1000)};
    int ready=select(0,&readable,nullptr,nullptr,&timeout);unsigned char reply[4096]{};
    int received=ready>0?recvfrom(socketHandle,(char*)reply,sizeof(reply),0,nullptr,nullptr):SOCKET_ERROR;closesocket(socketHandle);
    if(received<2||reply[0]!=0x30)return L"";
    auto readTlv=[&](size_t& offset,size_t end,unsigned char& tag,size_t& valueStart,size_t& valueLength){
        if(offset+2>end)return false;tag=reply[offset++];unsigned char first=reply[offset++];
        if(first<0x80)valueLength=first;else{unsigned count=first&0x7f;if(count==0||count>sizeof(size_t)||offset+count>end)return false;valueLength=0;while(count--)valueLength=(valueLength<<8)|reply[offset++];}
        valueStart=offset;if(valueLength>end-offset)return false;offset+=valueLength;return true;
    };
    auto enter=[&](size_t& offset,size_t end,unsigned char expected,size_t& contentEnd){unsigned char tag;size_t start,length;if(!readTlv(offset,end,tag,start,length)||tag!=expected)return false;contentEnd=start+length;return true;};
    size_t cursor=0,messageEnd=0;if(!enter(cursor,(size_t)received,0x30,messageEnd))return L"";
    unsigned char tag;size_t start,length;
    if(!readTlv(cursor,messageEnd,tag,start,length)||tag!=0x02)return L"";
    if(!readTlv(cursor,messageEnd,tag,start,length)||tag!=0x04)return L"";
    size_t pduEnd=0;if(!enter(cursor,messageEnd,0xa2,pduEnd))return L"";
    for(int i=0;i<3;++i)if(!readTlv(cursor,pduEnd,tag,start,length)||tag!=0x02)return L"";
    size_t listEnd=0;if(!enter(cursor,pduEnd,0x30,listEnd))return L"";
    size_t bindingEnd=0;if(!enter(cursor,listEnd,0x30,bindingEnd))return L"";
    if(!readTlv(cursor,bindingEnd,tag,start,length)||tag!=0x06)return L"";
    if(!readTlv(cursor,bindingEnd,tag,start,length)||tag!=0x04||length==0)return L"";
    std::string value((const char*)reply+start,length);std::wstring name=Trim(Utf8ToWide(value));
    if(description){size_t end=name.find_first_of(L"\r\n");if(end!=std::wstring::npos)name.resize(end);if(name.size()>64)name.resize(64);}else if(name.size()>128)name.resize(128);return name;
}
std::wstring NetbiosName(IN_ADDR address,DWORD timeoutMs=350) {
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return L"";
    unsigned char request[50]{};USHORT transaction=(USHORT)GetTickCount();
    request[0]=(unsigned char)(transaction>>8);request[1]=(unsigned char)transaction;
    request[5]=1;request[12]=32;
    unsigned char wildcard[16]{};wildcard[0]='*';for(int i=1;i<15;++i)wildcard[i]=' ';wildcard[15]=0;
    for(int i=0;i<16;++i){request[13+i*2]=(unsigned char)('A'+((wildcard[i]>>4)&0x0F));request[14+i*2]=(unsigned char)('A'+(wildcard[i]&0x0F));}
    request[45]=0;request[46]=0;request[47]=0x21;request[48]=0;request[49]=1;
    sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(137);
    if(sendto(socketHandle,(const char*)request,sizeof(request),0,reinterpret_cast<sockaddr*>(&peer),sizeof(peer))==SOCKET_ERROR){closesocket(socketHandle);return L"";}
    fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(timeoutMs/1000),(long)((timeoutMs%1000)*1000)};
    int ready=select(0,&readable,nullptr,nullptr,&timeout);unsigned char reply[2048]{};
    int received=ready>0?recvfrom(socketHandle,(char*)reply,sizeof(reply),0,nullptr,nullptr):SOCKET_ERROR;closesocket(socketHandle);
    if(received<57||reply[0]!=request[0]||reply[1]!=request[1])return L"";
    unsigned answers=((unsigned)reply[6]<<8)|reply[7];if(!answers)return L"";size_t offset=12;
    if(offset>=(size_t)received)return L"";unsigned nameLength=reply[offset++];
    if(nameLength==0x20){offset+=nameLength+1;}else return L"";
    offset+=4;
    if(offset+2>(size_t)received)return L"";
    if((reply[offset]&0xC0)==0xC0)offset+=2;else return L"";
    if(offset+10>(size_t)received)return L"";
    unsigned type=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=8;
    unsigned dataLength=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=2;
    if(type!=0x21||offset+dataLength>(size_t)received||dataLength<1)return L"";
    size_t dataEnd=offset+dataLength;unsigned count=reply[offset++];for(unsigned item=0;item<count&&offset+18<=(size_t)received&&offset+18<=dataEnd;++item,offset+=18){
        unsigned suffix=reply[offset+15];unsigned flags=((unsigned)reply[offset+16]<<8)|reply[offset+17];
        if(suffix!=0||(flags&0x8000))continue;
        size_t nameLength=0;while(nameLength<15&&reply[offset+nameLength])++nameLength;
        std::wstring name=Trim(OemToWide(std::string((const char*)reply+offset,nameLength)));if(!name.empty())return name;
    }
    return L"";
}
bool ProbeDnsResponder(IN_ADDR address,DWORD timeoutMs=40) {
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return false;unsigned char query[64]{};USHORT id=(USHORT)GetTickCount();query[0]=(unsigned char)(id>>8);query[1]=(unsigned char)id;query[2]=1;query[5]=1;size_t offset=12;
    const char* labels[]={"example","com"};for(const char* label:labels){size_t length=strlen(label);query[offset++]=(unsigned char)length;memcpy(query+offset,label,length);offset+=length;}query[offset++]=0;query[offset++]=0;query[offset++]=1;query[offset++]=0;query[offset++]=1;
    sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(53);bool found=false;if(sendto(socketHandle,(const char*)query,(int)offset,0,reinterpret_cast<sockaddr*>(&peer),sizeof(peer))!=SOCKET_ERROR){fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(timeoutMs/1000),(long)((timeoutMs%1000)*1000)};if(select(0,&readable,nullptr,nullptr,&timeout)>0){unsigned char reply[2048]{};sockaddr_in source{};int sourceLength=sizeof(source);int received=recvfrom(socketHandle,(char*)reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&source),&sourceLength);found=received>=12&&source.sin_addr.s_addr==address.s_addr&&reply[0]==query[0]&&reply[1]==query[1]&&(reply[2]&0x80)!=0;}}
    closesocket(socketHandle);return found;
}
bool ProbeNtpResponder(IN_ADDR address,DWORD timeoutMs=40) {
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return false;unsigned char query[48]{};query[0]=0x1b;sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(123);bool found=false;
    if(sendto(socketHandle,(const char*)query,sizeof(query),0,reinterpret_cast<sockaddr*>(&peer),sizeof(peer))!=SOCKET_ERROR){fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(timeoutMs/1000),(long)((timeoutMs%1000)*1000)};if(select(0,&readable,nullptr,nullptr,&timeout)>0){unsigned char reply[256]{};sockaddr_in source{};int sourceLength=sizeof(source);int received=recvfrom(socketHandle,(char*)reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&source),&sourceLength);unsigned mode=received>0?(reply[0]&7):0;found=received>=48&&source.sin_addr.s_addr==address.s_addr&&(mode==4||mode==5);}}
    closesocket(socketHandle);return found;
}
bool ReadDnsName(const unsigned char* packet,size_t packetSize,size_t& offset,std::wstring& result,int depth=0) {
    if(depth>8)return false;size_t cursor=offset;bool jumped=false;result.clear();
    for(size_t steps=0;steps<128&&cursor<packetSize;++steps){unsigned char length=packet[cursor++];if(length==0){if(!jumped)offset=cursor;return true;}
        if((length&0xC0)==0xC0){if(cursor>=packetSize)return false;size_t pointer=((size_t)(length&0x3F)<<8)|packet[cursor++];if(pointer>=packetSize)return false;if(!jumped)offset=cursor;jumped=true;cursor=pointer;continue;}
        if(length&0xC0||cursor+length>packetSize)return false;if(!result.empty())result.push_back(L'.');result+=Utf8ToWide(std::string((const char*)packet+cursor,length));cursor+=length;if(!jumped)offset=cursor;
    }
    return false;
}
std::wstring MdnsReverseName(IN_ADDR address) {
    unsigned char octets[4]{};memcpy(octets,&address.s_addr,4);
    std::wstring query=std::to_wstring(octets[3])+L"."+std::to_wstring(octets[2])+L"."+std::to_wstring(octets[1])+L"."+std::to_wstring(octets[0])+L".in-addr.arpa";
    std::vector<unsigned char> request(12,0);USHORT transaction=(USHORT)GetTickCount();request[0]=(unsigned char)(transaction>>8);request[1]=(unsigned char)transaction;request[5]=1;size_t start=0;
    while(start<query.size()){size_t end=query.find(L'.',start);if(end==std::wstring::npos)end=query.size();size_t count=end-start;if(count==0||count>63)return L"";request.push_back((unsigned char)count);for(size_t i=start;i<end;++i)request.push_back((unsigned char)query[i]);start=end+1;}request.push_back(0);request.push_back(0);request.push_back(12);request.push_back(0x80);request.push_back(1);
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return L"";
    unsigned char ttl=1;setsockopt(socketHandle,IPPROTO_IP,IP_MULTICAST_TTL,reinterpret_cast<const char*>(&ttl),sizeof(ttl));
    sockaddr_in peer{};peer.sin_family=AF_INET;InetPtonW(AF_INET,L"224.0.0.251",&peer.sin_addr);peer.sin_port=htons(5353);
    if(sendto(socketHandle,(const char*)request.data(),(int)request.size(),0,reinterpret_cast<sockaddr*>(&peer),sizeof(peer))==SOCKET_ERROR){closesocket(socketHandle);return L"";}
    ULONGLONG deadline=GetTickCount64()+350;std::wstring found;
    while(GetTickCount64()<deadline){ULONGLONG remaining=deadline-GetTickCount64();fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(remaining/1000),(long)((remaining%1000)*1000)};if(select(0,&readable,nullptr,nullptr,&timeout)<=0)break;
        unsigned char reply[4096]{};sockaddr_in source{};int sourceLength=sizeof(source);int received=recvfrom(socketHandle,(char*)reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&source),&sourceLength);
        if(received<12||reply[0]!=request[0]||reply[1]!=request[1]||source.sin_addr.s_addr!=address.s_addr)continue;size_t offset=12;unsigned questions=((unsigned)reply[4]<<8)|reply[5],answers=((unsigned)reply[6]<<8)|reply[7],authority=((unsigned)reply[8]<<8)|reply[9],additional=((unsigned)reply[10]<<8)|reply[11];bool valid=true;
        for(unsigned i=0;i<questions;++i){std::wstring ignored;if(!ReadDnsName(reply,(size_t)received,offset,ignored)||offset+4>(size_t)received){valid=false;break;}offset+=4;}if(!valid)continue;
        unsigned records=answers+authority+additional;for(unsigned i=0;i<records;++i){std::wstring owner;if(!ReadDnsName(reply,(size_t)received,offset,owner)||offset+10>(size_t)received)break;unsigned type=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=8;unsigned length=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=2;if(offset+length>(size_t)received)break;
            if(type==12){size_t nameOffset=offset;std::wstring name;if(ReadDnsName(reply,(size_t)received,nameOffset,name)){std::wstring lower=name;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);size_t local=lower.rfind(L".local");if(local!=std::wstring::npos&&local+6==lower.size())name.resize(local);if(!name.empty()&&lower.find(L"in-addr.arpa")==std::wstring::npos){found=Trim(name);break;}}}offset+=length;
        }if(!found.empty())break;
    }
    closesocket(socketHandle);return found;
}
std::wstring LlmnrReverseName(IN_ADDR address) {
    unsigned char octets[4]{};memcpy(octets,&address.s_addr,4);
    std::wstring query=std::to_wstring(octets[3])+L"."+std::to_wstring(octets[2])+L"."+std::to_wstring(octets[1])+L"."+std::to_wstring(octets[0])+L".in-addr.arpa";
    std::vector<unsigned char> request(12,0);USHORT id=(USHORT)GetTickCount();request[0]=(unsigned char)(id>>8);request[1]=(unsigned char)id;request[5]=1;size_t start=0;
    while(start<query.size()){size_t end=query.find(L'.',start);if(end==std::wstring::npos)end=query.size();size_t count=end-start;if(count==0||count>63)return L"";request.push_back((unsigned char)count);for(size_t i=start;i<end;++i)request.push_back((unsigned char)query[i]);start=end+1;}request.push_back(0);request.push_back(0);request.push_back(12);request.push_back(0);request.push_back(1);
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return L"";sockaddr_in multicast{};multicast.sin_family=AF_INET;multicast.sin_port=htons(5355);InetPtonW(AF_INET,L"224.0.0.252",&multicast.sin_addr);
    if(sendto(socketHandle,(const char*)request.data(),(int)request.size(),0,reinterpret_cast<sockaddr*>(&multicast),sizeof(multicast))==SOCKET_ERROR){closesocket(socketHandle);return L"";}
    ULONGLONG deadline=GetTickCount64()+220;std::wstring found;
    while(GetTickCount64()<deadline){ULONGLONG remaining=deadline-GetTickCount64();fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(remaining/1000),(long)((remaining%1000)*1000)};if(select(0,&readable,nullptr,nullptr,&timeout)<=0)break;
        unsigned char reply[4096]{};sockaddr_in source{};int sourceLength=sizeof(source);int received=recvfrom(socketHandle,(char*)reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&source),&sourceLength);if(received<12||reply[0]!=request[0]||reply[1]!=request[1]||source.sin_addr.s_addr!=address.s_addr)continue;
        size_t offset=12;unsigned questions=((unsigned)reply[4]<<8)|reply[5],answers=((unsigned)reply[6]<<8)|reply[7];bool valid=true;for(unsigned i=0;i<questions;++i){std::wstring ignored;if(!ReadDnsName(reply,(size_t)received,offset,ignored)||offset+4>(size_t)received){valid=false;break;}offset+=4;}if(!valid)continue;
        for(unsigned i=0;i<answers;++i){std::wstring owner;if(!ReadDnsName(reply,(size_t)received,offset,owner)||offset+10>(size_t)received)break;unsigned type=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=8;unsigned length=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=2;if(offset+length>(size_t)received)break;if(type==12){size_t nameOffset=offset;std::wstring name;if(ReadDnsName(reply,(size_t)received,nameOffset,name)){size_t local=name.rfind(L".local");if(local!=std::wstring::npos&&local+6==name.size())name.resize(local);if(!name.empty()&&name.find(L"in-addr.arpa")==std::wstring::npos){found=name;break;}}}offset+=length;}
        if(!found.empty())break;
    }
    closesocket(socketHandle);return Trim(found);
}
std::wstring SmbServerName(IN_ADDR address) {
    std::wstring server=L"\\\\"+IpToString(address);SERVER_INFO_101* info=nullptr;
    if(NetServerGetInfo(const_cast<LPWSTR>(server.c_str()),101,reinterpret_cast<LPBYTE*>(&info))!=NERR_Success||!info)return L"";
    std::wstring name=info->sv101_name?info->sv101_name:L"";NetApiBufferFree(info);return Trim(name);
}
std::wstring HttpDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports);
std::wstring TlsCertificateDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports);
std::wstring ServiceGreetingDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports,unsigned short port);
std::wstring ResolveDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports,bool trySmb=false) {
    std::wstring name;
    if(g_nameNetbios.load()){name=NetbiosName(address);if(!name.empty())return name;}
    if(g_nameDns.load()){name=HostName(address);if(!name.empty())return name;name=DnsReverseHostName(address);if(!name.empty())return name;}
    if(g_nameLlmnr.load()){name=LlmnrReverseName(address);if(!name.empty())return name;}
    if(g_nameMdns.load()){name=MdnsReverseName(address);if(!name.empty())return name;}
    if(g_nameSnmp.load()){name=SnmpSystemName(address);if(!name.empty())return name;name=SnmpSystemName(address,true,90);if(!name.empty())return name;}
    if(g_nameSmb.load()&&trySmb){name=SmbServerName(address);if(!name.empty())return name;}
    if(g_hostnameDiscovery.load()){name=HttpDeviceName(address,ports);if(!name.empty())return name;name=TlsCertificateDeviceName(address,ports);if(!name.empty())return name;}
    if(g_nameBanners.load())for(unsigned short port:{(unsigned short)22,(unsigned short)21,(unsigned short)25}){name=ServiceGreetingDeviceName(address,ports,port);if(!name.empty())return name;}
    if(IpToString(address)==g_network.localText){wchar_t host[256]{};DWORD count=(DWORD)std::size(host);if(GetComputerNameExW(ComputerNameDnsHostname,host,&count))return host;}
    return L"";
}
std::vector<std::wstring> Split(const std::wstring& line, wchar_t delimiter) {
    std::vector<std::wstring> result; size_t start=0;
    while(start<=line.size()){size_t end=line.find(delimiter,start);if(end==std::wstring::npos)end=line.size();result.push_back(Trim(line.substr(start,end-start)));start=end+1;}
    return result;
}
std::wstring QuoteArg(const std::wstring& value) { return L"\""+value+L"\""; }
bool PauseGate() {
    if(!g_pauseRequested.load())return false;
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=g_connectionAutoPause.load()?(g_network.wifi?L"Wi-Fi connection lost. Scan paused until the connection returns.":L"Network connection lost. Scan paused until the connection returns."):L"Paused. Resume to repeat the interrupted scan step.";}
    PostMessageW(g_main,kScanStatusMessage,0,0);
    std::unique_lock<std::mutex> lock(g_pauseMutex);
    g_pauseCondition.wait(lock,[]{return !g_pauseRequested.load();});
    {std::lock_guard<std::mutex> dataLock(g_dataMutex);g_scanMessage=L"Resuming scan…";}
    PostMessageW(g_main,kScanStatusMessage,0,0);
    return true;
}
void UpdatePauseControl(bool paused) {
    QString tooltip=paused?QStringLiteral("Resume and repeat the interrupted step."):QStringLiteral("Pause the current scan.");
    if(g_connectionAutoPause.load())tooltip=g_network.wifi?QStringLiteral("Waiting for the Wi-Fi connection to return."):QStringLiteral("Waiting for the network connection to return.");
    if(g_pauseButton){if(g_pauseButton!=g_originalPauseButton)g_pauseButton->setText(paused?QStringLiteral("Resume"):QStringLiteral("Pause"));g_pauseButton->setToolTip(tooltip);g_pauseButton->setChecked(paused);}
    if(g_originalPauseButton&&g_originalPauseButton!=g_pauseButton)g_originalPauseButton->setToolTip(tooltip);
}
void MonitorNetworkConnection() {
    if(!g_network.connectionMonitorAvailable){g_connectionAvailable=true;return;}
    const bool connected=NetworkConnectionAvailable();
    g_connectionAvailable=connected;
    if(!g_scanning.load()||g_cancelRequested.load())return;
    if(!connected){
        if(!g_pauseRequested.exchange(true)){
            g_connectionAutoPause=true;
            {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=(g_network.wifi?L"Wi-Fi connection lost. Scan paused until the connection returns.":L"Network connection lost. Scan paused until the connection returns.");}
            UpdatePauseControl(true);PostMessageW(g_main,kScanStatusMessage,0,0);
        }
        return;
    }
    if(g_connectionAutoPause.exchange(false)){
        g_pauseReplay=true;g_pauseRequested=false;g_pauseCondition.notify_all();
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=(g_network.wifi?L"Wi-Fi connection restored. Resuming scan…":L"Network connection restored. Resuming scan…");}
        UpdatePauseControl(false);PostMessageW(g_main,kScanStatusMessage,0,0);
    }
}
void ToggleScanPause() {
    if(!g_scanning.load()||g_cancelRequested.load())return;
    bool paused=g_pauseRequested.load();
    if(paused&&g_network.connectionMonitorAvailable&&!g_connectionAvailable.load()){
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=(g_network.wifi?L"Wi-Fi connection lost. Scan will resume automatically when the connection returns.":L"Network connection lost. Scan will resume automatically when the connection returns.");}
        PostMessageW(g_main,kScanStatusMessage,0,0);return;
    }
    if(paused){g_connectionAutoPause=false;g_pauseRequested=false;g_pauseReplay=true;g_pauseCondition.notify_all();}
    else {g_connectionAutoPause=false;g_pauseRequested=true;}
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=paused?L"Resuming scan…":L"Pause requested. Finishing the current step…";}
    PostMessageW(g_main,kScanStatusMessage,0,0);
    UpdatePauseControl(!paused);
}
bool PauseOrCancelScan() {
    while(g_pauseRequested.load()&&!g_cancelRequested.load())PauseGate();
    return g_cancelRequested.load();
}
void RequestScanCancel() {
    if(!g_scanning.load()||g_cancelRequested.exchange(true))return;
    ++g_scanGeneration;
    g_pauseRequested=false;g_pauseReplay=false;g_connectionAutoPause=false;g_pauseCondition.notify_all();
    {std::lock_guard<std::mutex> lock(g_previewMutex);g_previewQueue.clear();}
    {std::lock_guard<std::mutex> lock(g_iconQueueMutex);g_iconQueue.clear();}
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=L"Stopping scan and clearing partial results…";}
    if(g_originalScanButton){g_originalScanButton->setText(QStringLiteral("Stopping…"));g_originalScanButton->setEnabled(false);}
    if(g_pauseButton)g_pauseButton->setEnabled(false);
    PostMessageW(g_main,kScanStatusMessage,0,0);
    CancelActiveScanProcesses();CancelActiveHttpRequests();
}
void InspectDeviceDetails(Device& device);
void InspectVendorDetails(Device& device);
bool IsGenericPageTitle(const std::wstring& title);
std::wstring HttpGetBody(const std::wstring& url,DWORD timeoutMs=1500,std::wstring* finalUrlOut=nullptr,std::wstring* statusOut=nullptr,size_t bodyLimit=1024*1024,bool allowUntrustedTls=false);
std::vector<unsigned char> HttpGetBytes(const std::wstring& url,std::wstring* finalUrlOut=nullptr);
std::wstring XmlTag(const std::wstring& xml,const std::wstring& tag);
std::vector<Device> DiscoverUpnpDevices();
std::vector<Device> DiscoverMdnsDevices();
std::vector<Device> DiscoverWsdDevices();

bool RunOriginalConsoleScanBatch(const std::wstring& inputRange,std::vector<Device>& devices,std::wstring& error) {
    if(g_cancelRequested.load())return false;
    std::wstring range=inputRange.find(L'/')==std::wstring::npos?inputRange:ToOriginalRange(inputRange);if(range.empty()){error=L"Enter an IPv4 CIDR range from /20 through /32.";return false;}
    wchar_t module[MAX_PATH]{};DWORD len=GetModuleFileNameW(nullptr,module,MAX_PATH);if(!len||len>=MAX_PATH){error=L"Could not locate the original scanner.";return false;}
    std::wstring appPath(module);std::wstring folder=appPath.substr(0,appPath.find_last_of(L"\\/"));
    std::wstring console=folder+L"\\advanced_ip_scanner_console.exe";
    wchar_t temp[MAX_PATH]{};DWORD t=GetTempPathW(MAX_PATH,temp);if(!t||t>=MAX_PATH){error=L"Could not locate a temporary folder.";return false;}
    std::wstring output=std::wstring(temp)+L"AIPS_"+std::to_wstring(GetCurrentProcessId())+L"_"+std::to_wstring(GetTickCount64())+L"_"+std::to_wstring(GetCurrentThreadId())+L"_scan.txt";
    std::wstring command=QuoteArg(console)+L" /r:"+QuoteArg(range)+L" /f:"+QuoteArg(output);
    std::vector<wchar_t> mutableCommand(command.begin(),command.end());mutableCommand.push_back(0);
    STARTUPINFOW startup{};startup.cb=sizeof(startup);startup.dwFlags=STARTF_USESHOWWINDOW;startup.wShowWindow=SW_HIDE;
    PROCESS_INFORMATION process{};
    if(!CreateProcessW(console.c_str(),mutableCommand.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,folder.c_str(),&startup,&process)){
        error=L"Could not start Advanced IP Scanner's original console engine.";return false;
    }
    {std::lock_guard<std::mutex> lock(g_activeScanProcessMutex);if(g_cancelRequested.load())TerminateProcess(process.hProcess,ERROR_CANCELLED);else g_activeScanProcesses.insert(process.hProcess);}
    DWORD wait=WaitForSingleObject(process.hProcess,INFINITE);
    {std::lock_guard<std::mutex> lock(g_activeScanProcessMutex);g_activeScanProcesses.erase(process.hProcess);}
    if(g_cancelRequested.load()){CloseHandle(process.hThread);CloseHandle(process.hProcess);DeleteFileW(output.c_str());error=L"Scan cancelled by user.";return false;}
    if(wait!=WAIT_OBJECT_0){CloseHandle(process.hThread);CloseHandle(process.hProcess);DeleteFileW(output.c_str());error=L"The original scanner process could not be collected for range "+range+L".";return false;}
    DWORD exitCode=1;GetExitCodeProcess(process.hProcess,&exitCode);CloseHandle(process.hThread);CloseHandle(process.hProcess);
    HANDLE file=CreateFileW(output.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(file==INVALID_HANDLE_VALUE){error=exitCode==0?L"The original scanner returned no result file.":L"The original scanner failed.";return false;}
    LARGE_INTEGER size{};if(!GetFileSizeEx(file,&size)||size.QuadPart>16*1024*1024){CloseHandle(file);DeleteFileW(output.c_str());error=L"The scan result file is invalid.";return false;}
    std::string bytes((size_t)size.QuadPart,'\0');DWORD read=0;ReadFile(file,&bytes[0],(DWORD)bytes.size(),&read,nullptr);CloseHandle(file);DeleteFileW(output.c_str());
    std::wstring text=Utf8ToWide(bytes);if(text.empty()&&!bytes.empty()){int count=MultiByteToWideChar(CP_ACP,0,bytes.data(),(int)bytes.size(),nullptr,0);text.resize(count);if(count)MultiByteToWideChar(CP_ACP,0,bytes.data(),(int)bytes.size(),&text[0],count);}
    std::wistringstream stream(text);std::wstring line;bool header=false;
    while(std::getline(stream,line)){
        auto fields=Split(line,L'|');if(fields.size()<9)continue;
        for(auto& field:fields)field=Trim(field);
        std::wstring status=fields[0];std::transform(status.begin(),status.end(),status.begin(),towupper);
        if(status.find(L"STATUS")!=std::wstring::npos){header=true;continue;}
        const bool online=status==L"ALIVE";
        const bool offline=status==L"DEAD"||status==L"UNKNOWN";
        if(!online&&!offline)continue;
        std::wstring mac=fields[8],normalizedMac=mac;std::transform(normalizedMac.begin(),normalizedMac.end(),normalizedMac.begin(),towupper);
        const bool hasReportedIdentity=!fields[1].empty()||(!normalizedMac.empty()&&normalizedMac!=L"00:00:00:00:00:00");
        if(!online&&!hasReportedIdentity)continue;
        Device d;d.name=fields[1];d.type=fields[2];d.os=fields[3];d.ip=fields[4];d.vendor=fields[7];d.mac=mac;d.online=online;d.observed=true;
        if(fields.size()>9)d.user=fields[9];
        IN_ADDR address{};if(InetPtonW(AF_INET,d.ip.c_str(),&address)!=1)continue;
        devices.push_back(std::move(d));
    }
    std::sort(devices.begin(),devices.end(),[](const Device&a,const Device&b){return IPv4Number(a.ip)<IPv4Number(b.ip);});
    std::vector<Device> unique;
    for(auto& d:devices){
        if(unique.empty()||unique.back().ip!=d.ip){unique.push_back(std::move(d));continue;}
        Device& existing=unique.back();if(existing.name.empty())existing.name=d.name;if(existing.type.empty())existing.type=d.type;if(existing.os.empty())existing.os=d.os;if(existing.mac.empty())existing.mac=d.mac;if(existing.vendor.empty())existing.vendor=d.vendor;if(existing.user.empty())existing.user=d.user;
    }
    devices=std::move(unique);
    for(auto& d:devices){
        IN_ADDR address{};if(InetPtonW(AF_INET,d.ip.c_str(),&address)!=1)continue;
        if(d.vendor.empty()&&!d.mac.empty()){
            unsigned char mac[6]{};unsigned int b[6]{};
            if(swscanf_s(d.mac.c_str(),L"%x:%x:%x:%x:%x:%x",&b[0],&b[1],&b[2],&b[3],&b[4],&b[5])==6){for(int i=0;i<6;++i)mac[i]=(unsigned char)b[i];d.vendor=LookupVendor(mac,6);}
        }
        if(d.name.empty())d.name=d.ip;
    }
    return exitCode==0;
}

std::wstring FormatRange(uint32_t first,uint32_t last) {
    IN_ADDR a{},b{};a.s_addr=htonl(first);b.s_addr=htonl(last);return first==last?IpToString(a):IpToString(a)+L"-"+IpToString(b);
}
void MergeDiscoveredDevices(const std::vector<Device>& found) {
    std::lock_guard<std::mutex> lock(g_dataMutex);
    for(const auto& item:found){auto existing=std::find_if(g_devices.begin(),g_devices.end(),[&](const Device& d){return d.ip==item.ip;});
        if(existing==g_devices.end()){Device added=item;NormalizePageRecords(added.pages);g_devices.push_back(std::move(added));continue;}
        if(IsInferredName(*existing)&&!IsInferredName(item))existing->name=item.name;
        if(existing->type.empty()||existing->type==L"Network device")existing->type=item.type;if(existing->os.empty())existing->os=item.os;
        if(existing->mac.empty())existing->mac=item.mac;if(existing->vendor.empty())existing->vendor=item.vendor;if(existing->model.empty())existing->model=item.model;if(existing->user.empty())existing->user=item.user;if(existing->printerInfo.empty())existing->printerInfo=item.printerInfo;if(existing->ttl==0)existing->ttl=item.ttl;
        AddUnique(existing->pages,item.pages);NormalizePageRecords(existing->pages);AddUnique(existing->shares,item.shares);AddUnique(existing->sharedFiles,item.sharedFiles);
        AddUnique(existing->detailLines,item.detailLines);
        for(auto port:item.ports)if(std::find(existing->ports.begin(),existing->ports.end(),port)==existing->ports.end())existing->ports.push_back(port);
        existing->online=existing->online||item.online;existing->observed=existing->observed||item.observed;existing->detailsScanned=existing->detailsScanned||item.detailsScanned;existing->portsScanned=existing->portsScanned||item.portsScanned;existing->type=InferDeviceType(*existing);
        std::sort(existing->ports.begin(),existing->ports.end());
    }
    std::sort(g_devices.begin(),g_devices.end(),[](const Device&a,const Device&b){return IPv4Number(a.ip)<IPv4Number(b.ip);});
}
size_t CountFoundInRange(uint32_t first,uint32_t last) {
    std::lock_guard<std::mutex> lock(g_dataMutex);size_t count=0;for(const auto& device:g_devices){if(!device.online)continue;uint32_t host=IPv4Number(device.ip);if(host>=first&&host<=last)++count;}return count;
}
void PublishScanPhase(int phase,const std::wstring& label,unsigned progress,unsigned total,uint32_t first,uint32_t last) {
    if(total==0)total=1;progress=std::min(progress,total);g_scanPhase=phase;g_scanProgress=progress;g_scanTotal=total;unsigned percent=(unsigned)(((uint64_t)progress*100u)/total);size_t found=CountFoundInRange(first,last);
    std::wstring message=L"Step "+std::to_wstring(phase)+L"/3: "+label+L" — "+std::to_wstring(percent)+L"% ("+std::to_wstring(progress)+L" / "+std::to_wstring(total)+L"); "+std::to_wstring(found)+L" devices found.";
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=std::move(message);}PostMessageW(g_main,kScanStatusMessage,0,0);
}
void EnrichDevice(Device& device) {
    IN_ADDR address{};if(InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)return;
    if(!device.online){
        if(g_optimizeSpeed.load())return;
        if(g_hostnameDiscovery.load()&&IsInferredName(device))device.name=ResolveDeviceName(address,device.ports,HasPort(device,445)||HasPort(device,139));
        if(device.vendor.empty()&&!device.mac.empty()){unsigned char mac[6]{};unsigned int b[6]{};if(swscanf_s(device.mac.c_str(),L"%x:%x:%x:%x:%x:%x",&b[0],&b[1],&b[2],&b[3],&b[4],&b[5])==6){for(int i=0;i<6;++i)mac[i]=(unsigned char)b[i];device.vendor=LookupVendor(mac,6);}}
        if(device.name.empty())device.name=device.ip;device.detailsScanned=true;return;
    }
    if(!device.portsScanned){if(!ScanPorts().empty())device.ports=ProbeOpenPorts(address);device.portsScanned=true;}
    std::sort(device.ports.begin(),device.ports.end());
    if(g_hostnameDiscovery.load()&&IsInferredName(device)){device.name=ResolveDeviceName(address,device.ports,HasPort(device,445)||HasPort(device,139));if(g_nameBanners.load()&&IsInferredName(device))device.name=BannerHostName(address,device.ports);}
    if(device.vendor.empty()&&!device.mac.empty()){
        unsigned char mac[6]{};unsigned int b[6]{};
        if(swscanf_s(device.mac.c_str(),L"%x:%x:%x:%x:%x:%x",&b[0],&b[1],&b[2],&b[3],&b[4],&b[5])==6){for(int i=0;i<6;++i)mac[i]=(unsigned char)b[i];device.vendor=LookupVendor(mac,6);}
    }
    if(g_hostedPageScan.load()||g_sharedFolderScan.load()||g_printerMetadataScan.load())InspectDeviceDetails(device);
    if(g_lenovoDiscovery.load()||g_smartboardDiscovery.load())InspectVendorDetails(device);
    device.type=InferDeviceType(device);device.online=true;device.detailsScanned=true;
}
void DiscoverHostsQuickly(uint32_t first,uint32_t last) {
    std::atomic<uint32_t> next{first};const unsigned workers=128;std::vector<std::thread> threads;threads.reserve(workers);
    for(unsigned i=0;i<workers;++i)threads.emplace_back([&](){
        HANDLE icmp=g_icmpDiscovery.load()?IcmpCreateFile():INVALID_HANDLE_VALUE;
        for(;;) {
            if(g_cancelRequested.load())break;uint32_t host=next.fetch_add(1);if(host>last)break;IN_ADDR address{};address.s_addr=htonl(host);unsigned char ttl=0;bool present=false;
            std::wstring reportedName;
            for(;;){if(PauseOrCancelScan())break;ttl=0;bool pinged=g_icmpDiscovery.load()&&PingHost(address,icmp,&ttl);present=pinged||((g_tcpPresenceDiscovery.load()||g_lenovoDiscovery.load()||g_smartboardDiscovery.load())&&ProbePresencePorts(address,g_tcpPresenceDiscovery.load()));
                if(!present&&g_udpDiscovery.load()){reportedName=NetbiosName(address,40);present=!reportedName.empty();if(!present){reportedName=SnmpSystemName(address,false,40);present=!reportedName.empty();}if(!present)present=ProbeDnsResponder(address,35);if(!present)present=ProbeNtpResponder(address,35);}
                if(!g_pauseRequested.load())break;}
            if(g_cancelRequested.load())break;
            if(present){Device device;device.ip=IpToString(address);device.name=reportedName.empty()?device.ip:reportedName;device.online=true;device.observed=true;device.ttl=ttl;device.type=InferDeviceType(device);
                MergeDiscoveredDevices({device});PostMessageW(g_main,kDevicesChangedMessage,0,0);}
            unsigned done=++g_scanProgress,total=g_scanTotal.load(),stride=std::max(1u,total/80u);if(done%stride==0||done>=total)PublishScanPhase(1,L"Discovering devices across the selected range",done,total,first,last);
        }
        if(icmp!=INVALID_HANDLE_VALUE)IcmpCloseHandle(icmp);
    });
    for(auto& thread:threads)thread.join();
}
void DiscoverArpNeighbors(uint32_t first,uint32_t last) {
    if(!g_arpDiscovery.load())return;PMIB_IPNET_TABLE2 table=nullptr;if(GetIpNetTable2(AF_INET,&table)!=NO_ERROR||!table)return;std::vector<Device> devices;
    for(ULONG i=0;i<table->NumEntries;++i){const MIB_IPNET_ROW2& row=table->Table[i];if(row.Address.si_family!=AF_INET)continue;if(row.State!=NlnsReachable&&row.State!=NlnsDelay&&row.State!=NlnsProbe&&row.State!=NlnsPermanent)continue;IN_ADDR address=row.Address.Ipv4.sin_addr;uint32_t host=ntohl(address.s_addr);if(host<first||host>last)continue;
        Device device;device.ip=IpToString(address);device.name=device.ip;device.online=true;device.observed=true;device.type=L"Network device";if(row.PhysicalAddressLength>=6){unsigned char mac[6]{};memcpy(mac,row.PhysicalAddress,sizeof(mac));wchar_t text[18]{};swprintf_s(text,L"%02X:%02X:%02X:%02X:%02X:%02X",mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);device.mac=text;device.vendor=LookupVendor(mac,6);}devices.push_back(std::move(device));
    }
    FreeMibTable(table);if(!devices.empty()){MergeDiscoveredDevices(devices);PostMessageW(g_main,kDevicesChangedMessage,0,0);}
}
std::wstring BluetoothAddressText(const BLUETOOTH_ADDRESS& address) {
    const ULONGLONG value=address.ullLong;wchar_t text[18]{};
    swprintf_s(text,L"%02X:%02X:%02X:%02X:%02X:%02X",
        (unsigned)((value>>40)&0xff),(unsigned)((value>>32)&0xff),(unsigned)((value>>24)&0xff),
        (unsigned)((value>>16)&0xff),(unsigned)((value>>8)&0xff),(unsigned)(value&0xff));
    return text;
}
size_t DiscoverBluetoothDevices() {
    if(!g_bluetoothScan.load()||g_cancelRequested.load())return 0;
    BLUETOOTH_DEVICE_SEARCH_PARAMS search{};search.dwSize=sizeof(search);
    search.fReturnAuthenticated=TRUE;search.fReturnRemembered=TRUE;search.fReturnUnknown=TRUE;search.fReturnConnected=TRUE;
    search.fIssueInquiry=TRUE;search.cTimeoutMultiplier=4;
    BLUETOOTH_DEVICE_INFO info{};info.dwSize=sizeof(info);
    HBLUETOOTH_DEVICE_FIND find=BluetoothFindFirstDevice(&search,&info);if(!find)return 0;
    size_t found=0;
    do {
        if(PauseOrCancelScan()||g_cancelRequested.load())break;
        std::wstring mac=BluetoothAddressText(info.Address);
        if(mac!=L"00:00:00:00:00:00") {
            Device device;device.bluetooth=true;device.ip=L"BT:"+mac;device.mac=mac;device.type=L"Bluetooth device";
            device.name=info.szName[0]?std::wstring(info.szName):mac;
            device.online=true;device.observed=true;device.detailsScanned=true;device.portsScanned=true;
            MergeDiscoveredDevices({device});PostMessageW(g_main,kDevicesChangedMessage,0,0);++found;
        }
        info={};info.dwSize=sizeof(info);
    } while(!g_cancelRequested.load()&&BluetoothFindNextDevice(find,&info));
    BluetoothFindDeviceClose(find);return found;
}
void EnrichPendingDevices(uint32_t first,uint32_t last) {
    std::vector<Device> pending;
    {
        std::lock_guard<std::mutex> lock(g_dataMutex);
        for(const auto& device:g_devices) {
            IN_ADDR address{};if(!device.online||device.detailsScanned||InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)continue;
            uint32_t host=ntohl(address.S_un.S_addr);if(host>=first&&host<=last)pending.push_back(device);
        }
    }
    if(pending.empty())return;
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=L"Checking names, services and shared folders for "+std::to_wstring(pending.size())+L" devices…";}
    PostMessageW(g_main,kScanStatusMessage,0,0);
    std::atomic<size_t> next{0};unsigned count=(unsigned)std::min<size_t>(8,pending.size());std::vector<std::thread> workers;workers.reserve(count);
    for(unsigned worker=0;worker<count;++worker)workers.emplace_back([&](){
        for(;;){if(PauseOrCancelScan())break;size_t index=next.fetch_add(1);if(index>=pending.size())break;Device details=pending[index];EnrichDevice(details);if(PauseOrCancelScan())break;if(g_pauseReplay.exchange(false)){details=pending[index];EnrichDevice(details);}if(PauseOrCancelScan())break;MergeDiscoveredDevices({details});PostMessageW(g_main,kDevicesChangedMessage,0,0);}
    });
    for(auto& worker:workers)worker.join();
}
bool RunOriginalConsoleScan(const std::wstring& cidr,std::wstring& error) {
    uint32_t first=0,last=0;if(!ParseScanRange(cidr,first,last)){error=L"Enter a valid IPv4 range or CIDR from /20 through /32.";return false;}
    constexpr uint32_t chunkSize=128;std::vector<AddressChunk> chunks;
    for(uint32_t begin=first;begin<=last;){uint32_t end=std::min(last,begin+chunkSize-1);chunks.push_back({begin,end});if(end==UINT32_MAX)break;begin=end+1;}
    if(chunks.empty()){error=L"No addresses are available in this range.";return false;}
    const unsigned addressCount=(unsigned)(last-first+1);g_scanTotal=addressCount;g_scanProgress=0;g_scanPhase=1;PublishScanPhase(1,L"Discovering devices across the selected range",0,addressCount,first,last);
    std::atomic<size_t> next{0};std::atomic<bool> anySuccess{false};std::atomic<unsigned> completed{0};std::mutex errorMutex;
    std::thread quickDiscovery([first,last](){DiscoverHostsQuickly(first,last);});
    std::thread identityDiscovery([first,last](){if(!g_upnpDiscovery.load())return;for(const auto& device:DiscoverUpnpDevices()){if(PauseOrCancelScan())break;IN_ADDR address{};if(InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)continue;uint32_t host=ntohl(address.S_un.S_addr);if(host<first||host>last)continue;MergeDiscoveredDevices({device});PostMessageW(g_main,kDevicesChangedMessage,0,0);}});
    std::thread mdnsDiscovery([first,last](){if(!g_mdnsDiscovery.load())return;for(const auto& device:DiscoverMdnsDevices()){if(PauseOrCancelScan())break;IN_ADDR address{};if(InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)continue;uint32_t host=ntohl(address.S_un.S_addr);if(host<first||host>last)continue;MergeDiscoveredDevices({device});PostMessageW(g_main,kDevicesChangedMessage,0,0);}});
    std::thread wsdDiscovery([first,last](){if(!g_wsdDiscovery.load())return;for(const auto& device:DiscoverWsdDevices()){if(PauseOrCancelScan())break;IN_ADDR address{};if(InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)continue;uint32_t host=ntohl(address.S_un.S_addr);if(host<first||host>last)continue;MergeDiscoveredDevices({device});PostMessageW(g_main,kDevicesChangedMessage,0,0);}});
    unsigned workerCount=g_useOriginalEngine.load()?(unsigned)std::min<size_t>(8,chunks.size()):0;std::vector<std::thread> workers;workers.reserve(workerCount);if(!g_useOriginalEngine.load())anySuccess=true;
    for(unsigned worker=0;worker<workerCount;++worker)workers.emplace_back([&](){
        for(;;){if(g_cancelRequested.load())break;size_t index=next.fetch_add(1);if(index>=chunks.size())break;if(PauseOrCancelScan())break;std::vector<Device> found;std::wstring chunkError;bool success=false;
            for(;;){if(g_cancelRequested.load())break;success=RunOriginalConsoleScanBatch(FormatRange(chunks[index].first,chunks[index].last),found,chunkError);if(g_cancelRequested.load()||!g_pauseRequested.load())break;found.clear();chunkError.clear();if(PauseOrCancelScan())break; }
            if(g_cancelRequested.load())break;
            if(success)anySuccess=true;if(!chunkError.empty()){std::lock_guard<std::mutex> lock(errorMutex);if(error.empty())error=chunkError;}
            if(!found.empty()){MergeDiscoveredDevices(found);PostMessageW(g_main,kDevicesChangedMessage,0,0);}
            ++completed;
        }
    });
    for(auto& worker:workers)worker.join();
    quickDiscovery.join();
    identityDiscovery.join();
    mdnsDiscovery.join();
    wsdDiscovery.join();
    if(g_cancelRequested.load()){error=L"Scan cancelled by user.";return false;}
    DiscoverArpNeighbors(first,last);
    if(g_bluetoothScan.load()&&!g_cancelRequested.load()){
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=L"Step 1/3: Discovering nearby Bluetooth devices…";}
        PostMessageW(g_main,kScanStatusMessage,0,0);
        const size_t bluetoothFound=DiscoverBluetoothDevices();
        if(g_cancelRequested.load()){error=L"Scan cancelled by user.";return false;}
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=L"Step 1/3: Bluetooth inquiry complete — "+std::to_wstring(bluetoothFound)+L" device records found.";}
        PostMessageW(g_main,kScanStatusMessage,0,0);
    }
    PublishScanPhase(1,L"Device discovery complete",addressCount,addressCount,first,last);
    if(!anySuccess&&error.empty())error=L"The original scanner did not complete any scan batches.";
    std::vector<Device> discovered;
    {
        std::lock_guard<std::mutex> lock(g_dataMutex);
        for(const auto& device:g_devices){IN_ADDR address{};if((!device.online&&g_optimizeSpeed.load())||device.detailsScanned||InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)continue;uint32_t host=ntohl(address.S_un.S_addr);if(host>=first&&host<=last)discovered.push_back(device);}
    }
    std::sort(discovered.begin(),discovered.end(),[](const Device& a,const Device& b){return a.ip<b.ip;});
    const unsigned detailTotal=(unsigned)std::max<size_t>(1,discovered.size());PublishScanPhase(2,L"Checking device names, services, shared folders and hosted pages",0,detailTotal,first,last);
    std::atomic<size_t> nextDetail{0};std::atomic<unsigned> completedDetails{0};unsigned detailWorkers=(unsigned)std::min<size_t>(32,discovered.size());std::vector<std::thread> detailThreads;detailThreads.reserve(detailWorkers);
    for(unsigned worker=0;worker<detailWorkers;++worker)detailThreads.emplace_back([&](){
        for(;;){if(g_cancelRequested.load())break;size_t index=nextDetail.fetch_add(1);if(index>=discovered.size())break;if(PauseOrCancelScan())break;Device details=discovered[index];EnrichDevice(details);if(g_cancelRequested.load())break;if(g_pauseRequested.load()){if(PauseOrCancelScan())break;details=discovered[index];EnrichDevice(details);}if(g_cancelRequested.load())break;MergeDiscoveredDevices({details});PostMessageW(g_main,kDevicesChangedMessage,0,0);
            unsigned done=++completedDetails;unsigned stride=std::max(1u,detailTotal/80u);if(done%stride==0||done>=detailTotal)PublishScanPhase(2,L"Checking device names, services, shared folders and hosted pages",done,detailTotal,first,last);
        }
    });
    for(auto& worker:detailThreads)worker.join();
    if(g_cancelRequested.load()){error=L"Scan cancelled by user.";return false;}
    if(discovered.empty())PublishScanPhase(2,L"Device details complete (no online devices)",1,1,first,last);
    const unsigned routerTotal=(g_checkBlockedUrls.load()?std::max(1u,std::min(1000u,g_trancoSiteLimit.load())):0)+2;PublishScanPhase(3,L"Checking router response, metadata and hosted pages",0,routerTotal,first,last);while(g_routerChecking.load()){if(PauseOrCancelScan())break;Sleep(25);}if(g_cancelRequested.load()){error=L"Scan cancelled by user.";return false;}bool expectedRouter=false;if(g_routerChecking.compare_exchange_strong(expectedRouter,true)){CheckRouter(first,last);g_routerChecking=false;PostMessageW(g_main,kRouterFinishedMessage,0,0);}if(g_cancelRequested.load()){error=L"Scan cancelled by user.";return false;}
    return anySuccess.load();
}

std::string StateJson() {
    std::lock_guard<std::mutex> lock(g_dataMutex);
    std::wstring status=g_scanMessage;
    std::wstring currentRange=g_scanRange.empty()?g_network.cidr:g_scanRange;
    size_t previewReady=0,previewPending=0;for(const auto& item:g_hostedPageMetadata){if(item.second.preview.isNull()){if(item.second.queued)++previewPending;}else ++previewReady;}
    std::string out="{\"running\":";out+=(g_scanning.load()?"true":"false");out+=",\"ready\":";out+=(g_extensionReady.load()?"true":"false");
    out+=",\"range\":\""+JsonEscape(currentRange)+"\",\"localIp\":\""+JsonEscape(g_network.localText)+"\",\"gateway\":\""+JsonEscape(g_network.gatewayText)+"\",\"currentTab\":\""+JsonEscape(g_uiTab.toStdWString())+"\",\"scanButtonHooked\":";out+=(g_originalScanButton?"true":"false");
    out+=",\"scanButtonText\":\""+JsonEscape(g_originalScanButtonText)+"\",\"scanButtonObjectName\":\""+JsonEscape(g_originalScanButtonName)+"\",\"rangeControlText\":\""+JsonEscape(g_originalRangeControlText)+"\",\"rangeControlObjectName\":\""+JsonEscape(g_originalRangeControlName)+"\"";
    out+=",\"scanButtonCurrentText\":\""+JsonEscape(g_scanButtonUiText)+"\",\"scanUiActive\":";out+=(g_scanUiActive.load()?"true":"false");out+=",\"bottomProgressVisible\":";out+=(g_bottomProgressVisible.load()?"true":"false");out+=",\"bottomProgressValue\":"+std::to_string(g_bottomProgressValue.load())+",\"bottomProgressMaximum\":"+std::to_string(g_bottomProgressMaximum.load());
    out+=",\"resultsViewClass\":\""+JsonEscape(g_resultsViewClass)+"\",\"resultsViewName\":\""+JsonEscape(g_resultsViewName)+"\",\"resultsViewAvailable\":";out+=(g_resultsViewAvailable.load()?"true":"false");out+=",\"sourceRows\":"+std::to_string(g_resultsSourceRows.load())+",\"resultsLastRow\":\""+JsonEscape(g_resultsLastRowPreview)+"\"";
    size_t bluetoothDeviceCount=std::count_if(g_devices.begin(),g_devices.end(),[](const Device& device){return device.bluetooth;});
    out+=",\"bluetoothScanningEnabled\":";out+=(g_bluetoothScan.load()?"true":"false");out+=",\"bluetoothDeviceCount\":"+std::to_string(bluetoothDeviceCount);
    out+=",\"deviceCount\":"+std::to_string(g_devices.size())+",\"resultsRows\":"+std::to_string(g_resultsProxyRows.load())+",\"resultsColumns\":"+std::to_string(g_resultsProxyColumns.load())+",\"resultsViewVisible\":"+(g_resultsWidgetVisible.load()?"true":"false")+",\"resultsVisibleRows\":"+std::to_string(g_resultsVisibleRows.load())+",\"showOfflineDevices\":"+(g_showOfflineDevices.load()?"true":"false")+",\"showTimedOutMapPages\":"+(g_showTimedOutMapPages.load()?"true":"false")+",\"ipSubnetSelected\":"+(g_useIpMask.load()?"true":"false")+",\"classCSelected\":"+(g_useClassC.load()?"true":"false")+",\"mapNodes\":"+std::to_string(g_mapNodeCount.load())+",\"mapConnectors\":"+std::to_string(g_mapConnectorCount.load())+",\"mapHostedPages\":"+std::to_string(g_mapPageCount.load())+",\"mapLockedNodes\":"+std::to_string(g_mapLockedNodeCount.load())+",\"mapPreviewReady\":"+std::to_string(previewReady)+",\"mapPreviewPending\":"+std::to_string(previewPending)+",\"mapLastMovedNode\":\""+JsonEscape(g_mapLastMovedNode)+"\",\"mapLastX\":"+std::to_string(g_mapLastX)+",\"mapLastY\":"+std::to_string(g_mapLastY)+",\"servicesChecked\":"+std::to_string(ScanPorts().size())+",\"connectionMonitored\":"+(g_network.connectionMonitorAvailable?"true":"false")+",\"connectionAvailable\":"+(g_connectionAvailable.load()?"true":"false")+",\"connectionAutoPaused\":"+(g_connectionAutoPause.load()?"true":"false")+",\"paused\":"+(g_pauseRequested.load()?"true":"false")+",\"progress\":"+std::to_string(g_scanProgress.load())+",\"total\":"+std::to_string(g_scanTotal.load())+",\"status\":\""+JsonEscape(status)+"\"}";
    return out;
}
std::string ResultsJson() {
    std::lock_guard<std::mutex> lock(g_dataMutex);std::string out="{\"running\":";out+=(g_scanning.load()?"true":"false");out+=",\"devices\":[";
    for(size_t i=0;i<g_devices.size();++i){
        const auto& d=g_devices[i];if(i)out+=",";
        if(d.bluetooth){out+="{\"ip\":\"\",\"bluetooth\":true,\"name\":\""+JsonEscape(DisplayDeviceName(d))+"\",\"mac\":\""+JsonEscape(d.mac)+"\"}";continue;}
        out+="{\"ip\":\""+JsonEscape(d.bluetooth?L"":d.ip)+"\",\"bluetooth\":"+(d.bluetooth?"true":"false")+",\"name\":\""+JsonEscape(DisplayDeviceName(d))+"\",\"nameInferred\":"+(IsInferredName(d)?"true":"false")+",\"online\":"+(d.online?"true":"false")+",\"type\":\""+JsonEscape(InferDeviceType(d))+"\",\"os\":\""+JsonEscape(DetectOperatingSystem(d))+"\",\"mac\":\""+JsonEscape(d.mac)+"\",\"company\":\""+JsonEscape(d.vendor)+"\",\"model\":\""+JsonEscape(d.model)+"\",\"printerInfo\":\""+JsonEscape(d.printerInfo)+"\",\"deviceDetails\":[";
        for(size_t p=0;p<d.detailLines.size();++p){if(p)out+=",";out+="\""+JsonEscape(d.detailLines[p])+"\"";}
        out+="],\"services\":[";for(size_t p=0;p<d.ports.size();++p){if(p)out+=",";out+="{\"port\":"+std::to_string(d.ports[p])+",\"name\":\""+JsonEscape(ServiceLabel(d.ports[p]))+"\"}";}
        out+="],\"pages\":[";for(size_t p=0;p<d.pages.size();++p){if(p)out+=",";out+="\""+JsonEscape(d.pages[p])+"\"";}
        out+="],\"shares\":[";for(size_t p=0;p<d.shares.size();++p){if(p)out+=",";out+="\""+JsonEscape(d.shares[p])+"\"";}
        out+="],\"sharedFiles\":[";for(size_t p=0;p<d.sharedFiles.size();++p){if(p)out+=",";out+="\""+JsonEscape(d.sharedFiles[p])+"\"";}out+="]}";
    }
    out+="]}";return out;
}
std::string RouterJson() {
    std::lock_guard<std::mutex> lock(g_dataMutex);std::string out="{\"checking\":";out+=(g_routerChecking.load()?"true":"false");out+=",\"status\":\""+JsonEscape(g_routerCheckStatus)+"\",\"gateway\":\""+JsonEscape(g_network.gatewayText)+"\",\"company\":\""+JsonEscape(g_routerVendor)+"\",\"model\":\""+JsonEscape(g_routerModel)+"\",\"responseTime\":\""+JsonEscape(g_routerResponseTime)+"\",\"mac\":\""+JsonEscape(g_routerMac)+"\",\"metadata\":[";
    for(size_t i=0;i<g_routerMetadata.size();++i){if(i)out+=",";out+="\""+JsonEscape(g_routerMetadata[i])+"\"";}
    out+="],\"blockedCheckEnabled\":";out+=(g_checkBlockedUrls.load()?"true":"false");out+=",\"requestedSiteCount\":";out+=std::to_string(g_trancoSiteLimit.load());out+=",\"blockedPages\":[";
    for(size_t i=0;i<g_routerAccessChecks.size();++i){if(i)out+=",";out+="\""+JsonEscape(g_routerAccessChecks[i])+"\"";}out+="],\"trancoVersion\":\""+JsonEscape(g_routerSiteListVersion)+"\",\"siteProgress\":"+std::to_string(g_routerSiteCheckProgress.load())+",\"siteTotal\":"+std::to_string(g_routerSiteCheckTotal.load())+",\"siteTimeouts\":"+std::to_string(g_routerSiteTimeoutCount.load())+",\"siteBlocked\":"+std::to_string(g_routerSiteBlockedCount.load())+",\"siteChecking\":"+(g_routerSiteCheckRunning.load()?"true":"false")+",\"pages\":[";
    for(size_t i=0;i<g_routerPages.size();++i){if(i)out+=",";out+="\""+JsonEscape(g_routerPages[i])+"\"";}out+="]}";return out;
}

void RefreshPrinterTable();
void OpenMapLink(const QString& url);
QString ResultsFooterText() {
    unsigned alive=0,dead=0;{std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& device:g_devices)device.online?++alive:++dead;}
    return QStringLiteral("%1 alive, %2 dead, 0 unknown").arg(alive).arg(dead);
}
void UpdateResultsFooter() {
    if(!g_mainWidget)return;QString footer=ResultsFooterText();for(auto* label:g_mainWidget->findChildren<QLabel*>()){QString value=label->text().toLower();if(value.contains(QStringLiteral("alive"))&&value.contains(QStringLiteral("dead"))&&value.contains(QStringLiteral("unknown"))){label->clear();label->hide();}}if(g_statusBar&&!g_scanning.load())g_statusBar->showMessage(footer);
}
void RefreshTable() {
    if(g_servicesProxy){g_servicesProxy->Refresh();if(g_resultsSortProxy)g_resultsSortProxy->invalidateFilter();g_resultsProxyRows=(unsigned)(g_resultsSortProxy?g_resultsSortProxy->rowCount():g_servicesProxy->rowCount());g_resultsProxyColumns=(unsigned)(g_resultsSortProxy?g_resultsSortProxy->columnCount():g_servicesProxy->columnCount());g_resultsSourceRows=(unsigned)g_servicesProxy->SourceRowCount();}
    g_resultsViewAvailable=(g_resultsView!=nullptr);std::wstring preview;
    if(g_resultsView){if(g_servicesProxy&&g_servicesProxy->rowCount()>0){int row=g_servicesProxy->rowCount()-1;QStringList values;for(int column=0;column<g_servicesProxy->columnCount();++column)values.push_back(g_servicesProxy->data(g_servicesProxy->index(row,column),Qt::DisplayRole).toString());preview=values.join(QStringLiteral(" | ")).toStdWString();}g_resultsView->doItemsLayout();if(auto* scroll=g_resultsView->verticalScrollBar())scroll->setValue(scroll->minimum());g_resultsView->viewport()->update();QRect viewportRect=g_resultsView->viewport()->rect();unsigned visibleRows=0;QAbstractItemModel* model=g_resultsView->model();if(model)for(int row=0;row<model->rowCount()&&visibleRows<10000;++row)if(g_resultsView->visualRect(model->index(row,0)).intersects(viewportRect))++visibleRows;g_resultsVisibleRows=visibleRows;g_resultsWidgetVisible=g_resultsView->isVisibleTo(g_resultsPage)&&g_resultsView->viewport()->isVisible();}
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_resultsLastRowPreview=std::move(preview);}
    UpdateResultsFooter();
    RefreshPrinterTable();
}
std::wstring InstalledPrinterQueueForAddress(const Device& device) {
    DWORD needed=0,count=0;EnumPrintersW(PRINTER_ENUM_LOCAL|PRINTER_ENUM_CONNECTIONS,nullptr,2,nullptr,0,&needed,&count);
    if(!needed)return L"";std::vector<unsigned char> bytes(needed);
    if(!EnumPrintersW(PRINTER_ENUM_LOCAL|PRINTER_ENUM_CONNECTIONS,nullptr,2,bytes.data(),needed,&needed,&count))return L"";
    auto lower=[](std::wstring value){std::transform(value.begin(),value.end(),value.begin(),towlower);return value;};
    const std::wstring ip=lower(device.ip),name=lower(device.name);
    auto* entries=reinterpret_cast<PRINTER_INFO_2W*>(bytes.data());
    for(DWORD i=0;i<count;++i){std::wstring printer=entries[i].pPrinterName?entries[i].pPrinterName:L"",port=entries[i].pPortName?entries[i].pPortName:L"";std::wstring lprinter=lower(printer),lport=lower(port);
        if(lport.find(ip)!=std::wstring::npos||lprinter.find(ip)!=std::wstring::npos||(!IsFallbackName(device.name,device.ip)&&lprinter.find(name)!=std::wstring::npos))return printer;
    }
    return L"";
}
void PrintSelectedPrinterFile() {
    if(!g_printerTable||!g_mainWidget)return;QModelIndexList selected=g_printerTable->selectionModel()->selectedRows();if(selected.isEmpty()){QMessageBox::information(g_mainWidget,QStringLiteral("Print"),QStringLiteral("Select a printer first."));return;}
    int row=selected.front().row();QTableWidgetItem* item=g_printerTable->item(row,0);if(!item)return;QString ip=item->data(Qt::UserRole).toString();Device device;
    {std::lock_guard<std::mutex> lock(g_dataMutex);auto found=std::find_if(g_devices.begin(),g_devices.end(),[&](const Device& candidate){return Q(candidate.ip)==ip;});if(found==g_devices.end())return;device=*found;}
    QString file=QFileDialog::getOpenFileName(g_mainWidget,QStringLiteral("Choose a document or image"),QString(),QStringLiteral("Documents and images (*.pdf *.xps *.doc *.docx *.rtf *.txt *.png *.jpg *.jpeg *.bmp *.tif *.tiff);;All files (*)"));if(file.isEmpty())return;
    std::wstring queue=InstalledPrinterQueueForAddress(device);if(queue.empty()){QMessageBox::information(g_mainWidget,QStringLiteral("Printer not installed"),QStringLiteral("No Windows print queue is associated with %1. Add this printer in Windows, then rescan before printing.").arg(ip));return;}
    std::wstring filePath=file.toStdWString(),arguments=L"\""+queue+L"\"";HINSTANCE result=ShellExecuteW(nullptr,L"printto",filePath.c_str(),arguments.c_str(),nullptr,SW_SHOWNORMAL);
    if(reinterpret_cast<INT_PTR>(result)<=32)QMessageBox::warning(g_mainWidget,QStringLiteral("Could not print"),QStringLiteral("Windows could not send this file to %1. Confirm that the printer is installed and that its associated application supports printing.").arg(Q(queue)));
}
void OpenSelectedPrinterPage() {
    if(!g_printerTable||!g_mainWidget)return;QModelIndexList selected=g_printerTable->selectionModel()->selectedRows();if(selected.isEmpty()){QMessageBox::information(g_mainWidget,QStringLiteral("Printer page"),QStringLiteral("Select a printer first."));return;}
    QTableWidgetItem* item=g_printerTable->item(selected.front().row(),0);if(!item)return;QString ip=item->data(Qt::UserRole).toString();Device device;
    {std::lock_guard<std::mutex> lock(g_dataMutex);auto found=std::find_if(g_devices.begin(),g_devices.end(),[&](const Device& candidate){return Q(candidate.ip)==ip;});if(found==g_devices.end())return;device=*found;}
    QString url;for(const auto& page:device.pages){int code=PageCode(page);if(code>=200&&code<400){url=PageUrl(page);break;}if(url.isEmpty()&&(code==401||code==403))url=PageUrl(page);}
    if(url.isEmpty())url=HasPort(device,443)?QStringLiteral("https://")+ip+QLatin1Char('/'):QStringLiteral("http://")+ip+QLatin1Char('/');OpenMapLink(url);
}
void RefreshPrinterTable() {
    if(!g_printerTable)return;std::vector<Device> devices;{std::lock_guard<std::mutex> lock(g_dataMutex);devices=g_devices;}
    std::sort(devices.begin(),devices.end(),[](const Device&a,const Device&b){return IPv4Number(a.ip)<IPv4Number(b.ip);});g_printerTable->setSortingEnabled(false);g_printerTable->setRowCount(0);
    for(const auto& device:devices){if(!g_showOfflineDevices.load()&&!device.online)continue;if(InferDeviceType(device)!=L"Printer")continue;int row=g_printerTable->rowCount();g_printerTable->insertRow(row);
        QString status=device.online?QStringLiteral("Online"):QStringLiteral("Offline");QString name=Q(DisplayDeviceName(device));
        const QStringList values={status,name,Q(device.ip),Q(device.vendor),Q(DetectOperatingSystem(device)),Q(ServicesText(device)),Q(device.printerInfo)};
        for(int column=0;column<values.size();++column){auto* cell=new QTableWidgetItem(values[column]);cell->setFlags(cell->flags()&~Qt::ItemIsEditable);if(column==0){cell->setForeground(device.online?QBrush(QColor(30,137,72)):QBrush(QColor(190,55,55)));if(device.online){QFont font=cell->font();font.setBold(true);cell->setFont(font);}cell->setData(Qt::UserRole,Q(device.ip));}g_printerTable->setItem(row,column,cell);}
    }
    if(g_printToPrinterButton)g_printToPrinterButton->setEnabled(g_printerTable->rowCount()>0);
    if(g_openPrinterPageButton)g_openPrinterPageButton->setEnabled(g_printerTable->rowCount()>0);
}
void UpdateScanProgressUi(bool scanning) {
    std::wstring buttonText=g_cancelRequested.load()?L"Stopping…":(scanning?L"Stop":g_originalScanButtonText);{std::lock_guard<std::mutex> lock(g_dataMutex);g_scanButtonUiText=buttonText;}
    const bool scanButtonEnabled=!g_cancelRequested.load();
    if(g_originalScanButton){g_originalScanButton->setText(Q(buttonText));g_originalScanButton->setEnabled(scanButtonEnabled);}
    if(g_globalScanButton){g_globalScanButton->setText(Q(buttonText));g_globalScanButton->setEnabled(scanButtonEnabled);}
    if(g_clearScanButton)g_clearScanButton->setEnabled(!scanning);
    unsigned progress=g_scanProgress.load(),total=g_scanTotal.load();g_scanUiActive=scanning;g_bottomProgressVisible=(scanning&&g_scanProgressBar);g_bottomProgressValue=scanning?std::min(progress,total):0;g_bottomProgressMaximum=scanning?total:0;
    std::wstring message;{std::lock_guard<std::mutex> lock(g_dataMutex);message=g_scanMessage;}
    if(g_scanProgressWidget)g_scanProgressWidget->setVisible(scanning);if(g_scanProgressLabel)g_scanProgressLabel->setText(scanning?Q(message):QStringLiteral("Ready"));
    if(g_scanProgressBar){g_scanProgressBar->setVisible(scanning);if(scanning){unsigned percent=total?(unsigned)(((uint64_t)std::min(progress,total)*100u)/total):0;g_scanProgressBar->setRange(0,100);g_scanProgressBar->setValue((int)percent);g_scanProgressBar->setFormat(QStringLiteral("%p%"));g_scanProgressBar->setToolTip(QString::number(percent)+QStringLiteral("%"));}else{g_scanProgressBar->setRange(0,100);g_scanProgressBar->setValue(0);g_scanProgressBar->setFormat(QStringLiteral("%p%"));}}
    if(g_statusBar){g_statusBar->setVisible(scanning||!g_createdStatusBar);if(scanning)g_statusBar->clearMessage();else g_statusBar->showMessage(ResultsFooterText());}
}
void ShowTelnetSession(const QString& host,unsigned short port) {
    SOCKET socketHandle=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(socketHandle==INVALID_SOCKET){QMessageBox::warning(g_mainWidget,QStringLiteral("Telnet"),QStringLiteral("Could not create a network connection."));return;}
    sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_port=htons(port);if(InetPtonW(AF_INET,host.toStdWString().c_str(),&peer.sin_addr)!=1){closesocket(socketHandle);return;}
    u_long nonblocking=1;ioctlsocket(socketHandle,FIONBIO,&nonblocking);int connected=connect(socketHandle,reinterpret_cast<sockaddr*>(&peer),sizeof(peer));if(connected==SOCKET_ERROR){int error=WSAGetLastError();if(error!=WSAEWOULDBLOCK&&error!=WSAEINPROGRESS){closesocket(socketHandle);QMessageBox::information(g_mainWidget,QStringLiteral("Telnet"),QStringLiteral("Could not connect to %1:%2.").arg(host).arg(port));return;}fd_set writable;FD_ZERO(&writable);FD_SET(socketHandle,&writable);timeval timeout{1,0};if(select(0,nullptr,&writable,nullptr,&timeout)<=0){closesocket(socketHandle);QMessageBox::information(g_mainWidget,QStringLiteral("Telnet"),QStringLiteral("Connection to %1:%2 timed out.").arg(host).arg(port));return;}int socketError=0,socketErrorLength=sizeof(socketError);if(getsockopt(socketHandle,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&socketError),&socketErrorLength)!=0||socketError){closesocket(socketHandle);QMessageBox::information(g_mainWidget,QStringLiteral("Telnet"),QStringLiteral("Could not connect to %1:%2.").arg(host).arg(port));return;}}
    QDialog dialog(g_mainWidget);dialog.setWindowTitle(QStringLiteral("Telnet — %1:%2").arg(host).arg(port));dialog.resize(720,460);auto* layout=new QVBoxLayout(&dialog);auto* status=new QLabel(QStringLiteral("Connected. Telnet traffic is unencrypted."),&dialog);layout->addWidget(status);auto* output=new QPlainTextEdit(&dialog);output->setReadOnly(true);output->setLineWrapMode(QPlainTextEdit::NoWrap);layout->addWidget(output,1);auto* inputRow=new QHBoxLayout();auto* input=new QLineEdit(&dialog);input->setPlaceholderText(QStringLiteral("Type a command or message and press Enter"));auto* sendButton=new QPushButton(QStringLiteral("Send"),&dialog);inputRow->addWidget(input,1);inputRow->addWidget(sendButton);layout->addLayout(inputRow);auto* closeButton=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);QObject::connect(closeButton,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);layout->addWidget(closeButton);
    auto* activeSocket=new SOCKET(socketHandle);auto* poll=new QTimer(&dialog);poll->setInterval(60);std::shared_ptr<int> telnetState=std::make_shared<int>(0);QObject::connect(&dialog,&QDialog::finished,&dialog,[activeSocket](){if(*activeSocket!=INVALID_SOCKET){closesocket(*activeSocket);*activeSocket=INVALID_SOCKET;}delete activeSocket;});QObject::connect(poll,&QTimer::timeout,output,[activeSocket,output,status,telnetState](){if(!activeSocket||*activeSocket==INVALID_SOCKET)return;for(int tries=0;tries<8;++tries){unsigned char bytes[4096]{};int received=recv(*activeSocket,reinterpret_cast<char*>(bytes),sizeof(bytes),0);if(received==0){status->setText(QStringLiteral("The remote host closed the connection."));return;}if(received<0){int error=WSAGetLastError();if(error==WSAEWOULDBLOCK)break;status->setText(QStringLiteral("Connection ended (%1)." ).arg(error));return;}std::string visible;std::vector<unsigned char> reply;for(int i=0;i<received;++i){unsigned char ch=bytes[i];if(*telnetState==0){if(ch==255)*telnetState=1;else visible.push_back((char)ch);}else if(*telnetState==1){if(ch==255){visible.push_back((char)255);*telnetState=0;}else if(ch==251||ch==253){reply.push_back(255);reply.push_back(ch==253?252:254);*telnetState=2;}else if(ch==250)*telnetState=3;else *telnetState=0;}else if(*telnetState==2){reply.push_back(ch);*telnetState=0;}else if(*telnetState==3){if(ch==255)*telnetState=4;}else if(*telnetState==4){*telnetState=ch==240?0:3;}}if(!reply.empty())send(*activeSocket,reinterpret_cast<const char*>(reply.data()),(int)reply.size(),0);if(!visible.empty()){QString text=QString::fromUtf8(visible.data(),(int)visible.size());output->moveCursor(QTextCursor::End);output->insertPlainText(text);output->ensureCursorVisible();}}});
    auto sendLine=[activeSocket,input,status](){if(*activeSocket==INVALID_SOCKET)return;QByteArray bytes=(input->text()+QStringLiteral("\r\n")).toUtf8();if(!bytes.isEmpty()){int sent=send(*activeSocket,bytes.constData(),bytes.size(),0);if(sent==SOCKET_ERROR&&WSAGetLastError()!=WSAEWOULDBLOCK)status->setText(QStringLiteral("Could not send data to the remote host."));}input->clear();};QObject::connect(sendButton,&QPushButton::clicked,&dialog,sendLine);QObject::connect(input,&QLineEdit::returnPressed,&dialog,sendLine);poll->start();input->setFocus();dialog.exec();
}
void ShowCompletedProgressUi() {
    if(!g_scanProgressBar)return;
    g_scanProgressBar->setRange(0,100);g_scanProgressBar->setValue(100);g_scanProgressBar->setVisible(true);
    if(g_scanProgressLabel){std::lock_guard<std::mutex> lock(g_dataMutex);g_scanProgressLabel->setText(Q(g_scanMessage));}if(g_scanProgressWidget)g_scanProgressWidget->setVisible(true);
    if(g_statusBar)g_statusBar->setVisible(true);
    g_bottomProgressVisible=true;g_bottomProgressValue=100;g_bottomProgressMaximum=100;
    QTimer::singleShot(900,g_mainWidget,[](){if(g_scanning.load()||!g_scanProgressBar)return;g_scanProgressBar->setVisible(false);if(g_scanProgressWidget)g_scanProgressWidget->setVisible(false);g_bottomProgressVisible=false;g_bottomProgressValue=0;g_bottomProgressMaximum=0;});
}
void OpenMapLink(const QString& target) {
    QUrl url(target);
    if(url.scheme()==QStringLiteral("telnet")){ShowTelnetSession(url.host(),(unsigned short)url.port(23));return;}
    if(url.scheme()==QStringLiteral("ftp")) {
        std::wstring args=L"\""+url.toString(QUrl::FullyEncoded).toStdWString()+L"\"";
        ShellExecuteW(nullptr,L"open",L"explorer.exe",args.c_str(),nullptr,SW_SHOWNORMAL);return;
    }
    if(url.scheme()==QStringLiteral("aips")) {
        const QString path=url.path(QUrl::FullyDecoded);
        const QStringList pieces=path.split(QLatin1Char('/'),QString::SkipEmptyParts);
        if(url.host()==QStringLiteral("share")&&!pieces.isEmpty()) {
            std::wstring unc=L"\\\\"+pieces[0].toStdWString();
            if(pieces.size()>1)unc+=L"\\"+pieces[1].toStdWString();
            std::wstring args=L"\""+unc+L"\"";ShellExecuteW(nullptr,L"open",L"explorer.exe",args.c_str(),nullptr,SW_SHOWNORMAL);return;
        }
        if(url.host()==QStringLiteral("rdp")&&!pieces.isEmpty()) {
            std::wstring args=L"/v:"+pieces[0].toStdWString();ShellExecuteW(nullptr,L"open",L"mstsc.exe",args.c_str(),nullptr,SW_SHOWNORMAL);return;
        }
        if(url.host()==QStringLiteral("printer")&&!pieces.isEmpty()) {
            QDesktopServices::openUrl(QUrl(QStringLiteral("http://")+pieces[0]+QLatin1Char('/')));return;
        }
        if(url.host()==QStringLiteral("vnc")&&!pieces.isEmpty()) {
            QString port=pieces.size()>1?pieces[1]:QStringLiteral("5900");QDesktopServices::openUrl(QUrl(QStringLiteral("vnc://%1:%2").arg(pieces[0],port)));return;
        }
        if(url.host()==QStringLiteral("radmin")&&!pieces.isEmpty()){QDesktopServices::openUrl(QUrl(QStringLiteral("radmin://")+pieces[0]));return;}
        if(url.host()==QStringLiteral("teamviewer")&&!pieces.isEmpty()){QDesktopServices::openUrl(QUrl(QStringLiteral("teamviewer://%1").arg(pieces[0])));return;}
        if(url.host()==QStringLiteral("rustdesk")&&!pieces.isEmpty()){QDesktopServices::openUrl(QUrl(QStringLiteral("rustdesk://%1").arg(pieces[0])));return;}
        if(url.host()==QStringLiteral("adb")&&!pieces.isEmpty()){QDesktopServices::openUrl(QUrl(QStringLiteral("adb://%1:5555").arg(pieces[0])));return;}
        return;
    }
    if(url.isValid())QDesktopServices::openUrl(url);
}
QString Html(const QString& value) { return value.toHtmlEscaped(); }
QString MapServiceTarget(const Device& device,unsigned short port) {
    const QString host=Q(device.ip);
    if(port==21)return QStringLiteral("ftp://")+host+QLatin1Char('/');
    if(port==22)return QStringLiteral("ssh://")+host;
    if(port==23)return QStringLiteral("telnet://")+host;
    if(port==80||port==81||port==3000||port==5000||port==5800||port==8000||port==8008||port==8080||port==8081||port==8888||port==9090)return QStringLiteral("http://")+host+QLatin1Char(':')+QString::number(port)+QLatin1Char('/');
    if(port==443||port==5001||port==8443)return QStringLiteral("https://")+host+QLatin1Char(':')+QString::number(port)+QLatin1Char('/');
    if(port==5986)return QStringLiteral("https://")+host+QStringLiteral(":5986/wsman");
    if(port==445||port==139)return QStringLiteral("aips://share/")+host;
    if(port==3389)return QStringLiteral("aips://rdp/")+host;
    if(port==5900||port==5901)return QStringLiteral("aips://vnc/%1/%2").arg(host).arg(port);
    if(port==4899)return QStringLiteral("aips://radmin/")+host;
    if(port==5938)return QStringLiteral("aips://teamviewer/")+host;
    if(port>=21115&&port<=21119)return QStringLiteral("aips://rustdesk/")+host;
    if(port==5555)return QStringLiteral("aips://adb/")+host;
    if(port==554||port==8554)return QStringLiteral("rtsp://")+host+QLatin1Char(':')+QString::number(port)+QLatin1Char('/');
    if(port==631)return QStringLiteral("http://")+host+QStringLiteral(":631/");
    if(port==9100)return QStringLiteral("aips://printer/")+host;
    return QString();
}
QString PageUrl(const std::wstring& page);
QString PageStatus(const std::wstring& page);
void ShowDeviceActions(const QString& ip,const QPoint& screenPosition) {
    Device device;bool found=false;
    {std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& item:g_devices)if(Q(item.ip)==ip){device=item;found=true;break;}}
    if(!found||!g_resultsView)return;
    QMenu menu(g_resultsView);std::vector<QString> targets;
    for(unsigned short port:device.ports) {
        QString target=MapServiceTarget(device,port);if(target.isEmpty()||std::find(targets.begin(),targets.end(),target)!=targets.end())continue;
        targets.push_back(target);menu.addAction(Q(ServiceLabel(port))+QStringLiteral(" — ")+target)->setData(target);
    }
    for(const auto& page:device.pages) {
        QString target=PageUrl(page);if(target.isEmpty()||std::find(targets.begin(),targets.end(),target)!=targets.end())continue;
        targets.push_back(target);menu.addAction(QStringLiteral("Hosted page — ")+target+QStringLiteral(" (")+PageStatus(page)+QStringLiteral(")"))->setData(target);
    }
    if(menu.actions().empty()){menu.addAction(QStringLiteral("No connectable service or hosted page found"))->setEnabled(false);}
    QAction* selected=menu.exec(screenPosition);if(selected&&selected->isEnabled())OpenMapLink(selected->data().toString());
}
QString PageUrl(const std::wstring& page) {
    QString value=Q(page).trimmed();
    int start=value.indexOf(QStringLiteral("http"),0,Qt::CaseInsensitive);
    if(start>=0)value=value.mid(start);
    int suffix=value.indexOf(QStringLiteral(" (HTTP "));
    if(suffix<0)suffix=value.indexOf(QStringLiteral(" (timeout)"));
    if(suffix>=0)value=value.left(suffix);
    return value.trimmed();
}
QString PageRedirectUrl(const std::wstring& page) {
    QString value=Q(page);const QString marker=QStringLiteral(" [redirected to ");int start=value.indexOf(marker,0,Qt::CaseInsensitive);if(start<0)return QString();start+=marker.size();int end=value.indexOf(QLatin1Char(']'),start);if(end<0)return QString();return value.mid(start,end-start).trimmed();
}
int PageCode(const std::wstring& page) {
    QString value=Q(page);int start=value.indexOf(QStringLiteral("(HTTP "));
    if(start<0)return 0;start+=6;return value.mid(start,3).toInt();
}
QString PageStatus(const std::wstring& page) {
    int code=PageCode(page);if(code){
        static const std::map<int,QString> reasons={{200,QStringLiteral("OK")},{201,QStringLiteral("Created")},{202,QStringLiteral("Accepted")},{204,QStringLiteral("No Content")},{301,QStringLiteral("Moved Permanently")},{302,QStringLiteral("Found")},{304,QStringLiteral("Not Modified")},{400,QStringLiteral("Bad Request")},{401,QStringLiteral("Unauthorized")},{403,QStringLiteral("Forbidden")},{404,QStringLiteral("Not Found")},{405,QStringLiteral("Method Not Allowed")},{408,QStringLiteral("Request Timeout")},{429,QStringLiteral("Too Many Requests")},{500,QStringLiteral("Internal Server Error")},{501,QStringLiteral("Not Implemented")},{502,QStringLiteral("Bad Gateway")},{503,QStringLiteral("Service Unavailable")},{504,QStringLiteral("Gateway Timeout")}};
        auto found=reasons.find(code);return QStringLiteral("%1 - %2").arg(code).arg(found==reasons.end()?QStringLiteral("HTTP response"):found->second);
    }
    return Q(page).contains(QStringLiteral("timeout"),Qt::CaseInsensitive)?QStringLiteral("Timed out"):QStringLiteral("No HTTP response");
}
QColor PageFill(const std::wstring& page) {
    int code=PageCode(page);if(code==401||code==403)return QColor(255,245,206);
    if(code>=200&&code<400)return g_newColoring.load()?QColor(222,237,255):QColor(225,245,232);if(code>=400)return QColor(255,229,229);
    return QColor(237,240,243);
}
QColor PageEdge(const std::wstring& page) {
    int code=PageCode(page);if(code==401||code==403)return QColor(202,160,52);
    if(code>=200&&code<400)return g_newColoring.load()?QColor(54,116,188):QColor(62,157,92);if(code>=400)return QColor(201,73,73);
    return QColor(145,156,168);
}
QString DeviceHtml(const Device& device) {
    QString html=QStringLiteral("<div>IP: %1<br/>Type: %2<br/>")
        .arg(Html(Q(device.ip)),Html(Q(InferDeviceType(device))));
    const std::wstring operatingSystem=DetectOperatingSystem(device);
    if(!operatingSystem.empty())html+=QStringLiteral("Operating system: %1<br/>").arg(Html(Q(operatingSystem)));
    if(!device.vendor.empty())html+=QStringLiteral("Company: %1<br/>").arg(Html(Q(device.vendor)));
    if(!device.ports.empty()){
        html+=QStringLiteral("Services: ");
        for(size_t i=0;i<device.ports.size();++i) {
            if(i)html+=QStringLiteral(", ");
            QString label=Html(Q(ServiceLabel(device.ports[i]))),target=MapServiceTarget(device,device.ports[i]);
            if(target.isEmpty())html+=label;else html+=QStringLiteral("<a href=\"%1\">%2</a>").arg(Html(target),label);
        }
    }
    if(!device.shares.empty()) {
        html+=QStringLiteral("<br/><b>Network files:</b> ");
        for(size_t i=0;i<device.shares.size();++i) {
            if(i)html+=QStringLiteral(", ");QString share=Q(device.shares[i]);
            QString href=QStringLiteral("aips://share/%1/%2").arg(Q(device.ip),QString::fromLatin1(QUrl::toPercentEncoding(share)));
            html+=QStringLiteral("<a href=\"%1\">%2</a>").arg(Html(href),Html(share));
        }
    }
    if(!device.sharedFiles.empty()) {
        html+=QStringLiteral("<br/>Shared files: ");
        size_t limit=std::min<size_t>(device.sharedFiles.size(),8);
        for(size_t i=0;i<limit;++i){if(i)html+=QStringLiteral(", ");html+=Html(Q(device.sharedFiles[i]));}
        if(device.sharedFiles.size()>limit)html+=QStringLiteral(" …");
    }
    if(!device.printerInfo.empty())html+=QStringLiteral("<br/><b>Printer details:</b> %1").arg(Html(Q(device.printerInfo)));
    return html+QStringLiteral("</div>");
}
QString DeviceServicesHtml(const Device& device) {QString html;for(size_t i=0;i<device.ports.size();++i){if(i)html+=QStringLiteral(", ");QString label=Html(Q(ServiceLabel(device.ports[i]))),target=MapServiceTarget(device,device.ports[i]);html+=target.isEmpty()?label:QStringLiteral("<a href=\"%1\">%2</a>").arg(Html(target),label);}return html;}
QPixmap LoadAttachedOperatingSystemIcon(const QString& osName) {
    QString os=osName.toLower();int iconIndex=-1;
    if(os.contains(QStringLiteral("linux")))iconIndex=0;
    else if(os.contains(QStringLiteral("ios"))||os.contains(QStringLiteral("macos"))||os.contains(QStringLiteral("tvos"))||os.contains(QStringLiteral("watchos")))iconIndex=1;
    else if(os.contains(QStringLiteral("windows")))iconIndex=2;
    else if(os.contains(QStringLiteral("android")))iconIndex=3;
    else if(os.contains(QStringLiteral("chromeos")))iconIndex=4;
    else if(os.contains(QStringLiteral("harmony")))iconIndex=5;
    else if(os.contains(QStringLiteral("wear")))iconIndex=6;
    else if(os.contains(QStringLiteral("tizen")))iconIndex=7;
    else if(os.contains(QStringLiteral("fire")))iconIndex=8;
    else if(os.contains(QStringLiteral("webos")))iconIndex=9;
    else if(os.contains(QStringLiteral("freertos")))iconIndex=10;
    else if(os.contains(QStringLiteral("freebsd")))iconIndex=11;
    if(iconIndex<0)return QPixmap();
    static std::map<int,QPixmap> icons;auto cached=icons.find(iconIndex);if(cached!=icons.end())return cached->second;
    HMODULE module=nullptr;wchar_t modulePath[MAX_PATH]{};DWORD pathLength=0;
    if(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,reinterpret_cast<LPCWSTR>(&LoadAttachedOperatingSystemIcon),&module))pathLength=GetModuleFileNameW(module,modulePath,MAX_PATH);
    QString directory=pathLength&&pathLength<MAX_PATH?QFileInfo(QString::fromWCharArray(modulePath,(int)pathLength)).absolutePath():QCoreApplication::applicationDirPath()+QStringLiteral("/extension");
    int atlasIndex=iconIndex/4+1,cellIndex=iconIndex%4;QImage atlas(directory+QStringLiteral("/os_icons/os_icon_atlas_%1.png").arg(atlasIndex));QImage source;
    if(!atlas.isNull()){int cellWidth=atlas.width()/4;if(cellWidth>0)source=atlas.copy(cellIndex*cellWidth,0,cellIndex==3?atlas.width()-cellIndex*cellWidth:cellWidth,atlas.height());}
    if(source.isNull()){const QStringList fallback={QStringLiteral("linux.png"),QStringLiteral("apple.png"),QStringLiteral("windows.png"),QStringLiteral("android.png"),QStringLiteral("chromeos.png"),QStringLiteral("harmonyos.png"),QStringLiteral("wearos.png"),QStringLiteral("tizen.png"),QStringLiteral("fireos.png"),QStringLiteral("webos.png"),QStringLiteral("freertos.png"),QStringLiteral("freebsd.png")};source.load(directory+QStringLiteral("/os_icons/")+fallback[iconIndex]);}
    if(source.isNull()){icons.emplace(iconIndex,QPixmap());return QPixmap();}
    QRect ink(source.width(),source.height(),0,0);for(int y=0;y<source.height();++y)for(int x=0;x<source.width();++x)if(qAlpha(source.pixel(x,y))>12){ink.setLeft(std::min(ink.left(),x));ink.setTop(std::min(ink.top(),y));ink.setRight(std::max(ink.right(),x));ink.setBottom(std::max(ink.bottom(),y));}
    if(ink.width()>0&&ink.height()>0){int padding=std::max(3,std::min(source.width(),source.height())/50);source=source.copy(ink.adjusted(-padding,-padding,padding,padding).intersected(source.rect()));}
    source=source.convertToFormat(QImage::Format_ARGB32);const int width=source.width(),height=source.height();QVector<int> frontier;frontier.reserve(width*height/4);
    auto addBackground=[&](int x,int y){QRgb pixel=source.pixel(x,y);if(qAlpha(pixel)==0||qRed(pixel)<238||qGreen(pixel)<238||qBlue(pixel)<238)return;source.setPixel(x,y,qRgba(qRed(pixel),qGreen(pixel),qBlue(pixel),0));frontier.push_back(y*width+x);};
    for(int x=0;x<width;++x){addBackground(x,0);if(height>1)addBackground(x,height-1);}for(int y=1;y+1<height;++y){addBackground(0,y);if(width>1)addBackground(width-1,y);}
    while(!frontier.isEmpty()){int index=frontier.takeLast(),x=index%width,y=index/width;if(x>0)addBackground(x-1,y);if(x+1<width)addBackground(x+1,y);if(y>0)addBackground(x,y-1);if(y+1<height)addBackground(x,y+1);}
    QPixmap icon=QPixmap::fromImage(source).scaled(QSize(22,22),Qt::KeepAspectRatio,Qt::SmoothTransformation);icons.emplace(iconIndex,icon);return icon;
}
QPixmap OperatingSystemBadge(const QString& osName) {
    QPixmap attached=LoadAttachedOperatingSystemIcon(osName);if(!attached.isNull())return attached;
    QString os=osName.toLower();QPixmap icon(20,20);icon.fill(Qt::transparent);QPainter painter(&icon);painter.setRenderHint(QPainter::Antialiasing,true);
    if(os.contains(QStringLiteral("windows"))){painter.setPen(Qt::NoPen);painter.setBrush(QColor(0,120,215));painter.drawRect(2,3,7,6);painter.drawRect(11,2,7,7);painter.drawRect(2,11,7,7);painter.drawRect(11,11,7,7);}
    else if(os.contains(QStringLiteral("android"))){painter.setPen(QPen(QColor(61,220,132),1.4));painter.setBrush(QColor(61,220,132));painter.drawRoundedRect(QRectF(3,8,14,9),4,4);painter.drawArc(QRectF(3,2,14,13),0,180*16);painter.drawLine(QPointF(6,4),QPointF(4,1));painter.drawLine(QPointF(14,4),QPointF(16,1));painter.setPen(QPen(Qt::white,1.3));painter.drawPoint(QPointF(7,7));painter.drawPoint(QPointF(13,7));}
    else if(os.contains(QStringLiteral("mac"))||os.contains(QStringLiteral("ios"))||os.contains(QStringLiteral("apple"))){painter.setPen(Qt::NoPen);painter.setBrush(QColor(35,42,49));painter.drawEllipse(QRectF(3,6,9,11));painter.drawEllipse(QRectF(8,5,9,12));painter.drawEllipse(QRectF(10,2,5,4));painter.setBrush(Qt::white);painter.drawEllipse(QRectF(13,8,5,6));}
    else if(os.contains(QStringLiteral("linux"))){painter.setPen(QPen(QColor(30,35,40),1));painter.setBrush(QColor(30,35,40));painter.drawEllipse(QRectF(4,2,12,16));painter.setBrush(Qt::white);painter.drawEllipse(QRectF(6,8,8,8));painter.setBrush(QColor(255,154,40));painter.drawPolygon(QPolygonF()<<QPointF(8,7)<<QPointF(12,7)<<QPointF(10,10));painter.drawEllipse(QRectF(3,16,6,3));painter.drawEllipse(QRectF(11,16,6,3));}
    else return QPixmap();
    return icon;
}

class OperatingSystemIconDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter,const QStyleOptionViewItem& option,const QModelIndex& index) const override {
        QPixmap icon=OperatingSystemBadge(index.data(Qt::DisplayRole).toString());if(icon.isNull()){QStyledItemDelegate::paint(painter,option,index);DrawRouterRowDivider(painter,option,index);return;}
        QStyleOptionViewItem adjusted=option;initStyleOption(&adjusted,index);adjusted.rect.adjust(24,0,0,0);QStyledItemDelegate::paint(painter,adjusted,index);
        painter->save();painter->setClipRect(option.rect);painter->setRenderHint(QPainter::SmoothPixmapTransform,true);painter->drawPixmap(QPoint(option.rect.left()+2,option.rect.center().y()-icon.height()/2),icon);painter->restore();DrawRouterRowDivider(painter,option,index);
    }
    QSize sizeHint(const QStyleOptionViewItem& option,const QModelIndex& index) const override {
        QSize size=QStyledItemDelegate::sizeHint(option,index);if(!OperatingSystemBadge(index.data(Qt::DisplayRole).toString()).isNull())size.rwidth()+=24;size.setHeight(std::max(size.height(),24));return size;
    }
};
class ExternalIconsDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter,const QStyleOptionViewItem& option,const QModelIndex& index) const override {
        QStyleOptionViewItem adjusted=option;initStyleOption(&adjusted,index);adjusted.text.clear();QStyledItemDelegate::paint(painter,adjusted,index);
        QVariantList icons=index.data(Qt::DecorationRole).toList();if(icons.isEmpty()){DrawRouterRowDivider(painter,option,index);return;}painter->save();painter->setClipRect(option.rect);painter->setRenderHint(QPainter::SmoothPixmapTransform,true);int x=option.rect.left()+4;
        for(const QVariant& value:icons){QIcon icon=value.value<QIcon>();QPixmap pixmap=icon.pixmap(QSize(16,16));if(pixmap.isNull())continue;painter->drawPixmap(QPoint(x,option.rect.center().y()-8),pixmap);x+=19;}painter->restore();DrawRouterRowDivider(painter,option,index);
    }
    QSize sizeHint(const QStyleOptionViewItem& option,const QModelIndex& index) const override {QSize size=QStyledItemDelegate::sizeHint(option,index);size.setWidth(std::max(size.width(),48));size.setHeight(std::max(size.height(),22));return size;}
};
QSize HostedPreviewSize(qreal cardWidth) {int width=std::max(1,(int)std::floor(cardWidth-24));return QSize(width,std::max(1,(width*9+8)/16));}
qreal HostedPreviewBodyOffset(qreal cardWidth) {return 31+HostedPreviewSize(cardWidth).height()+8;}
class MapLinkTextItem final : public QGraphicsTextItem {
public:
    explicit MapLinkTextItem(QGraphicsItem* parent=nullptr):QGraphicsTextItem(parent){setAcceptHoverEvents(true);setAcceptedMouseButtons(Qt::LeftButton);}
protected:
    void mousePressEvent(QGraphicsSceneMouseEvent* event) override {if(event->button()==Qt::LeftButton){m_pressedAnchor=AnchorAt(event->pos());if(!m_pressedAnchor.isEmpty()){event->accept();return;}}QGraphicsTextItem::mousePressEvent(event);}
    void mouseReleaseEvent(QGraphicsSceneMouseEvent* event) override {if(event->button()==Qt::LeftButton&&!m_pressedAnchor.isEmpty()){QString target=AnchorAt(event->pos());if(target==m_pressedAnchor)OpenMapLink(target);m_pressedAnchor.clear();event->accept();return;}QGraphicsTextItem::mouseReleaseEvent(event);}
    void hoverMoveEvent(QGraphicsSceneHoverEvent* event) override {setCursor(AnchorAt(event->pos()).isEmpty()?Qt::ArrowCursor:Qt::PointingHandCursor);QGraphicsTextItem::hoverMoveEvent(event);}
private:
    QString AnchorAt(const QPointF& point) const {int position=document()->documentLayout()->hitTest(point,Qt::FuzzyHit);if(position<0)return QString();QTextCursor cursor(document());cursor.setPosition(position);QTextCharFormat format=cursor.charFormat();return format.isAnchor()?format.anchorHref():QString();}
    QString m_pressedAnchor;
};
class MapConnectorItem;
class MapCardItem final : public QGraphicsPathItem {
public:
    MapCardItem(const QString& id,qreal width,const QString& title,const QString& html,const QColor& fill,const QColor& edge,int onlineDot=-1,bool movable=true,bool group=false,const QImage& preview=QImage(),bool pageIcon=false,const QString& osName=QString())
        :m_id(id),m_width(width),m_movable(movable),m_group(group) {
        if(g_newColoring.load()&&onlineDot>=0)onlineDot=-1;
        m_title=title;m_html=html;m_fill=fill;m_edge=edge;m_onlineDot=onlineDot;m_pageIcon=pageIcon;m_previewImage=preview;
        setFlag(QGraphicsItem::ItemIsMovable,movable);setFlag(QGraphicsItem::ItemSendsGeometryChanges,true);setZValue(group?0:2);setToolTip(title);
        setData(0,id);
        QPainterPath rounded;rounded.addRoundedRect(QRectF(0,0,width,90),9,9);setPath(rounded);setPen(QPen(edge,1.5));setBrush(fill);
        if(pageIcon)UpdatePageIcon(QImage());
        UpdateOsBadge(osName);
        auto* heading=new QGraphicsTextItem(this);m_heading=heading;heading->setFont(g_mainWidget?g_mainWidget->font():QFont());
        QString dot;if(onlineDot>=0)dot=QStringLiteral("<span style=\"color:%1\">●&nbsp;</span>").arg(onlineDot?QStringLiteral("#2ca05b"):QStringLiteral("#cd3e3e"));
        heading->setHtml(dot+QStringLiteral("<b>%1</b>").arg(Html(title)));heading->setDefaultTextColor(QColor(35,49,64));heading->setTextInteractionFlags(Qt::NoTextInteraction);heading->setTextWidth(-1);heading->setPos(pageIcon?32:12,7);
        QFont bodyFont=g_mainWidget?g_mainWidget->font():QFont();bodyFont.setPointSize(std::max(8,bodyFont.pointSize()-1));
        qreal bodyY=pageIcon?142:31;if(!preview.isNull()){QPixmap snapshot=QPixmap::fromImage(preview).scaled(HostedPreviewSize(width),Qt::KeepAspectRatio,Qt::SmoothTransformation);m_previewItem=new QGraphicsPixmapItem(snapshot,this);m_previewItem->setPos(12,31);bodyY=HostedPreviewBodyOffset(width);}
        auto* body=new MapLinkTextItem(this);m_body=body;body->setFont(bodyFont);body->setHtml(html);body->setDefaultTextColor(QColor(73,89,105));body->setTextWidth(width-24);body->setTextInteractionFlags(Qt::TextBrowserInteraction);body->setOpenExternalLinks(false);body->setPos(12,bodyY);m_bodyY=bodyY;
        QObject::connect(body,&QGraphicsTextItem::linkActivated,body,[](const QString& target){OpenMapLink(target);});
        LayoutHeadingAndBody();UpdateBounds();
    }
    QRectF CardRect() const { return QRectF(0,0,m_width,m_height); }
    qreal CardHeight() const { return m_height; }
    void SetGroupHeight(qreal height) {
        if(!m_group)return;m_height=std::max<qreal>(height,88);QPainterPath shape;shape.addRoundedRect(QRectF(0,0,m_width,m_height),10,10);setPath(shape);
    }
    void SetReady() { m_ready=true; }
    void AddEdge(MapConnectorItem* edge) { m_edges.push_back(edge); }
    bool CanMove() const { return m_movable; }
    void SetPageUrl(const QString& url) { m_pageUrl=url; }
    void UpdateDevice(const QString& title,const QString& html,const QColor& fill,const QColor& edge,bool online,const QString& osName) {
        m_title=title;m_html=html;m_fill=fill;m_edge=edge;m_onlineDot=g_newColoring.load()?-1:(online?1:0);m_pageIcon=false;setToolTip(title);setBrush(fill);setPen(QPen(edge,1.5));
        UpdateOsBadge(osName);
        QString dot=m_onlineDot<0?QString():QStringLiteral("<span style=\"color:%1\">●&nbsp;</span>").arg(online?QStringLiteral("#2ca05b"):QStringLiteral("#cd3e3e"));
        m_heading->setHtml(dot+QStringLiteral("<b>%1</b>").arg(Html(title)));m_heading->setTextWidth(-1);m_heading->setPos(12,7);m_body->setHtml(html);LayoutHeadingAndBody();UpdateBounds();
    }
    void UpdateHostedPage(const QString& title,const QColor& fill,const QColor& edge,const QImage& preview,bool pageIcon) {
        m_title=title;m_fill=fill;m_edge=edge;m_pageIcon=pageIcon;setToolTip(title);setBrush(fill);setPen(QPen(edge,1.5));
        if(!preview.isNull())m_previewImage=preview;
        if(pageIcon&&m_previewItem==nullptr&&!preview.isNull())m_previewItem=new QGraphicsPixmapItem(this);
        if(m_previewItem&&!preview.isNull()){QPixmap snapshot=QPixmap::fromImage(preview).scaled(HostedPreviewSize(m_width),Qt::KeepAspectRatio,Qt::SmoothTransformation);m_previewItem->setPixmap(snapshot);m_previewItem->setPos(12,31);}
        m_heading->setHtml(QStringLiteral("<b>%1</b>").arg(Html(title)));m_heading->setTextWidth(-1);m_heading->setPos(pageIcon?32:12,7);LayoutHeadingAndBody();UpdateBounds();
    }
    void UpdatePageIcon(const QImage& image) {
        QPixmap icon;if(!image.isNull())icon=QPixmap::fromImage(image).scaled(QSize(18,18),Qt::KeepAspectRatio,Qt::SmoothTransformation);
        else{icon=QPixmap(16,16);icon.fill(Qt::transparent);QPainter painter(&icon);painter.setRenderHint(QPainter::Antialiasing,true);painter.setPen(QPen(QColor(48,151,82),1.6));painter.setBrush(QColor(228,246,233));painter.drawEllipse(QRectF(1,1,14,14));painter.drawEllipse(QRectF(5,1,6,14));painter.drawLine(QPointF(2,8),QPointF(14,8));}
        if(!m_pageIconItem)m_pageIconItem=new QGraphicsPixmapItem(this);m_pageIconItem->setPixmap(icon);m_pageIconItem->setPos(11,7);
    }
    void UpdateHostedPagePreview(const QString& title,const QImage& preview,const QImage& icon) {
        if(!title.isEmpty()){m_title=title;setToolTip(m_title);m_heading->setHtml(QStringLiteral("<b>%1</b>").arg(Html(m_title)));m_heading->setTextWidth(-1);}
        if(m_previewItem==nullptr)m_previewItem=new QGraphicsPixmapItem(this);if(!preview.isNull()){m_previewImage=preview;QPixmap snapshot=QPixmap::fromImage(preview).scaled(HostedPreviewSize(m_width),Qt::KeepAspectRatio,Qt::SmoothTransformation);m_previewItem->setPixmap(snapshot);}if(!icon.isNull())UpdatePageIcon(icon);LayoutHeadingAndBody();UpdateBounds();update();
    }
protected:
    void mousePressEvent(QGraphicsSceneMouseEvent* event) override {
        if(event->button()==Qt::LeftButton&&m_pageIcon&&m_previewItem&&!m_pageUrl.isEmpty()&&m_previewItem->contains(m_previewItem->mapFromItem(this,event->pos()))){OpenMapLink(m_pageUrl);event->accept();return;}
        QGraphicsPathItem::mousePressEvent(event);
    }
    QVariant itemChange(GraphicsItemChange change,const QVariant& value) override;
private:
    static QString ElideHeading(const QString& text,qreal availableWidth,const QFont& sourceFont) {QFont font=sourceFont;font.setBold(true);return QFontMetrics(font).elidedText(text,Qt::ElideRight,std::max(24,(int)availableWidth));}
    void LayoutHeadingAndBody() {if(!m_heading||!m_body)return;qreal left=m_pageIcon?32:12;bool osVisible=m_osIconItem&&m_osIconItem->isVisible();m_heading->setPos(left,7);m_heading->setTextWidth(std::max<qreal>(48,m_width-left-12-(osVisible?36:0)));qreal headerBottom=7+m_heading->boundingRect().height()+5;if(m_pageIcon){if(m_previewItem&&!m_previewImage.isNull()){qreal previewY=std::max<qreal>(31,headerBottom);m_previewItem->setPos(12,previewY);m_bodyY=previewY+HostedPreviewSize(m_width).height()+8;}else m_bodyY=std::max<qreal>(142,headerBottom+8);}else m_bodyY=std::max<qreal>(31,headerBottom+2);m_body->setTextWidth(m_width-24);m_body->setPos(12,m_bodyY);}
    void UpdateBounds();
    void UpdateOsBadge(const QString& osName) {QPixmap icon=OperatingSystemBadge(osName);if(icon.isNull()){if(m_osIconItem){m_osIconItem->hide();}return;}if(!m_osIconItem)m_osIconItem=new QGraphicsPixmapItem(this);m_osIconItem->setPixmap(icon);m_osIconItem->setPos(m_width-27,7);m_osIconItem->show();}
    QString m_id,m_title,m_html,m_pageUrl;qreal m_width=0,m_height=0,m_bodyY=31;bool m_ready=false,m_movable=true,m_group=false,m_pageIcon=false;int m_onlineDot=-1;QColor m_fill,m_edge;QImage m_previewImage;QGraphicsTextItem* m_heading=nullptr;QGraphicsTextItem* m_body=nullptr;QGraphicsPixmapItem* m_previewItem=nullptr;QGraphicsPixmapItem* m_osIconItem=nullptr;QGraphicsPixmapItem* m_pageIconItem=nullptr;std::vector<MapConnectorItem*> m_edges;
};
class MapConnectorItem final : public QGraphicsPathItem {
public:
    MapConnectorItem(MapCardItem* from,MapCardItem* to,const QColor& color=QColor(119,139,160),qreal zValue=1)
        :m_from(from),m_to(to) {
        QPen pen(color,2);pen.setCapStyle(Qt::RoundCap);pen.setJoinStyle(Qt::RoundJoin);setPen(pen);setZValue(zValue);
        if(m_from->parentItem()&&m_from->parentItem()==m_to->parentItem())setParentItem(m_from->parentItem());
        m_from->AddEdge(this);m_to->AddEdge(this);
        if(m_from->parentItem()&&m_from->parentItem()==m_to->parentItem())if(auto* parent=dynamic_cast<MapCardItem*>(m_from->parentItem()))parent->AddEdge(this);
        UpdatePath();
    }
    void UpdatePath() {
        if(!m_from||!m_to)return;
        QPointF a=mapFromScene(m_from->mapToScene(m_from->CardRect().center())),b=mapFromScene(m_to->mapToScene(m_to->CardRect().center())),delta=b-a;
        QPointF start=a,end=b;
        if(std::abs(delta.x())>std::abs(delta.y())) {
            start.setX(a.x()+(delta.x()>0?m_from->CardRect().width()/2:-m_from->CardRect().width()/2));
            end.setX(b.x()+(delta.x()>0?-m_to->CardRect().width()/2:m_to->CardRect().width()/2));
            qreal mid=(start.x()+end.x())/2;QPainterPath curve(start);curve.cubicTo(QPointF(mid,start.y()),QPointF(mid,end.y()),end);
            setPath(curve);
        } else {
            start.setY(a.y()+(delta.y()>0?m_from->CardRect().height()/2:-m_from->CardRect().height()/2));
            end.setY(b.y()+(delta.y()>0?-m_to->CardRect().height()/2:m_to->CardRect().height()/2));
            qreal mid=(start.y()+end.y())/2;QPainterPath curve(start);curve.cubicTo(QPointF(start.x(),mid),QPointF(end.x(),mid),end);
            setPath(curve);
        }
    }
private:
    MapCardItem* m_from=nullptr;MapCardItem* m_to=nullptr;
};
void MapCardItem::UpdateBounds() {m_height=std::max<qreal>(88,m_bodyY+m_body->boundingRect().height()+11);QPainterPath shape;shape.addRoundedRect(QRectF(0,0,m_width,m_height),9,9);setPath(shape);for(auto* edge:m_edges)if(edge)edge->UpdatePath();}
QVariant MapCardItem::itemChange(GraphicsItemChange change,const QVariant& value) {
    if(change==QGraphicsItem::ItemPositionHasChanged) {
        if(m_movable&&m_ready&&!g_mapLayoutUpdating){g_mapPositions[m_id]=value.toPointF();g_mapUserNavigated=true;}
        if(m_ready&&!g_mapLayoutUpdating){std::lock_guard<std::mutex> lock(g_dataMutex);g_mapLastMovedNode=m_id.toStdWString();g_mapLastX=value.toPointF().x();g_mapLastY=value.toPointF().y();}
        for(auto* edge:m_edges)if(edge)edge->UpdatePath();
    }
    return QGraphicsPathItem::itemChange(change,value);
}
MapCardItem* AddMapCard(const QString& id,qreal x,qreal y,qreal width,const QString& title,const QString& html,
                        const QColor& fill=QColor(245,248,251),const QColor& edge=QColor(125,145,166),int onlineDot=-1,bool movable=true,bool group=false,const QImage& preview=QImage(),bool pageIcon=false,const QString& osName=QString()) {
    auto* card=new MapCardItem(id,width,title,html,fill,edge,onlineDot,movable,group,preview,pageIcon,osName);g_mapScene->addItem(card);
    auto saved=movable?g_mapPositions.find(id):g_mapPositions.end();card->setPos(saved==g_mapPositions.end()?QPointF(x,y):saved->second);card->SetReady();++g_mapNodeCount;return card;
}
MapCardItem* AddChildMapCard(MapCardItem* parent,const QString& id,qreal x,qreal y,qreal width,const QString& title,const QString& html,
                             const QColor& fill=QColor(245,248,251),const QColor& edge=QColor(125,145,166),int onlineDot=-1,const QImage& preview=QImage(),bool pageIcon=false) {
    auto* card=new MapCardItem(id,width,title,html,fill,edge,onlineDot,false,false,preview,pageIcon);card->setParentItem(parent);card->setPos(x,y);card->SetReady();++g_mapNodeCount;++g_mapLockedNodeCount;return card;
}
MapConnectorItem* ConnectMapCards(MapCardItem* from,MapCardItem* to,qreal zValue=1) {
    if(!from||!to||!g_mapScene)return nullptr;auto* connector=new MapConnectorItem(from,to,QColor(119,139,160),zValue);g_mapScene->addItem(connector);++g_mapConnectorCount;return connector;
}
bool MoveMapNode(const QString& id,const QPointF& point) {
    if(!g_mapScene)return false;
    for(QGraphicsItem* item:g_mapScene->items())if(auto* card=dynamic_cast<MapCardItem*>(item))if(card->data(0).toString()==id){if(!card->CanMove())return false;g_mapUserNavigated=true;card->setPos(point);std::lock_guard<std::mutex> lock(g_dataMutex);g_mapLastMovedNode=id.toStdWString();g_mapLastX=point.x();g_mapLastY=point.y();return true;}
    return false;
}
void QueueHostedPagePreview(const QString& url);
HostedPageMetadata HostedPageMetadataFor(const QString& url) {
    HostedPageMetadata metadata;QString canonical=CanonicalUrlKey(url);if(canonical.isEmpty())return metadata;
    std::lock_guard<std::mutex> lock(g_dataMutex);auto found=g_hostedPageMetadata.find(canonical.toStdWString());if(found!=g_hostedPageMetadata.end())metadata=found->second;return metadata;
}
QString ImageDataUrl(const QImage& image) {if(image.isNull())return QString();QByteArray bytes;QBuffer buffer(&bytes);if(!buffer.open(QIODevice::WriteOnly)||!image.save(&buffer,"PNG"))return QString();return QStringLiteral("data:image/png;base64,")+QString::fromLatin1(bytes.toBase64());}
QImage DefaultPageIcon() {QImage image(16,16,QImage::Format_ARGB32_Premultiplied);image.fill(Qt::transparent);QPainter painter(&image);painter.setRenderHint(QPainter::Antialiasing,true);painter.setPen(QPen(QColor(48,151,82),1.4));painter.setBrush(QColor(228,246,233));painter.drawEllipse(QRectF(1,1,14,14));painter.drawEllipse(QRectF(5,1,6,14));painter.drawLine(QPointF(2,8),QPointF(14,8));return image;}
void RefreshMap();
QString HostedPageDisplayRoute(const std::wstring& page) {
    QString finalUrl=PageRedirectUrl(page);QUrl url(finalUrl.isEmpty()?PageUrl(page):finalUrl);QString path=url.path();if(path.isEmpty())path=QStringLiteral("/");
    int port=url.port(-1);bool defaultPort=(url.scheme()==QStringLiteral("https")&&port==443)||(url.scheme()==QStringLiteral("http")&&port==80)||port<0;
    QString route=QStringLiteral("root");if(!defaultPort)route+=QStringLiteral(":%1//").arg(port);else route+=QLatin1Char('/');route+=path.mid(1);return route;
}
QString HostedPageDisplayRouteUrl(const QString& target) {
    QUrl url(target);QString path=url.path();if(path.isEmpty())path=QStringLiteral("/");int port=url.port(-1);
    bool defaultPort=(url.scheme()==QStringLiteral("https")&&port==443)||(url.scheme()==QStringLiteral("http")&&port==80)||port<0;
    return QStringLiteral("root")+(defaultPort?QStringLiteral("/"):QStringLiteral(":%1//").arg(port))+path.mid(1);
}
QString HostedPageHtml(const std::wstring& page) {
    QString redirect=PageRedirectUrl(page),url=redirect.isEmpty()?PageUrl(page):redirect,status=PageStatus(page),route=HostedPageDisplayRoute(page);
    return QStringLiteral("<a href=\"%1\">%2</a><br/><span>%3</span>").arg(Html(url),Html(route),Html(status));
}
QVariant ExternalIconData(const QString& ip) {
    if(ip.isEmpty())return QVariant();Device device;{std::lock_guard<std::mutex> lock(g_dataMutex);auto found=std::find_if(g_devices.begin(),g_devices.end(),[&](const Device& item){return Q(item.ip)==ip;});if(found==g_devices.end())return QVariant();device=*found;}
    QVariantList icons;std::set<QString> seen;
    for(const auto& page:device.pages){QString redirect=PageRedirectUrl(page),url=redirect.isEmpty()?PageUrl(page):redirect,key=CanonicalUrlKey(url);if(key.isEmpty()||seen.find(key)!=seen.end())continue;seen.insert(key);HostedPageMetadata metadata=HostedPageMetadataFor(url);if(metadata.icon.isNull())continue;icons.push_back(QVariant::fromValue(QIcon(QPixmap::fromImage(metadata.icon))));if(icons.size()>=2)break;}
    return icons;
}
void ShowExternalIconsMenu(const QString& ip,const QPoint& screenPosition) {
    Device device;{std::lock_guard<std::mutex> lock(g_dataMutex);auto found=std::find_if(g_devices.begin(),g_devices.end(),[&](const Device& item){return Q(item.ip)==ip;});if(found==g_devices.end())return;device=*found;}
    if(!g_resultsView)return;QMenu menu(g_resultsView);std::set<QString> seen;
    for(const auto& page:device.pages){QString redirect=PageRedirectUrl(page),url=redirect.isEmpty()?PageUrl(page):redirect,key=CanonicalUrlKey(url);if(key.isEmpty()||seen.find(key)!=seen.end())continue;seen.insert(key);HostedPageMetadata metadata=HostedPageMetadataFor(url);if(metadata.icon.isNull())continue;QString title=Q(metadata.title).simplified();if(title.isEmpty()||IsGenericPageTitle(title.toStdWString())){QUrl target(url);title=target.path();if(title.isEmpty()||title==QStringLiteral("/"))title=QStringLiteral("root/");}QAction* action=menu.addAction(QIcon(QPixmap::fromImage(metadata.icon)),QStringLiteral("Open: ")+title);action->setData(url);if(menu.actions().size()>=2)break;}
    if(menu.actions().empty())return;QAction* selected=menu.exec(screenPosition);if(selected)OpenMapLink(selected->data().toString());
}
QString HostedPageTitle(const std::wstring& page,const HostedPageMetadata& metadata,const QString& fallback=QStringLiteral("Hosted page")) {if(PageCode(page)!=200)return QString();QString title=Q(metadata.title).simplified();if(!title.isEmpty()&&IsGenericPageTitle(title.toStdWString()))title.clear();if(title.isEmpty()){QString redirect=PageRedirectUrl(page);QUrl url(redirect.isEmpty()?PageUrl(page):redirect);QString path=url.path();title=QStringLiteral("root")+(path==QStringLiteral("/")?QString():path);if(title==QStringLiteral("root"))title+=QLatin1Char('/');if(title.isEmpty())title=fallback;}if(title.size()>32)title=title.left(31)+QChar(0x2026);return title;}
bool IsHostedPageTimeout(const std::wstring& page) {return Q(page).contains(QStringLiteral("timeout"),Qt::CaseInsensitive);}
void TrackHostedPageCard(const QString& url,MapCardItem* card) {QString key=CanonicalUrlKey(url);if(!key.isEmpty()&&card)g_mapHostedPageCards[key.toStdWString()].push_back(card);}
std::pair<QColor,QColor> DeviceCardColors(const Device& device) {
    if(g_newColoring.load())return device.online?std::make_pair(QColor(225,245,232),QColor(62,157,92)):std::make_pair(QColor(255,229,229),QColor(201,73,73));
    QColor fill=QColor(245,248,251),edge=QColor(125,145,166);
    if(InferDeviceType(device)==L"Printer"){fill=QColor(248,244,233);edge=QColor(185,151,82);}
    else if(!device.shares.empty()||HasPort(device,445)||HasPort(device,139)||HasPort(device,2049)){fill=QColor(238,245,251);edge=QColor(103,143,177);}
    if(!device.online){fill=QColor(239,240,242);edge=QColor(155,160,166);}return {fill,edge};
}
std::wstring DeviceFingerprint(const Device& device) {
    std::wstring key=device.name+L"|"+device.type+L"|"+device.os+L"|"+device.vendor+L"|"+(device.online?L"1":L"0");
    for(auto port:device.ports)key+=L"|p"+std::to_wstring(port);for(const auto& page:device.pages)key+=L"|w"+page;for(const auto& share:device.shares)key+=L"|s"+share;return key;
}
void LayoutDevicePages(const std::wstring& ip) {
    auto card=g_mapDeviceCards.find(ip);auto pages=g_mapDevicePageCards.find(ip);if(card==g_mapDeviceCards.end()||pages==g_mapDevicePageCards.end())return;
    qreal y=card->second->CardHeight()+8;for(auto* page:pages->second){page->setPos(0,y);y+=page->CardHeight()+6;}
}
void ReflowMapDevices() {
    if(!g_mapScene||g_mapUserNavigated.load()||g_mapDeviceColumns<1)return;std::vector<std::wstring> networkOrder;for(const auto& ip:g_mapDeviceCardOrder)if(ip!=g_network.localText)networkOrder.push_back(ip);g_mapLayoutUpdating=true;qreal rowY=g_mapDeviceStartY;
    for(size_t rowStart=0;rowStart<networkOrder.size();rowStart+=(size_t)g_mapDeviceColumns){qreal rowHeight=0;size_t rowEnd=std::min(networkOrder.size(),rowStart+(size_t)g_mapDeviceColumns);
        for(size_t index=rowStart;index<rowEnd;++index){const std::wstring& ip=networkOrder[index];auto found=g_mapDeviceCards.find(ip);if(found==g_mapDeviceCards.end()||!found->second)continue;int column=(int)(index-rowStart);qreal x=g_mapDeviceMargin+column*(g_mapDeviceCardWidth+g_mapDeviceGap);found->second->setPos(x,rowY);LayoutDevicePages(ip);qreal tile=found->second->CardHeight()+8;auto pages=g_mapDevicePageCards.find(ip);if(pages!=g_mapDevicePageCards.end())for(auto* page:pages->second)if(page)tile+=page->CardHeight()+6;rowHeight=std::max(rowHeight,tile);}
        rowY+=rowHeight+16;
    }
    g_mapLayoutUpdating=false;
}
void AppendDevicePages(const Device& device,MapCardItem* card) {
    if(!card||!device.online)return;std::vector<std::wstring> pages=device.pages;NormalizePageRecords(pages);auto& keys=g_mapDevicePageKeys[device.ip];auto& cards=g_mapDevicePageCards[device.ip];
    for(size_t index=0;index<pages.size();++index){const auto& pageText=pages[index];if(!g_showTimedOutMapPages.load()&&IsHostedPageTimeout(pageText))continue;QString redirect=PageRedirectUrl(pageText),url=redirect.isEmpty()?PageUrl(pageText):redirect,canonical=CanonicalUrlKey(url);if(canonical.isEmpty())continue;std::wstring pageKey=canonical.toStdWString();if(std::find(keys.begin(),keys.end(),pageKey)!=keys.end())continue;
        HostedPageMetadata metadata;if(PageCode(pageText)==200){QueueHostedPagePreview(url);metadata=HostedPageMetadataFor(url);}
        QString title=HostedPageTitle(pageText,metadata),body=HostedPageHtml(pageText);qreal y=card->CardHeight()+8;for(auto* current:cards)y+=current->CardHeight()+6;
        auto* page=AddChildMapCard(card,QStringLiteral("page:%1:%2").arg(Q(device.ip)).arg((int)index),0,y,g_mapDeviceCardWidth,title,body,PageFill(pageText),PageEdge(pageText),-1,metadata.preview,PageCode(pageText)==200);page->SetPageUrl(url);if(PageCode(pageText)==200)page->UpdatePageIcon(metadata.icon);
        ConnectMapCards(card,page);cards.push_back(page);keys.push_back(pageKey);TrackHostedPageCard(url,page);++g_mapPageCount;
    }
    LayoutDevicePages(device.ip);
}
void RefreshMapDuringScan() {
    if(!g_mapScene||!g_mapRouterCard){RefreshMap();return;}
    std::vector<Device> changed;
    {std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& device:g_devices){if(device.bluetooth||!device.observed||device.ip==g_network.gatewayText)continue;std::wstring fingerprint=DeviceFingerprint(device);auto saved=g_mapDeviceFingerprints.find(device.ip);if(saved==g_mapDeviceFingerprints.end()||saved->second!=fingerprint){changed.push_back(device);g_mapDeviceFingerprints[device.ip]=std::move(fingerprint);}}}
    for(const auto& device:changed){auto found=g_mapDeviceCards.find(device.ip);MapCardItem* card=nullptr;
        if(found==g_mapDeviceCards.end()){size_t index=g_mapDeviceCardOrder.size();qreal x=g_mapDeviceMargin+(qreal)(index%(size_t)g_mapDeviceColumns)*(g_mapDeviceCardWidth+g_mapDeviceGap),y=g_mapDeviceStartY+(qreal)(index/(size_t)g_mapDeviceColumns)*kMapScanRowStep;QString title=Q(DisplayDeviceName(device));auto colors=DeviceCardColors(device);card=AddMapCard(QStringLiteral("device:%1").arg(Q(device.ip)),x,y,g_mapDeviceCardWidth,title,DeviceHtml(device),colors.first,colors.second,device.online?1:0,true,false,QImage(),false,Q(DetectOperatingSystem(device)));g_mapDeviceCards.emplace(device.ip,card);g_mapDeviceCardOrder.push_back(device.ip);}
        else{card=found->second;QString title=Q(DisplayDeviceName(device));auto colors=DeviceCardColors(device);card->UpdateDevice(title,DeviceHtml(device),colors.first,colors.second,device.online,Q(DetectOperatingSystem(device)));}
        AppendDevicePages(device,card);
    }
    if(!changed.empty()){ReflowMapDevices();QRectF bounds=g_mapScene->itemsBoundingRect();g_mapScene->setSceneRect(bounds.adjusted(-32,-32,32,32));}
}
void RefreshMap() {
    if(!g_mapScene)return;
    const bool preserveViewport=g_mapView&&g_mapViewInitialized&&g_mapUserNavigated.load();
    QTransform previousTransform;QPointF previousCenter;
    if(preserveViewport){previousTransform=g_mapView->transform();previousCenter=g_mapView->mapToScene(g_mapView->viewport()->rect().center());}
    g_mapScene->clear();g_mapNodeCount=0;g_mapConnectorCount=0;g_mapPageCount=0;g_mapLockedNodeCount=0;g_mapRouterCard=nullptr;g_mapDeviceCards.clear();g_mapDeviceCardOrder.clear();g_mapDeviceFingerprints.clear();g_mapHostedPageCards.clear();g_mapDevicePageKeys.clear();g_mapDevicePageCards.clear();
    const qreal canvasWidth=std::max<qreal>(640,g_mapView?g_mapView->viewport()->width():1000);
    std::vector<Device> devices;std::vector<std::wstring> routerPages,routerMetadata;std::wstring routerVendor,routerModel,routerLatency,routerMac;
    {std::lock_guard<std::mutex> lock(g_dataMutex);devices=g_devices;routerPages=g_routerPages;routerMetadata=g_routerMetadata;routerVendor=g_routerVendor;routerModel=g_routerModel;routerLatency=g_routerResponseTime;routerMac=g_routerMac;}
    Device routerDevice;routerDevice.ip=g_network.gatewayText;routerDevice.name=L"Router / gateway";routerDevice.type=L"Router / gateway";
    std::vector<Device> networkDevices;Device localDevice;bool hasLocal=false;
    for(const auto& item:devices){if(item.bluetooth)continue;if(item.ip==g_network.gatewayText){routerDevice=item;continue;}if(item.ip==g_network.localText){localDevice=item;hasLocal=true;continue;}if(item.observed)networkDevices.push_back(item);}
    if(!hasLocal&&!g_network.localText.empty()){
        localDevice.ip=g_network.localText;localDevice.type=L"This computer";localDevice.os=L"Windows";localDevice.online=true;localDevice.observed=true;wchar_t host[256]{};DWORD count=(DWORD)std::size(host);
        localDevice.name=GetComputerNameExW(ComputerNameDnsHostname,host,&count)&&host[0]?host:L"Local computer";hasLocal=true;
    }
    auto rank=[](const Device& device){if(!device.pages.empty())return 0;if(!device.ports.empty()||!device.shares.empty())return 1;return 2;};
    std::stable_sort(networkDevices.begin(),networkDevices.end(),[&](const Device&a,const Device&b){int ar=rank(a),br=rank(b);return ar==br?IPv4Number(a.ip)<IPv4Number(b.ip):ar<br;});
    AddUnique(routerPages,routerDevice.pages);NormalizePageRecords(routerPages);if(!g_showTimedOutMapPages.load())routerPages.erase(std::remove_if(routerPages.begin(),routerPages.end(),[](const std::wstring& page){return IsHostedPageTimeout(page);}),routerPages.end());
    if(routerDevice.vendor.empty())routerDevice.vendor=routerVendor;if(routerDevice.model.empty())routerDevice.model=routerModel;
    if(routerDevice.os.empty()){std::wstring identity=routerVendor+L" "+routerModel;for(const auto& item:routerMetadata)identity+=L" "+item;routerDevice.os=identity;routerDevice.os=DetectOperatingSystem(routerDevice);}
    auto htmlLine=[](const QString& name,const QString& value){return QStringLiteral("<b>%1:</b> %2<br/>").arg(Html(name),Html(value));};
    QString routerHtml=htmlLine(QStringLiteral("IP"),Q(g_network.gatewayText));if(!routerVendor.empty())routerHtml+=htmlLine(QStringLiteral("Company"),Q(routerVendor));if(!routerModel.empty())routerHtml+=htmlLine(QStringLiteral("Model"),Q(routerModel));if(!routerLatency.empty())routerHtml+=htmlLine(QStringLiteral("Response time"),Q(routerLatency));
    const std::wstring routerOs=DetectOperatingSystem(routerDevice);if(!routerOs.empty())routerHtml+=htmlLine(QStringLiteral("Operating system"),Q(routerOs));
    if(!routerMac.empty())routerHtml+=htmlLine(QStringLiteral("MAC"),Q(routerMac));
    if(!routerMetadata.empty()){routerHtml+=QStringLiteral("<b>Router details:</b><br/>");for(const auto& entry:routerMetadata)routerHtml+=Html(Q(entry))+QStringLiteral("<br/>");}
    if(!routerDevice.ports.empty())routerHtml+=QStringLiteral("<b>Services:</b> %1<br/>").arg(DeviceServicesHtml(routerDevice));
    const qreal routerWidth=std::min<qreal>(360,canvasWidth-40),routerX=(canvasWidth-routerWidth)/2;
    qreal routerY=24;
    MapCardItem* localCard=nullptr;
    if(hasLocal){qreal localWidth=std::min<qreal>(320,canvasWidth-60),localX=(canvasWidth-localWidth)/2;auto localColors=DeviceCardColors(localDevice);QString localTitle=Q(DisplayDeviceName(localDevice));localCard=AddMapCard(QStringLiteral("device:%1").arg(Q(localDevice.ip)),localX,routerY,localWidth,localTitle,DeviceHtml(localDevice),localColors.first,localColors.second,1,true,false,QImage(),false,Q(DetectOperatingSystem(localDevice)));g_mapDeviceCards.emplace(localDevice.ip,localCard);g_mapDeviceCardOrder.push_back(localDevice.ip);routerY+=localCard->CardHeight()+24;}
    auto* router=AddMapCard(QStringLiteral("router:%1").arg(Q(g_network.gatewayText)),routerX,routerY,routerWidth,QStringLiteral("Router / gateway"),routerHtml,QColor(237,244,251),QColor(85,125,164),1,true,false,QImage(),false,Q(routerOs));
    g_mapRouterCard=router;
    if(localCard)ConnectMapCards(router,localCard);
    qreal nextY=routerY+router->CardHeight()+18;
    if(!routerPages.empty()){
        const qreal margin=20,gap=12,maxPageWidth=320;int columns=std::max(1,std::min((int)routerPages.size(),(int)((canvasWidth-2*margin+gap)/(maxPageWidth+gap))));
        qreal pageWidth=std::min(maxPageWidth,(canvasWidth-2*margin-gap*(columns-1))/columns),totalWidth=columns*pageWidth+(columns-1)*gap,firstX=(canvasWidth-totalWidth)/2;std::vector<qreal> rowHeights((routerPages.size()+columns-1)/columns,0);
        for(size_t i=0;i<routerPages.size();++i){
            const auto& pageText=routerPages[i];QString redirect=PageRedirectUrl(pageText),url=redirect.isEmpty()?PageUrl(pageText):redirect,status=PageStatus(pageText);HostedPageMetadata meta;
            if(PageCode(pageText)==200){QueueHostedPagePreview(url);meta=HostedPageMetadataFor(url);}
            QString title=HostedPageTitle(pageText,meta,QStringLiteral("Router hosted page"));
            QString body=HostedPageHtml(pageText);
            int row=(int)i/columns,column=(int)i%columns;qreal x=firstX+column*(pageWidth+gap)-routerX;
            qreal y=router->CardHeight()+18;for(int r=0;r<row;++r)y+=rowHeights[(size_t)r]+8;
            auto* page=AddChildMapCard(router,QStringLiteral("page:router:%1").arg((int)i),x,y,pageWidth,title,body,PageFill(pageText),PageEdge(pageText),-1,meta.preview,PageCode(pageText)==200);page->SetPageUrl(url);if(PageCode(pageText)==200)page->UpdatePageIcon(meta.icon);
            ConnectMapCards(router,page);TrackHostedPageCard(url,page);rowHeights[(size_t)row]=std::max(rowHeights[(size_t)row],page->CardHeight());++g_mapPageCount;
        }
        for(qreal height:rowHeights)nextY+=height+8;nextY+=10;
    }
    if(!networkDevices.empty()){
        const qreal margin=18,gap=12,minWidth=150,maxWidth=320;
        int columns=std::max(1,(int)((canvasWidth-2*margin+gap)/(minWidth+gap)));columns=std::min(columns,(int)networkDevices.size());
        const qreal cardWidth=std::min(maxWidth,(canvasWidth-2*margin-gap*(columns-1))/columns),totalWidth=columns*cardWidth+(columns-1)*gap,firstX=(canvasWidth-totalWidth)/2; qreal rowY=nextY;g_mapDeviceStartY=nextY;g_mapDeviceCardWidth=cardWidth;g_mapDeviceMargin=firstX;g_mapDeviceGap=gap;g_mapDeviceColumns=columns;
        for(size_t rowStart=0;rowStart<networkDevices.size();rowStart+=(size_t)columns){
            qreal rowHeight=0;size_t rowEnd=std::min(networkDevices.size(),rowStart+(size_t)columns);
            for(size_t index=rowStart;index<rowEnd;++index){
                const Device& device=networkDevices[index];int column=(int)(index-rowStart);qreal x=firstX+column*(cardWidth+gap);
                QString title=Q(DisplayDeviceName(device));
                auto colors=DeviceCardColors(device);auto* card=AddMapCard(QStringLiteral("device:%1").arg(Q(device.ip)),x,rowY,cardWidth,title,DeviceHtml(device),colors.first,colors.second,device.online?1:0,true,false,QImage(),false,Q(DetectOperatingSystem(device)));
                g_mapDeviceCards.emplace(device.ip,card);g_mapDeviceCardOrder.push_back(device.ip);AppendDevicePages(device,card);g_mapDeviceFingerprints[device.ip]=DeviceFingerprint(device);
                qreal tileHeight=card->CardHeight()+8;for(auto* page:g_mapDevicePageCards[device.ip])tileHeight+=page->CardHeight()+6;rowHeight=std::max(rowHeight,tileHeight);
            }
            rowY+=std::max(rowHeight,g_scanning.load()?kMapScanRowStep:0.0)+16;
        }
    }
    QRectF bounds=g_mapScene->itemsBoundingRect();g_mapScene->setSceneRect(bounds.adjusted(-32,-32,32,32));
    if(g_mapView){
        QGraphicsView* view=g_mapView;
        QTimer::singleShot(0,view,[view,preserveViewport,previousTransform,previousCenter](){
            QRectF bounds=view->scene()->sceneRect();view->setTransform(previousTransform);
            if(preserveViewport){
                qreal scaleX=std::max<qreal>(0.01,std::abs(view->transform().m11())),scaleY=std::max<qreal>(0.01,std::abs(view->transform().m22()));
                qreal halfWidth=view->viewport()->width()/(2*scaleX),halfHeight=view->viewport()->height()/(2*scaleY);QPointF center=previousCenter;
                if(bounds.width()>2*halfWidth)center.setX(std::max(bounds.left()+halfWidth,std::min(center.x(),bounds.right()-halfWidth)));else center.setX(bounds.center().x());
                if(bounds.height()>2*halfHeight)center.setY(std::max(bounds.top()+halfHeight,std::min(center.y(),bounds.bottom()-halfHeight)));else center.setY(bounds.center().y());
                view->centerOn(center);
            }else{
                qreal viewportWidth=std::max<qreal>(1,view->viewport()->width());
                qreal target=std::min<qreal>(1.0,viewportWidth/std::max<qreal>(1,bounds.width()));target=std::max<qreal>(0.35,target);
                view->setTransform(QTransform::fromScale(target,target));
                qreal visibleHalfHeight=view->viewport()->height()/(2*target);view->centerOn(QPointF(bounds.center().x(),bounds.top()+visibleHalfHeight));
            }
        });
        if(g_mainTabs&&g_mainTabs->currentIndex()==g_mapTabIndex)g_mapViewInitialized=true;
    }
}
void FitMapViewToContents() {
    if(!g_mapView||!g_mapScene)return;QRectF bounds=g_mapScene->itemsBoundingRect();if(!bounds.isValid()||bounds.isEmpty())bounds=g_mapScene->sceneRect();if(!bounds.isValid()||bounds.isEmpty())return;
    bounds=bounds.adjusted(-28,-28,28,28);g_mapScene->setSceneRect(bounds);g_mapView->resetTransform();g_mapView->fitInView(bounds,Qt::KeepAspectRatio);g_mapView->centerOn(bounds.center());g_mapUserNavigated=false;g_mapViewInitialized=true;
}
void RequestMapFit() {g_mapUserNavigated=false;RefreshMap();QTimer::singleShot(0,g_mapView,[](){FitMapViewToContents();});}
void RefreshRouterPage() {
    if(!g_routerInfo)return;std::wstring gateway,vendor,model,response,mac,ranking;std::vector<std::wstring> pages,metadata,accessChecks;
    {std::lock_guard<std::mutex> lock(g_dataMutex);gateway=g_network.gatewayText;vendor=g_routerVendor;model=g_routerModel;response=g_routerResponseTime;mac=g_routerMac;pages=g_routerPages;metadata=g_routerMetadata;accessChecks=g_routerAccessChecks;ranking=g_routerSiteListVersion;}
    QString html=QStringLiteral("<h3>Router details</h3><b>Gateway:</b> %1<br/>").arg(Html(Q(gateway)));
    if(!vendor.empty())html+=QStringLiteral("<b>Company:</b> %1<br/>").arg(Html(Q(vendor)));if(!model.empty())html+=QStringLiteral("<b>Model:</b> %1<br/>").arg(Html(Q(model)));if(!response.empty())html+=QStringLiteral("<b>Response time:</b> %1<br/>").arg(Html(Q(response)));
    if(!mac.empty())html+=QStringLiteral("<b>MAC:</b> %1<br/>").arg(Html(Q(mac)));
    if(!metadata.empty()){html+=QStringLiteral("<br/><b>Additional metadata</b><br/>");for(const auto& item:metadata)html+=Html(Q(item))+QStringLiteral("<br/>");}
    html+=QStringLiteral("<br/><b>Blocked pages</b><br/>");
    const QString search=g_routerBlockedSearch?g_routerBlockedSearch->text().trimmed():QString();int matches=0;
    for(const auto& item:accessChecks){QString text=Q(item);if(!search.isEmpty()&&!text.contains(search,Qt::CaseInsensitive))continue;++matches;}
    if(matches==0){if(!search.isEmpty()&&!accessChecks.empty())html+=QStringLiteral("No blocked pages match this search.<br/>");else if(g_routerSiteCheckRunning.load())html+=QStringLiteral("Checking ranked websites for network restrictions…<br/>");else if(ranking==L"Unavailable")html+=QStringLiteral("The latest Tranco ranking could not be downloaded, so ranked sites were not checked.<br/>");else if(ranking==L"Disabled")html+=QStringLiteral("Blocked URL checks are disabled in Settings.<br/>");else html+=QStringLiteral("No blocked pages detected.<br/>");}
    else{html+=QStringLiteral("<ul>");for(const auto& item:accessChecks){QString text=Html(Q(item));if(!search.isEmpty()&&!Q(item).contains(search,Qt::CaseInsensitive))continue;html+=QStringLiteral("<li><span style=\"color:#9a6700\">%1</span></li>").arg(text);}html+=QStringLiteral("</ul>");}
    if(!ranking.empty()&&ranking!=L"Not checked")html+=QStringLiteral("<small>Ranking source: Tranco %1. Only likely network restriction responses are listed.</small><br/>").arg(Html(Q(ranking)));
    html+=QStringLiteral("<br/><b>Hosted pages</b><br/>");
    if(pages.empty())html+=QStringLiteral("No page responses found on the checked ports.");
    for(const auto& page:pages){QString redirect=PageRedirectUrl(page),url=redirect.isEmpty()?PageUrl(page):redirect,status=PageStatus(page),route=HostedPageDisplayRoute(page);HostedPageMetadata pageMetadata;if(PageCode(page)==200)pageMetadata=HostedPageMetadataFor(url);QString icon=PageCode(page)==200?ImageDataUrl(pageMetadata.icon.isNull()?DefaultPageIcon():pageMetadata.icon):QString(),preview=ImageDataUrl(pageMetadata.preview);
        if(!icon.isEmpty())html+=QStringLiteral("<img width=\"16\" height=\"16\" src=\"%1\"> ").arg(icon);
        if(!preview.isEmpty())html+=QStringLiteral("<a href=\"%1\"><img width=\"360\" src=\"%2\"></a><br/>").arg(Html(url),preview);
        html+=QStringLiteral("<a href=\"%1\">%2</a> &nbsp; %3").arg(Html(url),Html(route),Html(status));
        html+=QStringLiteral("<br/><br/>");
    }
    g_routerInfo->setHtml(html);
}


std::wstring HttpGet(const std::wstring& host, INTERNET_PORT port, const std::wstring& path, bool secure, DWORD timeoutMs = 1800,std::wstring* finalUrlOut=nullptr) {
    HINTERNET session=WinHttpOpen(L"Advanced IP Scanner insights/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                  WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session)return L"";
    WinHttpSetTimeouts(session,(int)timeoutMs,(int)timeoutMs,(int)timeoutMs,(int)timeoutMs);
    HINTERNET connection=WinHttpConnect(session,host.c_str(),port,0);
    HINTERNET request=connection?WinHttpOpenRequest(connection,L"GET",path.c_str(),nullptr,WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES,secure?WINHTTP_FLAG_SECURE:0):nullptr;
    auto tracked=TrackHttpRequest(request);
    std::wstring body;
    if(request&&HttpRequestOpen(tracked)&&WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)&&WinHttpReceiveResponse(request,nullptr)){
        wchar_t status[16]{};DWORD bytes=sizeof(status);
        if(WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE,WINHTTP_HEADER_NAME_BY_INDEX,status,&bytes,WINHTTP_NO_HEADER_INDEX))body=status;
        if(finalUrlOut){DWORD urlBytes=0;WinHttpQueryOption(request,WINHTTP_OPTION_URL,nullptr,&urlBytes);if(GetLastError()==ERROR_INSUFFICIENT_BUFFER&&urlBytes>=sizeof(wchar_t)){std::vector<wchar_t> buffer((urlBytes/sizeof(wchar_t))+1);DWORD supplied=urlBytes;if(WinHttpQueryOption(request,WINHTTP_OPTION_URL,buffer.data(),&supplied))*finalUrlOut=Trim(buffer.data());}}
    }
    if(request)CloseHttpRequest(request,tracked);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);return body;
}
std::wstring DevicePageUrl(const std::wstring& host,unsigned short port,const std::wstring& path,bool secure) {
    std::wstring url=secure?L"https://":L"http://";url+=host;
    if((secure&&port!=443)||(!secure&&port!=80))url+=L":"+std::to_wstring(port);
    url+=path;return url;
}
bool HttpPageAvailable(const std::wstring& status) {
    return !status.empty();
}
struct IppDetails { std::wstring name,details; };
IppDetails QueryIppPrinter(const std::wstring& host,INTERNET_PORT port=631,bool secure=false) {
    IppDetails result;std::vector<unsigned char> request={1,1,0,0x0b,0,0,0,1};
    auto add16=[&](unsigned value){request.push_back((unsigned char)(value>>8));request.push_back((unsigned char)value);};
    auto attribute=[&](unsigned char valueTag,const std::string& name,const std::string& value){request.push_back(valueTag);add16((unsigned)name.size());request.insert(request.end(),name.begin(),name.end());add16((unsigned)value.size());request.insert(request.end(),value.begin(),value.end());};
    request.push_back(0x01);attribute(0x47,"attributes-charset","utf-8");attribute(0x48,"attributes-natural-language","en");
    std::wstring uri=(secure?L"ipps://":L"ipp://")+host+L":"+std::to_wstring(port)+L"/ipp/print";attribute(0x45,"printer-uri",WideToUtf8(uri));
    const char* requested[]={"printer-name","printer-make-and-model","printer-info","printer-location","printer-state","document-format-supported","ipp-versions-supported"};
    for(size_t i=0;i<std::size(requested);++i){request.push_back(0x44);if(i==0){std::string n="requested-attributes";add16((unsigned)n.size());request.insert(request.end(),n.begin(),n.end());}else add16(0);std::string value=requested[i];add16((unsigned)value.size());request.insert(request.end(),value.begin(),value.end());}
    request.push_back(0x03);
    HINTERNET session=WinHttpOpen(L"Advanced IP Scanner insights/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);if(!session)return result;WinHttpSetTimeouts(session,700,700,700,900);
    HINTERNET connection=WinHttpConnect(session,host.c_str(),port,0);std::vector<unsigned char> response;
    const wchar_t* paths[]={L"/ipp/print",L"/ipp/printer",L"/"};
    for(const wchar_t* path:paths){HINTERNET handle=connection?WinHttpOpenRequest(connection,L"POST",path,nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,secure?WINHTTP_FLAG_SECURE:0):nullptr;
        if(handle){const wchar_t headers[]=L"Content-Type: application/ipp\r\n";if(WinHttpSendRequest(handle,headers,(DWORD)-1,request.data(),(DWORD)request.size(),(DWORD)request.size(),0)&&WinHttpReceiveResponse(handle,nullptr)){DWORD available=0;response.clear();while(response.size()<128*1024&&WinHttpQueryDataAvailable(handle,&available)&&available){DWORD chunk=(DWORD)std::min<size_t>(available,128*1024-response.size());size_t old=response.size();response.resize(old+chunk);DWORD read=0;if(!WinHttpReadData(handle,response.data()+old,chunk,&read)){response.resize(old);break;}response.resize(old+read);}}WinHttpCloseHandle(handle);}
        if(response.size()>8&&response[0]==1&&response[1]>=0&&response[1]<=2)break;
    }
    if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);if(response.size()<8||response[0]!=1)return result;
    std::map<std::string,std::vector<std::wstring>> values;size_t offset=8;std::string currentName;
    while(offset<response.size()){
        unsigned char tag=response[offset++];if(tag==0x03)break;if(tag<=0x0f)continue;if(offset+2>response.size())break;unsigned nameLength=((unsigned)response[offset]<<8)|response[offset+1];offset+=2;if(offset+nameLength+2>response.size())break;
        if(nameLength){currentName.assign((const char*)response.data()+offset,nameLength);offset+=nameLength;}unsigned valueLength=((unsigned)response[offset]<<8)|response[offset+1];offset+=2;if(offset+valueLength>response.size())break;
        std::wstring value;if(valueLength==4&&(tag==0x21||tag==0x23)){value=std::to_wstring(((unsigned)response[offset]<<24)|((unsigned)response[offset+1]<<16)|((unsigned)response[offset+2]<<8)|response[offset+3]);}
        else if(valueLength)value=Trim(Utf8ToWide(std::string((const char*)response.data()+offset,valueLength)));
        if(!currentName.empty()&&!value.empty())values[currentName].push_back(value);offset+=valueLength;
    }
    auto get=[&](const char* key){auto found=values.find(key);return found==values.end()||found->second.empty()?std::wstring():found->second.front();};
    result.name=get("printer-name");std::vector<std::wstring> lines;auto addLine=[&](const wchar_t* label,const char* key){std::wstring value=get(key);if(!value.empty())lines.push_back(std::wstring(label)+L": "+value);};
    addLine(L"Make and model","printer-make-and-model");addLine(L"Location","printer-location");addLine(L"IPP versions","ipp-versions-supported");
    auto formats=values.find("document-format-supported");if(formats!=values.end()){std::wstring text;for(size_t i=0;i<formats->second.size()&&i<12;++i){if(!text.empty())text+=L", ";text+=formats->second[i];}if(!text.empty())lines.push_back(L"Formats: "+text);}
    auto state=get("printer-state");if(!state.empty()){int code=_wtoi(state.c_str());const wchar_t* label=code==3?L"Idle":code==4?L"Processing":code==5?L"Stopped":L"Reported state";lines.push_back(std::wstring(L"State: ")+label);}
    for(size_t i=0;i<lines.size();++i){if(i)result.details+=L"; ";result.details+=lines[i];}return result;
}
std::wstring ClientRedirectFromHtml(const std::wstring& baseUrl,const std::wstring& markup);
struct HostedPageResolution { std::wstring status,effectiveUrl,body; };
HostedPageResolution ResolveHostedPage(const std::wstring& url,DWORD timeoutMs=kHostedPageTimeoutMs,size_t bodyLimit=1024*1024);
constexpr size_t kHostedPageHtmlCacheLimit=256;
constexpr size_t kHostedPageHtmlEntryLimit=512*1024;
void CacheHostedPageHtml(const std::wstring& url,const std::wstring& html) {
    if(url.empty()||html.empty()||html.size()>kHostedPageHtmlEntryLimit)return;QString keyText=CanonicalUrlKey(Q(url));if(keyText.isEmpty())return;
    std::lock_guard<std::mutex> lock(g_dataMutex);std::wstring key=keyText.toStdWString();if(g_hostedPageHtml.size()>=kHostedPageHtmlCacheLimit&&g_hostedPageHtml.find(key)==g_hostedPageHtml.end())g_hostedPageHtml.erase(g_hostedPageHtml.begin());g_hostedPageHtml[key]=html;
}
std::wstring CachedHostedPageHtml(const std::wstring& url) {
    QString keyText=CanonicalUrlKey(Q(url));if(keyText.isEmpty())return {};std::lock_guard<std::mutex> lock(g_dataMutex);auto found=g_hostedPageHtml.find(keyText.toStdWString());return found==g_hostedPageHtml.end()?std::wstring():found->second;
}
void EnableHttpContentDecompression(HINTERNET request) {
    if(!request)return;DWORD flags=WINHTTP_DECOMPRESSION_FLAG_ALL;WinHttpSetOption(request,WINHTTP_OPTION_DECOMPRESSION,&flags,sizeof(flags));
}
void InspectDeviceDetails(Device& device) {
    if(!device.online)return;
    struct WebPort { unsigned short port; bool secure; int rootCode=0; };
    struct WebProbeResult { std::wstring status,finalUrl,clientUrl,body; };
    const std::array<WebPort,13> possible={{{80,false},{81,false},{443,true},{3000,false},{5000,false},{5001,true},{8000,false},{8008,false},{8080,false},{8081,false},{8443,true},{8888,false},{9090,false}}};
    std::vector<WebPort> candidates;if(g_hostedPageScan.load())for(const auto& item:possible)if(HasPort(device,item.port))candidates.push_back(item);
    std::vector<std::future<WebProbeResult>> rootChecks;for(const auto& item:candidates)rootChecks.push_back(std::async(std::launch::async,[host=device.ip,item](){WebProbeResult result;HostedPageResolution page=ResolveHostedPage(DevicePageUrl(host,item.port,L"/",item.secure),kHostedPageTimeoutMs);result.status=page.status;result.finalUrl=page.effectiveUrl;result.body=page.body;return result;}));
    std::vector<WebPort> responding;
    for(size_t i=0;i<rootChecks.size();++i){try{WebProbeResult result=rootChecks[i].get();int code=_wtoi(result.status.c_str());candidates[i].rootCode=code;std::wstring page=DevicePageUrl(device.ip,candidates[i].port,L"/",candidates[i].secure),effective=result.finalUrl.empty()?page:result.finalUrl;if(code==200)CacheHostedPageHtml(effective,result.body);if(HttpPageAvailable(result.status)&&code!=404&&!HostedPageConflictsWithService(device.ports,effective))device.pages.push_back(HttpPageRecord(page,result.status,effective));else if(result.status.empty()&&!HostedPageConflictsWithService(device.ports,page))device.pages.push_back(page+L" (timeout)");if((code>=200&&code<400)||code==404)responding.push_back(candidates[i]);}catch(...){}}
    const std::array<const wchar_t*,3> paths={L"/login",L"/login.html",L"/index.html"};
    std::vector<std::future<WebProbeResult>> pageChecks;std::vector<std::wstring> pageUrls;
    for(const auto& item:responding)for(const auto* path:paths){if(g_cancelRequested.load())break;if(item.rootCode==200&&wcscmp(path,L"/index.html")==0)continue;std::wstring route=path;pageUrls.push_back(DevicePageUrl(device.ip,item.port,route,item.secure));pageChecks.push_back(std::async(std::launch::async,[host=device.ip,item,route](){WebProbeResult result;HostedPageResolution page=ResolveHostedPage(DevicePageUrl(host,item.port,route,item.secure),kHostedPageTimeoutMs);result.status=page.status;result.finalUrl=page.effectiveUrl;result.body=page.body;return result;}));}
    for(size_t i=0;i<pageChecks.size();++i){try{WebProbeResult result=pageChecks[i].get();std::wstring effective=result.finalUrl.empty()?pageUrls[i]:result.finalUrl;if(_wtoi(result.status.c_str())==200)CacheHostedPageHtml(effective,result.body);if(HttpPageAvailable(result.status)&&_wtoi(result.status.c_str())!=404&&!HostedPageConflictsWithService(device.ports,effective))device.pages.push_back(HttpPageRecord(pageUrls[i],result.status,effective));else if(result.status.empty()&&!HostedPageConflictsWithService(device.ports,pageUrls[i]))device.pages.push_back(pageUrls[i]+L" (timeout)");}catch(...){}}
    if(g_printerMetadataScan.load()&&HasPort(device,631)){IppDetails ipp=QueryIppPrinter(device.ip);if(IsFallbackName(device.name,device.ip)&&!ipp.name.empty())device.name=ipp.name;device.printerInfo=ipp.details;}
    if(g_sharedFolderScan.load()&&(HasPort(device,445)||HasPort(device,139))){
        std::wstring server=L"\\\\"+device.ip;LPCWSTR serverName=server.c_str();if(device.ip==g_network.localText){server=L"\\\\localhost";serverName=nullptr;}DWORD resume=0;
        do{
            LPBYTE buffer=nullptr;DWORD read=0,total=0;NET_API_STATUS result=NetShareEnum(const_cast<LPWSTR>(serverName),1,&buffer,MAX_PREFERRED_LENGTH,&read,&total,&resume);
            if((result==NERR_Success||result==ERROR_MORE_DATA)&&buffer){auto* shares=reinterpret_cast<SHARE_INFO_1*>(buffer);for(DWORD i=0;i<read;++i){if((shares[i].shi1_type&STYPE_MASK)!=STYPE_DISKTREE||!shares[i].shi1_netname)continue;std::wstring name=shares[i].shi1_netname;if(name.empty()||name.back()==L'$')continue;device.shares.push_back(name);
                    if(device.sharedFiles.size()<20){std::wstring pattern=server+L"\\"+name+L"\\*";WIN32_FIND_DATAW entry{};HANDLE search=FindFirstFileW(pattern.c_str(),&entry);if(search!=INVALID_HANDLE_VALUE){do{if(!(entry.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&wcscmp(entry.cFileName,L".")!=0&&wcscmp(entry.cFileName,L"..")!=0)device.sharedFiles.push_back(name+L"\\"+entry.cFileName);}while(device.sharedFiles.size()<20&&FindNextFileW(search,&entry));FindClose(search);}}
                }}
            if(buffer)NetApiBufferFree(buffer);if(result!=ERROR_MORE_DATA||!buffer)break;
        }while(true);
    }
    NormalizePageRecords(device.pages);
    device.type=InferDeviceType(device);
}
std::wstring HttpHeader(const std::wstring& host, INTERNET_PORT port, const std::wstring& path, DWORD query,const wchar_t* customName=nullptr) {
    HINTERNET session=WinHttpOpen(L"Advanced IP Scanner insights/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session)return L"";WinHttpSetTimeouts(session,1200,1200,1200,1200);
    HINTERNET connection=WinHttpConnect(session,host.c_str(),port,0);
    const bool secure=port==INTERNET_DEFAULT_HTTPS_PORT||port==16993;
    HINTERNET request=connection?WinHttpOpenRequest(connection,L"GET",path.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,secure?WINHTTP_FLAG_SECURE:0):nullptr;
    if(request&&port==16993){DWORD flags=SECURITY_FLAG_IGNORE_UNKNOWN_CA|SECURITY_FLAG_IGNORE_CERT_CN_INVALID|SECURITY_FLAG_IGNORE_CERT_DATE_INVALID|SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;WinHttpSetOption(request,WINHTTP_OPTION_SECURITY_FLAGS,&flags,sizeof(flags));}
    std::wstring value;
    if(request&&WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)&&WinHttpReceiveResponse(request,nullptr)){
        LPCWSTR headerName=customName?customName:WINHTTP_HEADER_NAME_BY_INDEX;DWORD bytes=0;WinHttpQueryHeaders(request,query,headerName,nullptr,&bytes,WINHTTP_NO_HEADER_INDEX);
        if(GetLastError()==ERROR_INSUFFICIENT_BUFFER&&bytes){value.resize(bytes/sizeof(wchar_t));if(WinHttpQueryHeaders(request,query,headerName,&value[0],&bytes,WINHTTP_NO_HEADER_INDEX)&&!value.empty()&&value.back()==L'\0')value.pop_back();else value.clear();}
    }
    if(request)WinHttpCloseHandle(request);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);return Trim(value);
}
std::wstring SsdpLocation(IN_ADDR gateway) {
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return L"";
    sockaddr_in multicast{};multicast.sin_family=AF_INET;multicast.sin_port=htons(1900);InetPtonW(AF_INET,L"239.255.255.250",&multicast.sin_addr);
    const char request[]="M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n";
    sendto(socketHandle,request,(int)sizeof(request)-1,0,reinterpret_cast<sockaddr*>(&multicast),sizeof(multicast));
    fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{1,500000};
    std::wstring location;
    if(select(0,&readable,nullptr,nullptr,&timeout)>0){char response[8192]{};sockaddr_in source{};int sourceLength=sizeof(source);int bytes=recvfrom(socketHandle,response,sizeof(response)-1,0,reinterpret_cast<sockaddr*>(&source),&sourceLength);
        if(bytes>0&&source.sin_addr.s_addr==gateway.s_addr){std::string text(response,(size_t)bytes);std::string lower=text;std::transform(lower.begin(),lower.end(),lower.begin(),[](unsigned char c){return (char)tolower(c);});size_t pos=lower.find("location:");if(pos!=std::string::npos){pos+=9;size_t end=text.find_first_of("\r\n",pos);if(end==std::string::npos)end=text.size();location=Utf8ToWide(text.substr(pos,end-pos));location=Trim(location);}}
    }
    closesocket(socketHandle);return location;
}
std::wstring HttpGetBody(const std::wstring& url,DWORD timeoutMs,std::wstring* finalUrlOut,std::wstring* statusOut,size_t bodyLimit,bool allowUntrustedTls) {
    URL_COMPONENTSW parts{};parts.dwStructSize=sizeof(parts);wchar_t host[256]{},path[2048]{};
    parts.lpszHostName=host;parts.dwHostNameLength=_countof(host);parts.lpszUrlPath=path;parts.dwUrlPathLength=_countof(path);
    if(!WinHttpCrackUrl(url.c_str(),(DWORD)url.size(),0,&parts))return L"";
    std::wstring hostText(host,parts.dwHostNameLength),pathText(path,parts.dwUrlPathLength);if(pathText.empty())pathText=L"/";
    if(parts.dwExtraInfoLength&&parts.lpszExtraInfo)pathText.append(parts.lpszExtraInfo,parts.dwExtraInfoLength);
    bool secure=parts.nScheme==INTERNET_SCHEME_HTTPS;INTERNET_PORT port=parts.nPort;
    HINTERNET session=WinHttpOpen(L"Advanced IP Scanner insights/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session)return L"";WinHttpSetTimeouts(session,(int)timeoutMs,(int)timeoutMs,(int)timeoutMs,(int)timeoutMs);HINTERNET connection=WinHttpConnect(session,hostText.c_str(),port,0);
    HINTERNET request=connection?WinHttpOpenRequest(connection,L"GET",pathText.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,secure?WINHTTP_FLAG_SECURE:0):nullptr;
    if(request&&secure&&allowUntrustedTls){DWORD flags=SECURITY_FLAG_IGNORE_UNKNOWN_CA|SECURITY_FLAG_IGNORE_CERT_CN_INVALID|SECURITY_FLAG_IGNORE_CERT_DATE_INVALID|SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;WinHttpSetOption(request,WINHTTP_OPTION_SECURITY_FLAGS,&flags,sizeof(flags));}
    auto tracked=TrackHttpRequest(request);EnableHttpContentDecompression(request);
    std::string body;
    if(request&&HttpRequestOpen(tracked)&&WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)&&WinHttpReceiveResponse(request,nullptr)){
        if(statusOut){wchar_t status[16]{};DWORD bytes=sizeof(status);if(WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE,WINHTTP_HEADER_NAME_BY_INDEX,status,&bytes,WINHTTP_NO_HEADER_INDEX))*statusOut=status;}
        if(finalUrlOut){DWORD bytes=0;WinHttpQueryOption(request,WINHTTP_OPTION_URL,nullptr,&bytes);if(GetLastError()==ERROR_INSUFFICIENT_BUFFER&&bytes){std::wstring effective(bytes/sizeof(wchar_t),L'\0');if(WinHttpQueryOption(request,WINHTTP_OPTION_URL,&effective[0],&bytes)){if(!effective.empty()&&effective.back()==L'\0')effective.pop_back();*finalUrlOut=std::move(effective);}}}
        DWORD available=0;bodyLimit=std::max<size_t>(1,std::min<size_t>(bodyLimit,1024*1024));while(WinHttpQueryDataAvailable(request,&available)&&available&&body.size()<bodyLimit){DWORD chunk=(DWORD)std::min<size_t>(available,bodyLimit-body.size());size_t old=body.size();body.resize(old+chunk);DWORD read=0;if(!WinHttpReadData(request,&body[old],chunk,&read)){body.resize(old);break;}body.resize(old+read);}
    }
    if(request)CloseHttpRequest(request,tracked);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);
    if(body.empty())return L"";std::wstring result=Utf8ToWide(body);if(result.empty()){int count=MultiByteToWideChar(CP_ACP,0,body.data(),(int)body.size(),nullptr,0);result.resize(count);if(count)MultiByteToWideChar(CP_ACP,0,body.data(),(int)body.size(),&result[0],count);}return result;
}
std::wstring XmlTag(const std::wstring& xml,const std::wstring& tag) {
    std::wstring lower=xml;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);std::wstring open=L"<"+tag,close=L"</"+tag+L">";
    std::transform(open.begin(),open.end(),open.begin(),towlower);std::transform(close.begin(),close.end(),close.begin(),towlower);
    size_t start=lower.find(open);if(start==std::wstring::npos)return L"";start=lower.find(L'>',start);if(start==std::wstring::npos)return L"";size_t end=lower.find(close,start+1);if(end==std::wstring::npos)return L"";
    std::wstring value=Trim(xml.substr(start+1,end-start-1));for(const auto& entity:{std::pair<std::wstring,std::wstring>{L"&amp;",L"&"},{L"&lt;",L"<"},{L"&gt;",L">"},{L"&quot;",L"\""},{L"&apos;",L"'"},{L"&AElig;",L"Æ"},{L"&aelig;",L"æ"},{L"&Oslash;",L"Ø"},{L"&oslash;",L"ø"},{L"&Aring;",L"Å"},{L"&aring;",L"å"}}){size_t pos=0;while((pos=value.find(entity.first,pos))!=std::wstring::npos){value.replace(pos,entity.first.size(),entity.second);pos+=entity.second.size();}}
    for(size_t pos=0;(pos=value.find(L"&#",pos))!=std::wstring::npos;){size_t semicolon=value.find(L';',pos+2);if(semicolon==std::wstring::npos||semicolon-pos>12){pos+=2;continue;}size_t digit=pos+2;int base=10;if(digit<semicolon&&(value[digit]==L'x'||value[digit]==L'X')){base=16;++digit;}if(digit==semicolon){pos=semicolon+1;continue;}unsigned long codepoint=0;bool valid=true;for(;digit<semicolon;++digit){wchar_t ch=value[digit];int number=(ch>=L'0'&&ch<=L'9')?(ch-L'0'):(ch>=L'a'&&ch<=L'f')?(ch-L'a'+10):(ch>=L'A'&&ch<=L'F')?(ch-L'A'+10):-1;if(number<0||number>=base||codepoint>0x10ffffUL/(unsigned long)base){valid=false;break;}codepoint=codepoint*(unsigned long)base+(unsigned long)number;}if(!valid||codepoint==0||codepoint>0x10ffffUL||(codepoint>=0xd800UL&&codepoint<=0xdfffUL)){pos=semicolon+1;continue;}std::wstring decoded;if(codepoint<=0xffffUL)decoded.push_back((wchar_t)codepoint);else{codepoint-=0x10000UL;decoded.push_back((wchar_t)(0xd800UL+(codepoint>>10)));decoded.push_back((wchar_t)(0xdc00UL+(codepoint&0x3ffUL)));}value.replace(pos,semicolon-pos+1,decoded);pos+=decoded.size();}
    return value;
}
void AddDeviceDetail(Device& device,const std::wstring& detail) {
    if(detail.empty()||std::find(device.detailLines.begin(),device.detailLines.end(),detail)!=device.detailLines.end())return;
    device.detailLines.push_back(detail);
}
std::wstring TcpRequestResponse(IN_ADDR address,unsigned short port,const std::string& request) {
    SOCKET socketHandle=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(socketHandle==INVALID_SOCKET)return L"";
    u_long nonblocking=1;ioctlsocket(socketHandle,FIONBIO,&nonblocking);sockaddr_in peer{};peer.sin_family=AF_INET;peer.sin_addr=address;peer.sin_port=htons(port);
    int rc=connect(socketHandle,reinterpret_cast<sockaddr*>(&peer),sizeof(peer));if(rc==SOCKET_ERROR&&WSAGetLastError()!=WSAEWOULDBLOCK&&WSAGetLastError()!=WSAEINPROGRESS){closesocket(socketHandle);return L"";}
    fd_set writable;FD_ZERO(&writable);FD_SET(socketHandle,&writable);timeval connectTimeout{0,350000};if(select(0,nullptr,&writable,nullptr,&connectTimeout)<=0){closesocket(socketHandle);return L"";}
    int error=1,errorLength=sizeof(error);if(getsockopt(socketHandle,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&errorLength)!=0||error!=0){closesocket(socketHandle);return L"";}
    if(send(socketHandle,request.data(),(int)request.size(),0)==SOCKET_ERROR){closesocket(socketHandle);return L"";}
    fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval responseTimeout{0,450000};std::string bytes;
    if(select(0,&readable,nullptr,nullptr,&responseTimeout)>0){char buffer[4096]{};int received=recv(socketHandle,buffer,sizeof(buffer)-1,0);if(received>0)bytes.assign(buffer,(size_t)received);}
    closesocket(socketHandle);if(bytes.empty())return L"";return Trim(Utf8ToWide(bytes));
}
bool ContainsInsensitive(std::wstring text,const wchar_t* needle) {
    std::transform(text.begin(),text.end(),text.begin(),towlower);std::wstring pattern=needle;std::transform(pattern.begin(),pattern.end(),pattern.begin(),towlower);return text.find(pattern)!=std::wstring::npos;
}
void InspectLenovoMethods(Device& device) {
    if(!g_lenovoDiscovery.load())return;
    const bool lenovo=ContainsInsensitive(device.vendor,L"lenovo")||ContainsInsensitive(device.name,L"lenovo")||ContainsInsensitive(device.name,L"thinkpad")||ContainsInsensitive(device.model,L"thinkpad");
    const bool amt=HasPort(device,664)||HasPort(device,16992)||HasPort(device,16993)||HasPort(device,16994)||HasPort(device,16995);
    if(!lenovo&&!amt)return;
    const std::pair<unsigned short,const wchar_t*> ports[]={{664,L"DASH / AMT HTTPS"},{16992,L"Intel AMT HTTP"},{16993,L"Intel AMT HTTPS"},{16994,L"Intel AMT redirection"},{16995,L"Intel AMT TLS redirection"}};
    for(const auto& item:ports)if(HasPort(device,item.first))AddDeviceDetail(device,std::wstring(item.second)+L" is open on TCP port "+std::to_wstring(item.first)+L".");
    for(unsigned short port:{(unsigned short)16992,(unsigned short)16993})if(HasPort(device,port)){
        const wchar_t* scheme=port==16993?L"https://":L"http://";
        for(const wchar_t* path:{L"/",L"/index.htm",L"/logon.htm"}){
            std::wstring status,finalUrl;std::wstring body=HttpGetBody(std::wstring(scheme)+device.ip+L":"+std::to_wstring(port)+path,1200,&finalUrl,&status,128*1024,true);
            if(!status.empty())AddDeviceDetail(device,L"Intel AMT WebUI "+std::wstring(path)+L" on TCP "+std::to_wstring(port)+L" returned HTTP "+status+L".");
            std::wstring title=Trim(XmlTag(body,L"title"));if(!title.empty()&&!IsGenericPageTitle(title)){
                AddDeviceDetail(device,L"Intel AMT page title: "+title);
                if(IsInferredName(device)&&(ContainsInsensitive(title,L"Lenovo")||ContainsInsensitive(title,L"ThinkPad")))device.name=title;
            }
        }
        std::wstring server=HttpHeader(device.ip,(INTERNET_PORT)port,L"/",WINHTTP_QUERY_SERVER);if(!server.empty())AddDeviceDetail(device,L"Intel AMT HTTP server: "+server);
        std::wstring auth=HttpHeader(device.ip,(INTERNET_PORT)port,L"/",WINHTTP_QUERY_CUSTOM,L"WWW-Authenticate");if(!auth.empty())AddDeviceDetail(device,L"Intel AMT authentication scheme: "+auth);
    }
    if(HasPort(device,5985)){
        std::wstring status,finalUrl;HttpGetBody(L"http://"+device.ip+L":5985/wsman",1000,&finalUrl,&status,16*1024);
        if(!status.empty())AddDeviceDetail(device,L"Windows Remote Management /wsman returned HTTP "+status+L".");
        std::wstring auth=HttpHeader(device.ip,5985,L"/wsman",WINHTTP_QUERY_CUSTOM,L"WWW-Authenticate");if(!auth.empty())AddDeviceDetail(device,L"WinRM authentication scheme: "+auth);
        std::wstring server=HttpHeader(device.ip,5985,L"/wsman",WINHTTP_QUERY_SERVER);if(!server.empty())AddDeviceDetail(device,L"WinRM HTTP server: "+server);
    }
}
void InspectSmartboardMethods(Device& device) {
    if(!g_smartboardDiscovery.load())return;
    const std::pair<unsigned short,const wchar_t*> ports[]={{4660,L"Prowise TCP/IP control"},{3689,L"Prowise casting control"},{5297,L"Prowise casting control"},{5298,L"Prowise casting control"},{554,L"RTSP"},{7000,L"AirPlay"},{7100,L"AirPlay"},{7236,L"Miracast"},{7250,L"Miracast"},{8008,L"Google Cast device description"},{8009,L"Google Cast"},{8082,L"Prowise Reflect WebSocket"},{8085,L"Prowise Reflect socket"},{8443,L"Google Cast HTTPS"}};
    bool anySpecificPort=false;for(const auto& item:ports)if(HasPort(device,item.first)){AddDeviceDetail(device,std::wstring(item.second)+L" is open on TCP port "+std::to_wstring(item.first)+L".");anySpecificPort=true;}
    if(HasPort(device,8008)){
        std::wstring status,finalUrl;std::wstring xml=HttpGetBody(L"http://"+device.ip+L":8008/ssdp/device-desc.xml",1200,&finalUrl,&status,128*1024);
        if(!status.empty())AddDeviceDetail(device,L"Google Cast DIAL device description returned HTTP "+status+L".");
        const std::wstring friendly=Trim(XmlTag(xml,L"friendlyName")),manufacturer=Trim(XmlTag(xml,L"manufacturer")),modelName=Trim(XmlTag(xml,L"modelName")),modelNumber=Trim(XmlTag(xml,L"modelNumber")),serial=Trim(XmlTag(xml,L"serialNumber")),deviceType=Trim(XmlTag(xml,L"deviceType"));
        if(!friendly.empty()){AddDeviceDetail(device,L"Google Cast device name: "+friendly);if(IsInferredName(device))device.name=friendly;}
        if(!manufacturer.empty()){AddDeviceDetail(device,L"Google Cast manufacturer: "+manufacturer);if(device.vendor.empty())device.vendor=manufacturer;}
        if(!modelName.empty()||!modelNumber.empty()){device.model=modelName;if(!modelNumber.empty()){if(!device.model.empty())device.model+=L" ";device.model+=modelNumber;}AddDeviceDetail(device,L"Google Cast model: "+device.model);}
        if(!serial.empty())AddDeviceDetail(device,L"Google Cast serial number: "+serial);
        if(!deviceType.empty())AddDeviceDetail(device,L"Google Cast device type: "+deviceType);
    }
    for(unsigned short port:{(unsigned short)7000,(unsigned short)7100})if(HasPort(device,port)){
        IN_ADDR address{};if(InetPtonW(AF_INET,device.ip.c_str(),&address)==1){std::wstring response=TcpRequestResponse(address,port,"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Advanced IP Scanner insights/1.0\r\n\r\n");if(!response.empty()){
            size_t lineEnd=response.find_first_of(L"\r\n");AddDeviceDetail(device,L"AirPlay RTSP response: "+response.substr(0,lineEnd));
            std::wstring lower=response;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);
            for(const wchar_t* header:{L"server:",L"public:",L"allow:",L"www-authenticate:"}){std::wstring key=header;std::transform(key.begin(),key.end(),key.begin(),towlower);size_t start=lower.find(key);if(start==std::wstring::npos)continue;start+=key.size();while(start<response.size()&&(response[start]==L' '||response[start]==L'\t'))++start;size_t end=response.find_first_of(L"\r\n",start);if(end==std::wstring::npos)end=response.size();if(end>start)AddDeviceDetail(device,L"AirPlay "+key.substr(0,key.size()-1)+L": "+response.substr(start,end-start));}
        }}
    }
    if(anySpecificPort){
        for(unsigned short port:{(unsigned short)4660,(unsigned short)8082,(unsigned short)8085})if(HasPort(device,port)){
            IN_ADDR address{};if(InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)break;std::wstring banner=ReadTcpGreeting(address,port);
            if(!banner.empty())AddDeviceDetail(device,ServiceLabel(port)+L" greeting: "+banner);
        }
    }
}
void InspectVendorDetails(Device& device) {
    InspectLenovoMethods(device);InspectSmartboardMethods(device);
}
QString HtmlAttribute(const QString& tag,const QString& name) {
    QRegularExpression expression(QStringLiteral("(?:^|\\s)%1\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").arg(QRegularExpression::escape(name)),QRegularExpression::CaseInsensitiveOption);
    auto match=expression.match(tag);if(!match.hasMatch())return QString();for(int group=1;group<=3;++group)if(!match.captured(group).isNull())return match.captured(group);return QString();
}
std::wstring HttpDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports) {
    const unsigned short candidates[]={80,81,443,3000,5000,5001,8000,8008,8080,8081,8443,8888,9090};
    for(unsigned short port:candidates){if(std::find(ports.begin(),ports.end(),port)==ports.end())continue;bool secure=port==443||port==5001||port==8443;std::wstring url=(secure?L"https://":L"http://")+IpToString(address)+L":"+std::to_wstring(port)+L"/";std::wstring body=HttpGetBody(url,650);if(body.empty())continue;
        std::wstring name=Trim(XmlTag(body,L"title"));if(!name.empty()&&!IsGenericPageTitle(name)&&IsValidDeviceName(name))return name;
        QString markup=Q(body);QRegularExpression tags(QStringLiteral("<meta\\b[^>]*>"),QRegularExpression::CaseInsensitiveOption);auto meta=tags.globalMatch(markup);while(meta.hasNext()){QString tag=meta.next().captured(0),key=HtmlAttribute(tag,QStringLiteral("name"));if(key.isEmpty())key=HtmlAttribute(tag,QStringLiteral("property"));if(key.compare(QStringLiteral("application-name"),Qt::CaseInsensitive)!=0&&key.compare(QStringLiteral("og:site_name"),Qt::CaseInsensitive)!=0&&key.compare(QStringLiteral("generator"),Qt::CaseInsensitive)!=0)continue;name=Trim(HtmlAttribute(tag,QStringLiteral("content")).toStdWString());if(!name.empty()&&!IsGenericPageTitle(name)&&IsValidDeviceName(name))return name;}
        QRegularExpression heading(QStringLiteral("<h1\\b[^>]*>(.*?)</h1>"),QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption);auto found=heading.match(markup);if(found.hasMatch()){QString text=found.captured(1);text.remove(QRegularExpression(QStringLiteral("<[^>]+>")));name=Trim(text.toStdWString());if(!name.empty()&&!IsGenericPageTitle(name)&&IsValidDeviceName(name))return name;}
    }
    return L"";
}
std::wstring TlsCertificateDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports) {
    const unsigned short candidates[]={443,5001,8443};for(unsigned short port:candidates){if(std::find(ports.begin(),ports.end(),port)==ports.end())continue;
        HINTERNET session=WinHttpOpen(L"Advanced IP Scanner insights/1.0",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);if(!session)continue;WinHttpSetTimeouts(session,500,500,650,650);std::wstring host=IpToString(address);HINTERNET connection=WinHttpConnect(session,host.c_str(),port,0);HINTERNET request=connection?WinHttpOpenRequest(connection,L"GET",L"/",nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE):nullptr;std::wstring name;
        if(request){DWORD flags=SECURITY_FLAG_IGNORE_UNKNOWN_CA|SECURITY_FLAG_IGNORE_CERT_CN_INVALID|SECURITY_FLAG_IGNORE_CERT_DATE_INVALID|SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;WinHttpSetOption(request,WINHTTP_OPTION_SECURITY_FLAGS,&flags,sizeof(flags));if(WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0))WinHttpReceiveResponse(request,nullptr);
            PCCERT_CONTEXT certificate=nullptr;DWORD bytes=sizeof(certificate);if(WinHttpQueryOption(request,WINHTTP_OPTION_SERVER_CERT_CONTEXT,&certificate,&bytes)&&certificate){DWORD count=CertGetNameStringW(certificate,CERT_NAME_DNS_TYPE,0,nullptr,nullptr,0);if(count>1&&count<256){std::wstring candidate(count,L'\0');if(CertGetNameStringW(certificate,CERT_NAME_DNS_TYPE,0,nullptr,&candidate[0],count)>1){candidate.resize(wcslen(candidate.c_str()));if(IsValidDeviceName(candidate)&&!IsFallbackName(candidate,host))name=Trim(candidate);}}if(name.empty()){count=CertGetNameStringW(certificate,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,nullptr,nullptr,0);if(count>1&&count<256){std::wstring candidate(count,L'\0');if(CertGetNameStringW(certificate,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,nullptr,&candidate[0],count)>1){candidate.resize(wcslen(candidate.c_str()));if(IsValidDeviceName(candidate)&&!IsFallbackName(candidate,host))name=Trim(candidate);}}}CertFreeCertificateContext(certificate);}WinHttpCloseHandle(request);}
        if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);if(!name.empty())return name;
    }return L"";
}
std::wstring ServiceGreetingDeviceName(IN_ADDR address,const std::vector<unsigned short>& ports,unsigned short port) {
    if(std::find(ports.begin(),ports.end(),port)==ports.end())return L"";std::wstring greeting=Trim(ReadTcpGreeting(address,port));if(greeting.empty())return L"";
    QRegularExpression hostname(QStringLiteral("\\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\b"));auto match=hostname.match(Q(greeting));if(match.hasMatch()){std::wstring candidate=match.captured(0).toStdWString();if(IsValidDeviceName(candidate))return candidate;}
    std::wstring name=greeting;std::transform(name.begin(),name.end(),name.begin(),towlower);if(name.rfind(L"ssh-2.0-",0)==0)name=greeting.substr(8);else if(name.rfind(L"ssh-1.99-",0)==0)name=greeting.substr(9);else if(name.size()>4&&name[0]>=L'2'&&name[0]<=L'5'&&name[1]>=L'0'&&name[1]<=L'9'&&name[2]>=L'0'&&name[2]<=L'9'&&name[3]==L' ')name=Trim(name.substr(4));
    size_t end=name.find_first_of(L";, (\t");if(end!=std::wstring::npos)name.resize(end);name=Trim(name);if(name.size()>48)name.resize(48);if(name.empty()||!IsValidDeviceName(name)||IsGenericPageTitle(name)||IsFallbackName(name,IpToString(address)))return L"";return name;
}
std::wstring ClientRedirectFromHtml(const std::wstring& baseUrl,const std::wstring& markup) {
    QString html=Q(markup);QUrl base(Q(baseUrl)),documentBase=base;QString target;
    QRegularExpression noScript(QStringLiteral("<noscript\\b[^>]*>.*?</noscript\\s*>"),QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption);html.remove(noScript);
    QRegularExpression baseTags(QStringLiteral("<base\\b[^>]*>"),QRegularExpression::CaseInsensitiveOption);auto baseTag=baseTags.match(html);if(baseTag.hasMatch()){QString href=HtmlAttribute(baseTag.captured(0),QStringLiteral("href"));if(!href.isEmpty())documentBase=base.resolved(QUrl(href));}
    QRegularExpression metaTags(QStringLiteral("<meta\\b[^>]*>"),QRegularExpression::CaseInsensitiveOption);auto meta=metaTags.globalMatch(html);
    while(meta.hasNext()){QString tag=meta.next().captured(0);if(HtmlAttribute(tag,QStringLiteral("http-equiv")).compare(QStringLiteral("refresh"),Qt::CaseInsensitive)!=0)continue;QString content=HtmlAttribute(tag,QStringLiteral("content"));QRegularExpression redirect(QStringLiteral("(?:^|;)\\s*url\\s*=\\s*['\"]?([^'\";]+)"),QRegularExpression::CaseInsensitiveOption);auto found=redirect.match(content);if(found.hasMatch()){target=found.captured(1).trimmed();break;}}
    QString scriptsText;QRegularExpression scriptTags(QStringLiteral("<script\\b[^>]*>(.*?)</script\\s*>"),QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption);auto scriptMatches=scriptTags.globalMatch(html);QRegularExpression catchFallback(QStringLiteral("\\bcatch\\s*(?:\\([^)]*\\))?\\s*\\{[^{}]*\\}"),QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption);while(scriptMatches.hasNext()){QString code=scriptMatches.next().captured(1);code.remove(catchFallback);scriptsText+=code+QLatin1Char('\n');}
    bool hashRedirect=false,appendHash=false;if(target.isEmpty()){
        QRegularExpression hashScript(QStringLiteral("(?:window\\s*\\.\\s*|document\\s*\\.\\s*)?location\\s*\\.\\s*hash\\s*(\\+=|=)\\s*(['\"])(.*?)\\2"),QRegularExpression::CaseInsensitiveOption);
        auto found=hashScript.match(scriptsText);if(found.hasMatch()){target=found.captured(3).trimmed();appendHash=found.captured(1)==QStringLiteral("+=");hashRedirect=true;}
    }
    if(target.isEmpty()){
        QRegularExpression scripts(QStringLiteral("(?:window\\s*\\.\\s*|document\\s*\\.\\s*)?location(?:\\s*\\.\\s*(?:href|hash))?\\s*(?:=|\\+=)\\s*(['\"])(.*?)\\1|(?:window\\s*\\.\\s*|document\\s*\\.\\s*)?location\\s*\\.\\s*(?:assign|replace)\\s*\\(\\s*(['\"])(.*?)\\3"),QRegularExpression::CaseInsensitiveOption);
        auto found=scripts.match(scriptsText);if(found.hasMatch())target=(found.captured(2).isEmpty()?found.captured(4):found.captured(2)).trimmed();
    }
    if(target.isEmpty())return L"";target.replace(QStringLiteral("&amp;"),QStringLiteral("&"));target.replace(QStringLiteral("\\/"),QStringLiteral("/"));
    QUrl resolved;if(hashRedirect){resolved=base;QString fragment=target;if(fragment.startsWith(QLatin1Char('#')))fragment.remove(0,1);if(appendHash)fragment=resolved.fragment()+fragment;resolved.setFragment(fragment);}else resolved=documentBase.resolved(QUrl(target));if(!resolved.isValid()||(resolved.scheme().compare(QStringLiteral("http"),Qt::CaseInsensitive)!=0&&resolved.scheme().compare(QStringLiteral("https"),Qt::CaseInsensitive)!=0)||resolved.host().isEmpty())return L"";
    if(resolved.toString(QUrl::FullyEncoded)==base.toString(QUrl::FullyEncoded))return L"";return resolved.toString(QUrl::FullyEncoded).toStdWString();
}
HostedPageResolution ResolveHostedPage(const std::wstring& url,DWORD timeoutMs,size_t bodyLimit) {
    HostedPageResolution result;std::wstring current=url;std::set<std::wstring> visited;
    for(int hop=0;hop<6;++hop){QUrl parsed(Q(current));if(!parsed.isValid()||parsed.host().isEmpty()||(parsed.scheme()!=QStringLiteral("http")&&parsed.scheme()!=QStringLiteral("https")))return result;
        QString keyText=CanonicalUrlKey(Q(current));if(keyText.isEmpty())return result;std::wstring key=keyText.toStdWString();if(!visited.insert(key).second)return result;
        std::wstring serverUrl,status;std::wstring body=HttpGetBody(current,timeoutMs,&serverUrl,&status,bodyLimit);result.status=status;result.effectiveUrl=serverUrl.empty()?current:serverUrl;result.body=body;
        if(status.empty())return result;std::wstring clientTarget=ClientRedirectFromHtml(result.effectiveUrl,body);if(clientTarget.empty())return result;
        QUrl effective(Q(result.effectiveUrl)),next(Q(clientTarget));if(effective.scheme()==next.scheme()&&effective.host().compare(next.host(),Qt::CaseInsensitive)==0&&effective.port(-1)==next.port(-1)&&effective.path()==next.path()&&effective.query()==next.query()&&effective.fragment()!=next.fragment()){result.effectiveUrl=clientTarget;return result;}
        QString nextKeyText=CanonicalUrlKey(Q(clientTarget));if(nextKeyText.isEmpty()||visited.count(nextKeyText.toStdWString()))return result;current=clientTarget;
    }
    return result;
}
std::wstring LowercaseWide(std::wstring text) {std::transform(text.begin(),text.end(),text.begin(),towlower);return text;}
std::wstring RestrictionMarker(const std::wstring& body) {
    const std::wstring lower=LowercaseWide(body);const std::array<const wchar_t*,15> markers={L"this site is blocked",L"website is blocked",L"this webpage is blocked",L"access to this site has been blocked",L"url has been blocked",L"request blocked by",L"blocked by your network",L"blocked by your router",L"blocked by your administrator",L"blocked by parental controls",L"blocked by web filter",L"access denied by your network",L"internet access is restricted",L"captive portal",L"hotspot login"};
    for(const auto* marker:markers)if(lower.find(marker)!=std::wstring::npos)return marker;return L"";
}
struct CommonSiteProbeResult { std::wstring domain,status,effectiveUrl,body; };
struct CommonSiteList { std::vector<std::wstring> domains;std::wstring version,note; };
std::vector<std::wstring> ParseTrancoCsv(const QByteArray& csv,unsigned limit) {
    std::vector<std::wstring> domains;domains.reserve(limit);std::set<std::wstring> unique;std::istringstream input(csv.toStdString());std::string line;
    while(std::getline(input,line)&&domains.size()<limit){if(!line.empty()&&line.back()=='\r')line.pop_back();size_t comma=line.find(',');if(comma==std::string::npos)continue;std::string rankText=line.substr(0,comma);char* end=nullptr;long rank=strtol(rankText.c_str(),&end,10);if(!end||*end||rank!=(long)domains.size()+1)continue;std::string domain=line.substr(comma+1);std::transform(domain.begin(),domain.end(),domain.begin(),[](unsigned char ch){return (char)tolower(ch);});if(domain.empty()||domain.size()>253||domain.front()=='.'||domain.back()=='.'||domain.find("..")!=std::string::npos)continue;bool valid=true;for(unsigned char ch:domain)if(!((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='.'||ch=='-')){valid=false;break;}if(!valid||domain.find('.')==std::string::npos||!unique.insert(Utf8ToWide(domain)).second)continue;domains.push_back(Utf8ToWide(domain));}
    return domains;
}
CommonSiteList LoadLatestTrancoSites(unsigned limit) {
    limit=std::max(1u,std::min(1000u,limit));
    CommonSiteList result;std::wstring idFinal,idStatus,id=Trim(HttpGetBody(L"https://tranco-list.eu/top-1m-id",15000,&idFinal,&idStatus,128));
    bool validId=idStatus==L"200"&&id.size()>=4&&id.size()<=12;for(wchar_t ch:id)if(!iswalnum(ch)){validId=false;break;}
    if(validId){const std::wstring url=L"https://tranco-list.eu/download/"+id+L"/"+std::to_wstring(limit);std::wstring csvFinal,csvStatus;std::wstring csv=HttpGetBody(url,15000,&csvFinal,&csvStatus,std::min<size_t>(512*1024,(size_t)limit*128));if(csvStatus==L"200"){result.domains=ParseTrancoCsv(Q(csv).toUtf8(),limit);if(result.domains.size()==limit){result.version=id;result.note=L"Latest Tranco ranking";return result;}}}
    result.domains.clear();result.version=L"Unavailable";result.note=L"Could not fetch the latest Tranco ranking. No site list was saved or cached.";return result;
}
CommonSiteProbeResult ProbeCommonSite(const std::wstring& domain) {
    CommonSiteProbeResult result;result.domain=domain;const std::wstring initial=L"http://"+domain+L"/";std::wstring effective,status;result.body=HttpGetBody(initial,10000,&effective,&status,32768);result.effectiveUrl=effective.empty()?initial:effective;result.status=status;
    if(!status.empty()){std::wstring clientTarget=ClientRedirectFromHtml(result.effectiveUrl,result.body);if(!clientTarget.empty()){QUrl current(Q(result.effectiveUrl)),next(Q(clientTarget));if(current.scheme()==next.scheme()&&current.host().compare(next.host(),Qt::CaseInsensitive)==0&&current.port(-1)==next.port(-1)&&current.path()==next.path()&&current.query()==next.query()&&current.fragment()!=next.fragment())result.effectiveUrl=clientTarget;else{std::wstring redirectedUrl,redirectedStatus,redirectedBody=HttpGetBody(clientTarget,10000,&redirectedUrl,&redirectedStatus,32768);if(!redirectedStatus.empty()){result.status=redirectedStatus;result.effectiveUrl=redirectedUrl.empty()?clientTarget:redirectedUrl;result.body=std::move(redirectedBody);}}}}
    return result;
}
bool IsPrivateOrLocalHost(const QString& host) {
    if(host.isEmpty())return false;QString lower=host.toLower();if(lower==QStringLiteral("localhost")||lower.endsWith(QStringLiteral(".local"))||lower.endsWith(QStringLiteral(".lan"))||lower.endsWith(QStringLiteral(".home.arpa")))return true;IN_ADDR address{};std::wstring wide=lower.toStdWString();if(InetPtonW(AF_INET,wide.c_str(),&address)!=1)return false;uint32_t value=ntohl(address.s_addr);unsigned a=(value>>24)&255,b=(value>>16)&255;return a==10||a==127||(a==169&&b==254)||(a==172&&b>=16&&b<=31)||(a==192&&b==168);
}
std::vector<std::wstring> ClassifyCommonSiteBlocks(const std::vector<CommonSiteProbeResult>& results) {
    std::vector<std::wstring> blocked;std::set<std::wstring> recorded;
    auto addBlocked=[&](size_t index,const std::wstring& reason){const auto& item=results[index];if(!recorded.insert(item.domain).second)return;std::wstring line=L"http://"+item.domain+L"/";if(!item.effectiveUrl.empty()&&item.effectiveUrl!=line)line+=L" → "+item.effectiveUrl;if(!item.status.empty())line+=L" (HTTP "+item.status+L")";line+=L" — "+reason;blocked.push_back(std::move(line));};
    std::map<std::wstring,std::vector<size_t>> destinations;std::map<std::string,std::vector<size_t>> bodyGroups;
    for(size_t i=0;i<results.size();++i){const auto& item=results[i];if(item.status.empty())continue;const int code=_wtoi(item.status.c_str());QUrl expected(QStringLiteral("http://")+Q(item.domain)+QStringLiteral("/")),actual(Q(item.effectiveUrl));QString actualHost=actual.host().toLower();bool sameSite=actualHost==Q(item.domain)||actualHost.endsWith(QStringLiteral(".")+Q(item.domain),Qt::CaseInsensitive)||Q(item.domain).endsWith(QStringLiteral(".")+actualHost,Qt::CaseInsensitive);QString gateway=Q(g_network.gatewayText);bool localIntercept=IsPrivateOrLocalHost(actualHost)||(!gateway.isEmpty()&&actualHost==gateway);
        std::wstring marker=RestrictionMarker(item.body);if(!marker.empty())addBlocked(i,L"restriction page marker detected ("+marker+L")");else if(code==407||code==511)addBlocked(i,L"network authentication or access restriction response");else if(localIntercept&&!sameSite)addBlocked(i,L"request was redirected to a local network page");
        if(!actualHost.isEmpty()&&!sameSite){QString key=actualHost+actual.path().toLower();destinations[key.toStdWString()].push_back(i);}
        if(item.body.size()>=128&&(code==403||code==407||code==451||code==511||!marker.empty())){QString normalized=Q(item.body).toLower().simplified().left(24000);QByteArray digest=QCryptographicHash::hash(normalized.toUtf8(),QCryptographicHash::Sha256).toHex();bodyGroups[digest.toStdString()].push_back(i);}
        (void)expected;
    }
    for(const auto& group:destinations){const auto& members=group.second;if(members.size()<3)continue;QUrl destination(Q(results[members.front()].effectiveUrl));if(IsPrivateOrLocalHost(destination.host()))for(size_t index:members)addBlocked(index,L"multiple sites reached the same local portal page");}
    for(const auto& group:bodyGroups){const auto& members=group.second;if(members.size()<3)continue;for(size_t index:members)addBlocked(index,L"the same restriction response was returned for multiple websites");}
    return blocked;
}
std::wstring RouterPageRestrictionFinding(const std::wstring& url,const std::wstring& status,const std::wstring& effectiveUrl,const std::wstring& body) {
    const int code=_wtoi(status.c_str());if(code==403||code==407||code==451||code==511)return L"Router page "+url+L" returned HTTP "+status+L".";
    const std::wstring marker=RestrictionMarker(body);if(!marker.empty())return L"Router page "+url+L" returned a restriction page ("+marker+L").";
    if(!effectiveUrl.empty()){const QUrl original(Q(url)),effective(Q(effectiveUrl));if(!original.host().isEmpty()&&!effective.host().isEmpty()&&original.host().compare(effective.host(),Qt::CaseInsensitive)!=0&&IsPrivateOrLocalHost(effective.host()))return L"Router page "+url+L" was redirected to local restriction page "+effective.toString(QUrl::FullyEncoded).toStdWString()+L".";}
    return L"";
}
std::vector<unsigned char> FetchRedirectedResource(const std::wstring& url,std::wstring* finalUrlOut=nullptr) {
    std::wstring current=url;std::set<std::wstring> visited;std::vector<unsigned char> lastBytes;
    for(int hop=0;hop<6;++hop){QString keyText=CanonicalUrlKey(Q(current));if(keyText.isEmpty())break;std::wstring key=keyText.toStdWString();if(!visited.insert(key).second)break;
        std::wstring serverUrl;std::vector<unsigned char> bytes=HttpGetBytes(current,&serverUrl);std::wstring effective=serverUrl.empty()?current:serverUrl;if(!bytes.empty())lastBytes=bytes;if(finalUrlOut)*finalUrlOut=effective;
        if(bytes.empty())break;QImage image;if(image.loadFromData(bytes.data(),(int)bytes.size()))return bytes;
        size_t textLength=std::min<size_t>(bytes.size(),512*1024);std::wstring markup=Utf8ToWide(std::string(reinterpret_cast<const char*>(bytes.data()),textLength));std::wstring clientTarget=ClientRedirectFromHtml(effective,markup);if(clientTarget.empty())return bytes;
        QUrl effectiveUrl(Q(effective)),next(Q(clientTarget));if(effectiveUrl.scheme()==next.scheme()&&effectiveUrl.host().compare(next.host(),Qt::CaseInsensitive)==0&&effectiveUrl.port(-1)==next.port(-1)&&effectiveUrl.path()==next.path()&&effectiveUrl.query()==next.query()&&effectiveUrl.fragment()!=next.fragment()){if(finalUrlOut)*finalUrlOut=clientTarget;return bytes;}
        QString nextKeyText=CanonicalUrlKey(Q(clientTarget));if(nextKeyText.isEmpty()||visited.count(nextKeyText.toStdWString()))break;current=clientTarget;
    }
    return lastBytes;
}
bool IsGenericPageTitle(const std::wstring& title) {
    std::wstring lower=Trim(title);std::transform(lower.begin(),lower.end(),lower.begin(),towlower);
    while(!lower.empty()&&(lower.back()==L'.'||lower.back()==L'…'||lower.back()==L' '))lower.pop_back();
    const wchar_t* exact[]={L"login",L"sign in",L"sign-in",L"home",L"index",L"index of /",L"untitled",L"loading",L"opening",L"please wait",L"page not found",L"not found",L"welcome",L"default web page",L"router setup",L"web control",L"web interface",L"web server",L"control panel",L"device status",L"status page",L"router status",L"server status"};
    for(const wchar_t* item:exact)if(lower==item)return true;
    return lower.rfind(L"loading",0)==0||lower.rfind(L"opening",0)==0||lower.rfind(L"please wait",0)==0||(lower.find(L"login")!=std::wstring::npos&&lower.size()<32);
}
bool IsLoadingPlaceholderTitle(const std::wstring& title) {
    std::wstring lower=Trim(title);std::transform(lower.begin(),lower.end(),lower.begin(),towlower);
    return lower.rfind(L"opening",0)==0||lower.rfind(L"loading",0)==0||lower.rfind(L"please wait",0)==0||lower.rfind(L"connecting",0)==0;
}
std::wstring EdgeExecutable() {
    std::array<wchar_t,MAX_PATH> buffer{};DWORD length=GetEnvironmentVariableW(L"ProgramFiles(x86)",buffer.data(),(DWORD)buffer.size());
    std::wstring base=length&&length<buffer.size()?std::wstring(buffer.data(),length):L"C:\\Program Files (x86)";
    std::wstring candidate=base+L"\\Microsoft\\Edge\\Application\\msedge.exe";if(GetFileAttributesW(candidate.c_str())!=INVALID_FILE_ATTRIBUTES)return candidate;
    length=GetEnvironmentVariableW(L"ProgramFiles",buffer.data(),(DWORD)buffer.size());base=length&&length<buffer.size()?std::wstring(buffer.data(),length):L"C:\\Program Files";
    candidate=base+L"\\Microsoft\\Edge\\Application\\msedge.exe";return GetFileAttributesW(candidate.c_str())!=INVALID_FILE_ATTRIBUTES?candidate:L"";
}
QImage RenderHtmlFallback(const std::wstring& html) {
    QImage image(QSize(420,280),QImage::Format_ARGB32_Premultiplied);image.fill(QColor(250,251,252));QTextDocument document;document.setDefaultFont(QFont(QStringLiteral("Segoe UI"),9));document.setHtml(Q(html));document.setTextWidth(400);
    if(document.toPlainText().simplified().isEmpty()){QString title=Html(Q(XmlTag(html,L"title")));document.setHtml(QStringLiteral("<h3>%1</h3><p>Live page content could not be captured. Open the hosted page link to view it.</p>").arg(title.isEmpty()?QStringLiteral("Hosted page"):title));document.setTextWidth(400);}
    QPainter painter(&image);painter.setRenderHint(QPainter::Antialiasing,true);document.drawContents(&painter,QRectF(8,8,404,264));return image;
}
bool PreviewIsBlank(const QImage& image) {
    if(image.isNull())return true;unsigned int samples=0,light=0,dark=0,uniform=0;QColor first;bool haveFirst=false;
    for(int y=4;y<image.height();y+=8)for(int x=4;x<image.width();x+=8){QColor color=image.pixelColor(x,y);++samples;if(color.red()>246&&color.green()>246&&color.blue()>246)++light;if(color.red()<8&&color.green()<8&&color.blue()<8)++dark;if(!haveFirst){first=color;haveFirst=true;}else if(std::abs(color.red()-first.red())<3&&std::abs(color.green()-first.green())<3&&std::abs(color.blue()-first.blue())<3)++uniform;}
    return samples&&(light*1000u>samples*995u||dark*1000u>samples*995u||uniform*1000u>samples*995u);
}
bool PreviewMarkupLooksPending(const std::string& markup) {
    if(markup.empty())return false;QString visible=QString::fromUtf8(markup.data(),(int)markup.size());
    visible.remove(QRegularExpression(QStringLiteral("<(script|style)\\b[^>]*>.*?</\\1>"),QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption));
    visible.remove(QRegularExpression(QStringLiteral("<[^>]+>")));visible.replace(QStringLiteral("&nbsp;"),QStringLiteral(" "));visible=visible.simplified().toLower();
    static const QRegularExpression pending(QStringLiteral("(?:^|\\s)(?:opening|loading|connecting|please wait)(?:\\s*\\.{2,}|\\s*…)?(?:$|\\s)"),QRegularExpression::CaseInsensitiveOption);
    return pending.match(visible).hasMatch();
}
std::vector<unsigned char> HttpGetBytes(const std::wstring& url,std::wstring* finalUrlOut) {
    URL_COMPONENTSW parts{};parts.dwStructSize=sizeof(parts);wchar_t host[256]{},path[2048]{};parts.lpszHostName=host;parts.dwHostNameLength=_countof(host);parts.lpszUrlPath=path;parts.dwUrlPathLength=_countof(path);
    if(!WinHttpCrackUrl(url.c_str(),(DWORD)url.size(),0,&parts))return {};std::wstring hostText(host,parts.dwHostNameLength),pathText(path,parts.dwUrlPathLength);if(pathText.empty())pathText=L"/";if(parts.dwExtraInfoLength&&parts.lpszExtraInfo)pathText.append(parts.lpszExtraInfo,parts.dwExtraInfoLength);
    HINTERNET session=WinHttpOpen(L"Advanced IP Scanner insights/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);if(!session)return {};WinHttpSetTimeouts(session,1200,1200,1200,1200);
    HINTERNET connection=WinHttpConnect(session,hostText.c_str(),parts.nPort,0);HINTERNET request=connection?WinHttpOpenRequest(connection,L"GET",pathText.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,parts.nScheme==INTERNET_SCHEME_HTTPS?WINHTTP_FLAG_SECURE:0):nullptr;auto tracked=TrackHttpRequest(request);EnableHttpContentDecompression(request);
    std::vector<unsigned char> bytes;if(request&&HttpRequestOpen(tracked)&&WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)&&WinHttpReceiveResponse(request,nullptr)){
        if(finalUrlOut){DWORD urlBytes=0;WinHttpQueryOption(request,WINHTTP_OPTION_URL,nullptr,&urlBytes);if(GetLastError()==ERROR_INSUFFICIENT_BUFFER&&urlBytes>=sizeof(wchar_t)){std::vector<wchar_t> buffer((urlBytes/sizeof(wchar_t))+1);DWORD supplied=urlBytes;if(WinHttpQueryOption(request,WINHTTP_OPTION_URL,buffer.data(),&supplied))*finalUrlOut=Trim(buffer.data());}}
        DWORD available=0;while(bytes.size()<512*1024&&WinHttpQueryDataAvailable(request,&available)&&available){DWORD chunk=(DWORD)std::min<size_t>(available,512*1024-bytes.size());size_t old=bytes.size();bytes.resize(old+chunk);DWORD read=0;if(!WinHttpReadData(request,bytes.data()+old,chunk,&read)){bytes.resize(old);break;}bytes.resize(old+read);}
    }
    if(request)CloseHttpRequest(request,tracked);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);return bytes;
}
std::vector<QString> FaviconUrls(const std::wstring& url,const std::wstring& html) {
    struct Candidate{int score;QString url;};std::vector<Candidate> ranked;QUrl pageUrl(Q(url));if(!pageUrl.isValid())return {};
    QUrl documentBase=pageUrl;QString markup=Q(html);QRegularExpression baseExpression(QStringLiteral("<base\\b[^>]*>"),QRegularExpression::CaseInsensitiveOption);auto baseMatch=baseExpression.match(markup);if(baseMatch.hasMatch()){QString href=HtmlAttribute(baseMatch.captured(0),QStringLiteral("href"));if(!href.isEmpty())documentBase=pageUrl.resolved(QUrl(href));}
    auto addUrl=[&](QString href,int score,const QUrl& base){href=href.trimmed();href.replace(QStringLiteral("&amp;"),QStringLiteral("&"));if(href.isEmpty())return;if(href.startsWith(QStringLiteral("data:image/"),Qt::CaseInsensitive)){for(auto& candidate:ranked)if(candidate.url==href){candidate.score=std::max(candidate.score,score);return;}if(ranked.size()<64)ranked.push_back({score,href});return;}QUrl raw(href);QUrl resolved=raw.isRelative()?base.resolved(raw):raw;if(!resolved.isValid()||(resolved.scheme().compare(QStringLiteral("http"),Qt::CaseInsensitive)!=0&&resolved.scheme().compare(QStringLiteral("https"),Qt::CaseInsensitive)!=0))return;QString value=resolved.toString(QUrl::FullyEncoded);for(auto& candidate:ranked)if(candidate.url==value){candidate.score=std::max(candidate.score,score);return;}if(ranked.size()<64)ranked.push_back({score,value});};
    auto sizeScore=[](const QString& sizes){if(sizes.contains(QStringLiteral("any"),Qt::CaseInsensitive))return 32;QRegularExpression expression(QStringLiteral("(\\d+)\\s*x\\s*(\\d+)"));auto match=expression.match(sizes);if(!match.hasMatch())return 0;int edge=std::max(match.captured(1).toInt(),match.captured(2).toInt());return (edge>=32?24:0)+std::min(edge,256)/8;};
    QRegularExpression linkExpression(QStringLiteral("<link\\b[^>]*>"),QRegularExpression::CaseInsensitiveOption);QStringList manifestUrls;auto links=linkExpression.globalMatch(markup);while(links.hasNext()){QString tag=links.next().captured(0),rel=HtmlAttribute(tag,QStringLiteral("rel")).toLower(),href=HtmlAttribute(tag,QStringLiteral("href"));if(href.isEmpty())continue;if(rel.contains(QStringLiteral("manifest"))){QUrl manifestUrl=documentBase.resolved(QUrl(href));if(manifestUrl.isValid()&&(manifestUrl.scheme()==QStringLiteral("http")||manifestUrl.scheme()==QStringLiteral("https")))manifestUrls.push_back(manifestUrl.toString(QUrl::FullyEncoded));}if(!rel.contains(QStringLiteral("icon")))continue;int score=110+sizeScore(HtmlAttribute(tag,QStringLiteral("sizes")));QString type=HtmlAttribute(tag,QStringLiteral("type")).toLower();if(type==QStringLiteral("image/svg+xml"))score+=4;addUrl(href,score,documentBase);}
    QRegularExpression metaExpression(QStringLiteral("<meta\\b[^>]*>"),QRegularExpression::CaseInsensitiveOption);auto metas=metaExpression.globalMatch(markup);while(metas.hasNext()){QString tag=metas.next().captured(0),name=HtmlAttribute(tag,QStringLiteral("name")).toLower(),property=HtmlAttribute(tag,QStringLiteral("property")).toLower();if(name==QStringLiteral("msapplication-tileimage")||name==QStringLiteral("msapplication-square150x150logo"))addUrl(HtmlAttribute(tag,QStringLiteral("content")),45,documentBase);else if(property==QStringLiteral("og:image")||name==QStringLiteral("twitter:image"))addUrl(HtmlAttribute(tag,QStringLiteral("content")),20,documentBase);}
    for(const QString& manifestUrl:manifestUrls){std::wstring effectiveManifest;auto bytes=FetchRedirectedResource(manifestUrl.toStdWString(),&effectiveManifest);if(bytes.empty())continue;QJsonParseError error;QJsonDocument manifest=QJsonDocument::fromJson(QByteArray(reinterpret_cast<const char*>(bytes.data()),(int)bytes.size()),&error);if(error.error!=QJsonParseError::NoError||!manifest.isObject())continue;QUrl manifestBase(effectiveManifest.empty()?manifestUrl:Q(effectiveManifest));QJsonArray icons=manifest.object().value(QStringLiteral("icons")).toArray();for(const auto& item:icons){if(!item.isObject())continue;QJsonObject icon=item.toObject();int score=80+sizeScore(icon.value(QStringLiteral("sizes")).toString());addUrl(icon.value(QStringLiteral("src")).toString(),score,manifestBase);}}
    QUrl origin=pageUrl;origin.setPath(QStringLiteral("/"));origin.setQuery(QString());origin.setFragment(QString());
    QUrl pageDirectory=documentBase;QString currentPath=pageDirectory.path();int finalSlash=currentPath.lastIndexOf(QLatin1Char('/'));pageDirectory.setPath(finalSlash<0?QStringLiteral("/"):currentPath.left(finalSlash+1));pageDirectory.setQuery(QString());pageDirectory.setFragment(QString());
    const QStringList relativeNames={QStringLiteral("favicon.ico"),QStringLiteral("favicon.png"),QStringLiteral("favicon.svg"),QStringLiteral("favicon.webp"),QStringLiteral("apple-touch-icon.png"),QStringLiteral("apple-touch-icon-precomposed.png"),QStringLiteral("icon.png"),QStringLiteral("icon.svg"),QStringLiteral("icon-192.png"),QStringLiteral("logo.png")};
    for(int i=0;i<relativeNames.size();++i)addUrl(relativeNames[i],38-i,pageDirectory);
    const QStringList fallbackPaths={QStringLiteral("/favicon.ico"),QStringLiteral("/favicon.png"),QStringLiteral("/favicon.svg"),QStringLiteral("/apple-touch-icon.png"),QStringLiteral("/apple-touch-icon-precomposed.png"),QStringLiteral("/icon.png"),QStringLiteral("/icon-192.png"),QStringLiteral("/webpages/favicon.ico"),QStringLiteral("/webpages/favicon.png"),QStringLiteral("/webpages/favicon.svg"),QStringLiteral("/webpages/images/favicon.ico"),QStringLiteral("/webpages/images/favicon.png"),QStringLiteral("/webpages/images/icon.png"),QStringLiteral("/webpages/images/logo.png"),QStringLiteral("/webpages/assets/favicon.ico"),QStringLiteral("/webpages/assets/favicon.png"),QStringLiteral("/webpages/assets/favicon.svg"),QStringLiteral("/webpages/assets/icon.png"),QStringLiteral("/webpages/assets/icon.svg"),QStringLiteral("/webpages/assets/images/favicon.png"),QStringLiteral("/webpages/assets/images/logo.png"),QStringLiteral("/webpages/img/favicon.png"),QStringLiteral("/webpages/img/logo.png"),QStringLiteral("/images/favicon.ico"),QStringLiteral("/images/favicon.png"),QStringLiteral("/images/icon.png"),QStringLiteral("/assets/favicon.ico"),QStringLiteral("/assets/favicon.png"),QStringLiteral("/assets/icon.png"),QStringLiteral("/static/favicon.ico"),QStringLiteral("/static/favicon.png")};
    for(int i=0;i<fallbackPaths.size();++i){QUrl candidate=origin;candidate.setPath(fallbackPaths[i]);addUrl(candidate.toString(QUrl::FullyEncoded),30-i,origin);}
    std::stable_sort(ranked.begin(),ranked.end(),[](const Candidate& a,const Candidate& b){return a.score>b.score;});std::vector<QString> result;result.reserve(ranked.size());for(const auto& item:ranked)result.push_back(item.url);return result;
}
QImage DecodeImageWithWindowsCodec(const std::vector<unsigned char>& bytes) {
    if(bytes.empty()||bytes.size()>std::numeric_limits<DWORD>::max())return QImage();HRESULT initialized=CoInitializeEx(nullptr,COINIT_MULTITHREADED);bool uninitialize=SUCCEEDED(initialized);if(FAILED(initialized)&&initialized!=RPC_E_CHANGED_MODE)return QImage();
    IWICImagingFactory* factory=nullptr;IWICStream* stream=nullptr;IWICBitmapDecoder* decoder=nullptr;IWICBitmapFrameDecode* frame=nullptr;IWICFormatConverter* converter=nullptr;QImage image;
    HRESULT hr=CoCreateInstance(CLSID_WICImagingFactory,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&factory));
    if(SUCCEEDED(hr))hr=factory->CreateStream(&stream);
    if(SUCCEEDED(hr))hr=stream->InitializeFromMemory(const_cast<BYTE*>(bytes.data()),(DWORD)bytes.size());
    if(SUCCEEDED(hr))hr=factory->CreateDecoderFromStream(stream,nullptr,WICDecodeMetadataCacheOnDemand,&decoder);
    if(SUCCEEDED(hr))hr=decoder->GetFrame(0,&frame);
    UINT width=0,height=0;if(SUCCEEDED(hr))hr=frame->GetSize(&width,&height);
    if(SUCCEEDED(hr)&&(width==0||height==0||width>2048||height>2048||(uint64_t)width*height>16u*1024u*1024u))hr=E_INVALIDARG;
    if(SUCCEEDED(hr))hr=factory->CreateFormatConverter(&converter);
    if(SUCCEEDED(hr))hr=converter->Initialize(frame,GUID_WICPixelFormat32bppBGRA,WICBitmapDitherTypeNone,nullptr,0,WICBitmapPaletteTypeCustom);
    if(SUCCEEDED(hr)){image=QImage((int)width,(int)height,QImage::Format_ARGB32);if(image.isNull())hr=E_OUTOFMEMORY;else hr=converter->CopyPixels(nullptr,(UINT)image.bytesPerLine(),(UINT)(image.bytesPerLine()*image.height()),image.bits());}
    if(converter)converter->Release();if(frame)frame->Release();if(decoder)decoder->Release();if(stream)stream->Release();if(factory)factory->Release();if(uninitialize)CoUninitialize();if(FAILED(hr))return QImage();return image;
}
QImage FetchFavicon(const std::wstring& url,const std::wstring& html) {
    std::wstring effectiveUrl=url,markup=html;std::set<std::wstring> visited;for(int hop=0;hop<6;++hop){std::wstring target=ClientRedirectFromHtml(effectiveUrl,markup);if(target.empty())break;QString keyText=CanonicalUrlKey(Q(target));if(keyText.isEmpty()||!visited.insert(keyText.toStdWString()).second)break;QUrl oldUrl(Q(effectiveUrl)),nextUrl(Q(target));if(oldUrl.scheme()==nextUrl.scheme()&&oldUrl.host().compare(nextUrl.host(),Qt::CaseInsensitive)==0&&oldUrl.port(-1)==nextUrl.port(-1)&&oldUrl.path()==nextUrl.path()&&oldUrl.query()==nextUrl.query()&&oldUrl.fragment()!=nextUrl.fragment()){effectiveUrl=target;break;}HostedPageResolution page=ResolveHostedPage(target,kHostedPageTimeoutMs);if(page.status.empty())break;effectiveUrl=page.effectiveUrl.empty()?target:page.effectiveUrl;markup=page.body;}
    for(const QString& candidate:FaviconUrls(effectiveUrl,markup)){std::vector<unsigned char> data;if(candidate.startsWith(QStringLiteral("data:image/"),Qt::CaseInsensitive)){int comma=candidate.indexOf(QLatin1Char(','));if(comma<0)continue;QByteArray payload=candidate.mid(comma+1).toUtf8();QByteArray decoded=candidate.left(comma).contains(QStringLiteral(";base64"),Qt::CaseInsensitive)?QByteArray::fromBase64(payload):QByteArray::fromPercentEncoding(payload);data.assign(decoded.constData(),decoded.constData()+decoded.size());}else data=FetchRedirectedResource(candidate.toStdWString());QImage icon;if(!data.empty()){if(icon.loadFromData(reinterpret_cast<const uchar*>(data.data()),(int)data.size()))return icon;icon=DecodeImageWithWindowsCodec(data);if(!icon.isNull())return icon;}}
    return QImage();
}
QImage CaptureHostedPageImage(const std::wstring& url,const std::wstring& html,std::wstring& browserTitle) {
    const std::wstring edge=EdgeExecutable();if(edge.empty())return RenderHtmlFallback(html);
    QTemporaryDir temporary;if(!temporary.isValid())return RenderHtmlFallback(html);
    const std::wstring folder=temporary.path().toStdWString();
    QString previewUrl=Q(url);QUrl previewNavigation(previewUrl);std::wstring documentTitle=XmlTag(html,L"title");
    if(previewNavigation.path().endsWith(QStringLiteral("/webpages/index.html"),Qt::CaseInsensitive)&&previewNavigation.fragment().isEmpty()&&IsGenericPageTitle(documentTitle)){previewNavigation.setFragment(QStringLiteral("/login"));previewUrl=previewNavigation.toString(QUrl::FullyEncoded);}
    auto captureWithBudget=[&](unsigned budget,unsigned pass,QImage& image,std::string& domMarkup) {
        const std::wstring profile=folder+L"\\profile-"+std::to_wstring(pass),imagePath=folder+L"\\page-"+std::to_wstring(pass)+L".png";
        std::wstring command=QuoteArg(edge)+L" --headless=new --disable-extensions --disable-background-timer-throttling --disable-renderer-backgrounding --no-proxy-server --ignore-certificate-errors --hide-scrollbars --run-all-compositor-stages-before-draw --no-first-run --no-default-browser-check --window-size=1280,720 --force-device-scale-factor=1 --virtual-time-budget="+std::to_wstring(budget)+L" --dump-dom --screenshot="+QuoteArg(imagePath)+L" --user-data-dir="+QuoteArg(profile)+L" "+QuoteArg(previewUrl.toStdWString());
        SECURITY_ATTRIBUTES security{};security.nLength=sizeof(security);security.bInheritHandle=TRUE;HANDLE domRead=nullptr,domWrite=nullptr;
        if(!CreatePipe(&domRead,&domWrite,&security,0))return false;SetHandleInformation(domRead,HANDLE_FLAG_INHERIT,0);
        std::vector<wchar_t> mutableCommand(command.begin(),command.end());mutableCommand.push_back(0);STARTUPINFOW startup{};startup.cb=sizeof(startup);startup.dwFlags=STARTF_USESHOWWINDOW|STARTF_USESTDHANDLES;startup.wShowWindow=SW_HIDE;startup.hStdInput=GetStdHandle(STD_INPUT_HANDLE);startup.hStdOutput=domWrite;startup.hStdError=GetStdHandle(STD_ERROR_HANDLE);PROCESS_INFORMATION process{};
        if(!CreateProcessW(edge.c_str(),mutableCommand.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,nullptr,folder.c_str(),&startup,&process)){CloseHandle(domRead);CloseHandle(domWrite);return false;}++g_invisibleWindowCount;{std::lock_guard<std::mutex> lock(g_activeScanProcessMutex);if(g_cancelRequested.load())TerminateProcess(process.hProcess,ERROR_CANCELLED);else g_activeScanProcesses.insert(process.hProcess);}CloseHandle(domWrite);domWrite=nullptr;
        ULONGLONG deadline=GetTickCount64()+std::max<unsigned>(15000,budget+10000);
        while(GetTickCount64()<deadline&&!g_cancelRequested.load()){DWORD available=0;if(PeekNamedPipe(domRead,nullptr,0,nullptr,&available,nullptr)&&available){char chunk[8192];DWORD read=0;DWORD amount=std::min<DWORD>(available,(DWORD)sizeof(chunk));if(ReadFile(domRead,chunk,amount,&read,nullptr)&&read&&domMarkup.size()<2*1024*1024)domMarkup.append(chunk,chunk+std::min<DWORD>(read,(DWORD)(2*1024*1024-domMarkup.size())));}
            QImage capture;if(capture.load(QString::fromStdWString(imagePath))&&!PreviewIsBlank(capture))image=std::move(capture);
            if(WaitForSingleObject(process.hProcess,50)==WAIT_OBJECT_0){DWORD left=0;if(!PeekNamedPipe(domRead,nullptr,0,nullptr,&left,nullptr)||!left)break;}Sleep(25);
        }
        for(;;){DWORD available=0;if(!PeekNamedPipe(domRead,nullptr,0,nullptr,&available,nullptr)||!available)break;char chunk[8192];DWORD read=0;if(!ReadFile(domRead,chunk,std::min<DWORD>(available,(DWORD)sizeof(chunk)),&read,nullptr)||!read)break;if(domMarkup.size()<2*1024*1024)domMarkup.append(chunk,chunk+std::min<DWORD>(read,(DWORD)(2*1024*1024-domMarkup.size())));}
        if(WaitForSingleObject(process.hProcess,0)!=WAIT_OBJECT_0){TerminateProcess(process.hProcess,g_cancelRequested.load()?ERROR_CANCELLED:0);WaitForSingleObject(process.hProcess,1000);}
        {std::lock_guard<std::mutex> lock(g_activeScanProcessMutex);g_activeScanProcesses.erase(process.hProcess);}CloseHandle(domRead);CloseHandle(process.hThread);CloseHandle(process.hProcess);--g_invisibleWindowCount;QImage finalCapture;if(finalCapture.load(QString::fromStdWString(imagePath))&&!PreviewIsBlank(finalCapture))image=std::move(finalCapture);return !image.isNull();
    };
    QImage preview;std::string domMarkup;captureWithBudget(5000,0,preview,domMarkup);
    if(!g_cancelRequested.load()&&(PreviewIsBlank(preview)||PreviewMarkupLooksPending(domMarkup))){QImage retry;std::string retryMarkup;if(captureWithBudget(15000,1,retry,retryMarkup)){if(!PreviewIsBlank(retry))preview=std::move(retry);if(!retryMarkup.empty())domMarkup=std::move(retryMarkup);}}
    std::wstring renderedMarkup=Utf8ToWide(domMarkup);browserTitle=XmlTag(renderedMarkup,L"title");if(browserTitle.empty())browserTitle=XmlTag(html,L"title");
    if(!PreviewIsBlank(preview))return preview.scaled(QSize(480,270),Qt::KeepAspectRatio,Qt::SmoothTransformation);return RenderHtmlFallback(html);
}
void QueueHostedPageIcon(const std::wstring& url,const std::wstring& html,uint64_t generation);
void CaptureHostedPage(const std::wstring& url,uint64_t generation) {
    if(generation!=g_scanGeneration.load()||g_cancelRequested.load())return;QString canonical=CanonicalUrlKey(Q(url));if(canonical.isEmpty())return;std::wstring html=CachedHostedPageHtml(url),previewUrl=url;
    if(html.empty()){HostedPageResolution resolved=ResolveHostedPage(url,kHostedPreviewFetchTimeoutMs);if(generation!=g_scanGeneration.load()||g_cancelRequested.load())return;html=resolved.body;if(!resolved.effectiveUrl.empty())previewUrl=resolved.effectiveUrl;if(!html.empty())CacheHostedPageHtml(previewUrl,html);}
    std::wstring title=XmlTag(html,L"title"),renderedTitle;QImage preview=CaptureHostedPageImage(previewUrl,html,renderedTitle);if(generation!=g_scanGeneration.load()||g_cancelRequested.load())return;
    renderedTitle=Trim(renderedTitle);if(!renderedTitle.empty()&&(!IsGenericPageTitle(renderedTitle)||IsLoadingPlaceholderTitle(title)))title=renderedTitle;
    QUrl pageUrl(Q(url));bool routerPage=pageUrl.host()==Q(g_network.gatewayText);
    {std::lock_guard<std::mutex> lock(g_dataMutex);auto& metadata=g_hostedPageMetadata[canonical.toStdWString()];metadata.title=Trim(title);metadata.preview=preview;metadata.queued=false;
        if(routerPage&&!title.empty()&&!IsGenericPageTitle(title)){if(g_routerModel.empty()||g_routerModel==L"Unknown model")g_routerModel=Trim(title);g_routerMetadata.erase(std::remove_if(g_routerMetadata.begin(),g_routerMetadata.end(),[](const std::wstring& item){return item.rfind(L"Hosted page title:",0)==0||item.rfind(L"Web page title:",0)==0;}),g_routerMetadata.end());g_routerMetadata.push_back(L"Web page title: "+Trim(title));}}
    if(g_main){auto* key=new std::wstring(canonical.toStdWString());if(!PostMessageW(g_main,kHostedPreviewReadyMessage,0,(LPARAM)key))delete key;}QueueHostedPageIcon(previewUrl,html,generation);
}
void HostedPagePreviewWorker() {
    for(;;){std::pair<std::wstring,uint64_t> item;{std::unique_lock<std::mutex> lock(g_previewMutex);g_previewReady.wait(lock,[](){return !g_previewQueue.empty();});item=std::move(g_previewQueue.front());g_previewQueue.pop_front();}CaptureHostedPage(item.first,item.second);}
}
void HostedPageIconWorker() {
    for(;;){HostedPageIconJob job;{std::unique_lock<std::mutex> lock(g_iconQueueMutex);g_iconQueueReady.wait(lock,[](){return !g_iconQueue.empty();});job=std::move(g_iconQueue.front());g_iconQueue.pop_front();}
        if(job.generation!=g_scanGeneration.load()||g_cancelRequested.load())continue;QImage icon=FetchFavicon(job.url,job.html);if(job.generation!=g_scanGeneration.load()||g_cancelRequested.load())continue;QString canonical=CanonicalUrlKey(Q(job.url));if(canonical.isEmpty())continue;
        {std::lock_guard<std::mutex> lock(g_dataMutex);auto& metadata=g_hostedPageMetadata[canonical.toStdWString()];metadata.iconQueued=false;if(!icon.isNull())metadata.icon=icon;}
        if(!icon.isNull()&&g_main){auto* key=new std::wstring(canonical.toStdWString());if(!PostMessageW(g_main,kHostedPreviewReadyMessage,0,(LPARAM)key))delete key;}
    }
}
void QueueHostedPageIcon(const std::wstring& url,const std::wstring& html,uint64_t generation) {
    if(url.empty()||html.empty()||generation!=g_scanGeneration.load()||g_cancelRequested.load())return;QString canonical=CanonicalUrlKey(Q(url));if(canonical.isEmpty())return;std::wstring key=canonical.toStdWString();
    {std::lock_guard<std::mutex> lock(g_dataMutex);auto& metadata=g_hostedPageMetadata[key];if(metadata.iconQueued||!metadata.icon.isNull())return;metadata.iconQueued=true;}
    std::call_once(g_iconWorkersOnce,[](){for(int i=0;i<2;++i)std::thread(HostedPageIconWorker).detach();});
    {std::lock_guard<std::mutex> lock(g_iconQueueMutex);g_iconQueue.push_back({url,html,generation});}g_iconQueueReady.notify_one();
}
void QueueHostedPagePreview(const QString& url) {
    if(!g_pagePreviewCapture.load())return;
    QString canonical=CanonicalUrlKey(url);if(canonical.isEmpty())return;std::wstring key=canonical.toStdWString();
    {std::lock_guard<std::mutex> lock(g_dataMutex);auto& metadata=g_hostedPageMetadata[key];if(metadata.queued||!metadata.preview.isNull())return;metadata.queued=true;}
    std::call_once(g_previewWorkersOnce,[](){for(int i=0;i<2;++i)std::thread(HostedPagePreviewWorker).detach();});
    {std::lock_guard<std::mutex> lock(g_previewMutex);g_previewQueue.push_back({url.toStdWString(),g_scanGeneration.load()});}g_previewReady.notify_one();
}
std::vector<Device> DiscoverUpnpDevices() {
    std::map<std::wstring,std::wstring> locations;
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return {};
    unsigned char ttl=2;setsockopt(socketHandle,IPPROTO_IP,IP_MULTICAST_TTL,reinterpret_cast<const char*>(&ttl),sizeof(ttl));
    sockaddr_in multicast{};multicast.sin_family=AF_INET;multicast.sin_port=htons(1900);InetPtonW(AF_INET,L"239.255.255.250",&multicast.sin_addr);
    const char request[]="M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    sendto(socketHandle,request,(int)sizeof(request)-1,0,reinterpret_cast<sockaddr*>(&multicast),sizeof(multicast));
    const ULONGLONG deadline=GetTickCount64()+2400;
    for(;;) {
        ULONGLONG now=GetTickCount64();if(now>=deadline)break;ULONGLONG remaining=deadline-now;
        fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(remaining/1000),(long)((remaining%1000)*1000)};
        if(select(0,&readable,nullptr,nullptr,&timeout)<=0)break;
        char response[8192]{};sockaddr_in source{};int sourceLength=sizeof(source);int bytes=recvfrom(socketHandle,response,sizeof(response)-1,0,reinterpret_cast<sockaddr*>(&source),&sourceLength);if(bytes<=0)continue;
        std::string text(response,(size_t)bytes),lower=text;std::transform(lower.begin(),lower.end(),lower.begin(),[](unsigned char c){return (char)tolower(c);});
        size_t pos=lower.find("location:");if(pos==std::string::npos)continue;pos+=9;size_t end=text.find_first_of("\r\n",pos);if(end==std::string::npos)end=text.size();
        std::wstring location=Trim(Utf8ToWide(text.substr(pos,end-pos)));if(location.find(L"http")!=0)continue;
        std::wstring ip=IpToString(source.sin_addr);if(!ip.empty())locations.emplace(ip,std::move(location));
        if(locations.size()>=64)break;
    }
    closesocket(socketHandle);if(locations.empty())return {};
    std::vector<std::pair<std::wstring,std::wstring>> pending(locations.begin(),locations.end());std::vector<Device> results(pending.size());
    std::atomic<size_t> next{0};unsigned count=(unsigned)std::min<size_t>(8,pending.size());std::vector<std::thread> workers;workers.reserve(count);
    for(unsigned worker=0;worker<count;++worker)workers.emplace_back([&](){
        for(;;){size_t index=next.fetch_add(1);if(index>=pending.size())break;const auto& entry=pending[index];std::wstring xml=HttpGetBody(entry.second);if(xml.empty())continue;
            Device device;device.ip=entry.first;device.online=true;device.name=XmlTag(xml,L"friendlyName");device.vendor=XmlTag(xml,L"manufacturer");device.type=XmlTag(xml,L"deviceType");
            if(device.name.empty()&&device.vendor.empty()&&device.type.empty())continue;
            results[index]=std::move(device);
        }
    });
    for(auto& worker:workers)worker.join();
    results.erase(std::remove_if(results.begin(),results.end(),[](const Device& device){return device.ip.empty();}),results.end());return results;
}
std::vector<Device> DiscoverMdnsDevices() {
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return {};
    unsigned char ttl=1;setsockopt(socketHandle,IPPROTO_IP,IP_MULTICAST_TTL,reinterpret_cast<const char*>(&ttl),sizeof(ttl));
    sockaddr_in multicast{};multicast.sin_family=AF_INET;multicast.sin_port=htons(5353);InetPtonW(AF_INET,L"224.0.0.251",&multicast.sin_addr);
    const std::array<const wchar_t*,12> questions={{{L"_http._tcp.local"},{L"_device-info._tcp.local"},{L"_workstation._tcp.local"},{L"_printer._tcp.local"},{L"_ipp._tcp.local"},{L"_ipps._tcp.local"},{L"_airplay._tcp.local"},{L"_raop._tcp.local"},{L"_googlecast._tcp.local"},{L"_smb._tcp.local"},{L"_ssh._tcp.local"},{L"_services._dns-sd._udp.local"}}};
    for(const wchar_t* question:questions){
        std::vector<unsigned char> request(12,0);request[5]=1;size_t start=0,length=wcslen(question);
        while(start<length){size_t end=start;while(end<length&&question[end]!=L'.')++end;size_t label=end-start;if(label==0||label>63){request.clear();break;}request.push_back((unsigned char)label);for(size_t i=start;i<end;++i)request.push_back((unsigned char)question[i]);start=end+1;}
        if(request.empty())continue;request.push_back(0);request.push_back(0);request.push_back(12);request.push_back(0x80);request.push_back(1);
        sendto(socketHandle,reinterpret_cast<const char*>(request.data()),(int)request.size(),0,reinterpret_cast<sockaddr*>(&multicast),sizeof(multicast));
    }
    std::map<std::wstring,Device> devices;const ULONGLONG deadline=GetTickCount64()+1900;
    for(;;){
        ULONGLONG now=GetTickCount64();if(now>=deadline)break;ULONGLONG remaining=deadline-now;fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(remaining/1000),(long)((remaining%1000)*1000)};
        if(select(0,&readable,nullptr,nullptr,&timeout)<=0)break;
        unsigned char reply[8192]{};sockaddr_in source{};int sourceLength=sizeof(source);int received=recvfrom(socketHandle,reinterpret_cast<char*>(reply),sizeof(reply),0,reinterpret_cast<sockaddr*>(&source),&sourceLength);if(received<12||(reply[2]&0x80)==0)continue;
        std::wstring ip=IpToString(source.sin_addr);size_t offset=12;unsigned questionsCount=((unsigned)reply[4]<<8)|reply[5],answers=((unsigned)reply[6]<<8)|reply[7],authority=((unsigned)reply[8]<<8)|reply[9],additional=((unsigned)reply[10]<<8)|reply[11];bool valid=true;
        for(unsigned i=0;i<questionsCount;++i){std::wstring ignored;if(!ReadDnsName(reply,(size_t)received,offset,ignored)||offset+4>(size_t)received){valid=false;break;}offset+=4;}
        if(!valid)continue;unsigned records=answers+authority+additional;
        for(unsigned i=0;i<records;++i){
            std::wstring owner;if(!ReadDnsName(reply,(size_t)received,offset,owner)||offset+10>(size_t)received)break;
            unsigned type=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=4;unsigned dataLength=((unsigned)reply[offset]<<8)|reply[offset+1];offset+=2;if(offset+dataLength>(size_t)received)break;
            std::wstring candidate;
            if(type==12){size_t nameOffset=offset;if(ReadDnsName(reply,(size_t)received,nameOffset,candidate)){std::wstring lower=candidate;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);size_t local=lower.rfind(L".local");if(local!=std::wstring::npos&&local+6==lower.size())candidate.resize(local);size_t service=candidate.find(L"._");if(service!=std::wstring::npos)candidate.resize(service);}}
            else if(type==33&&dataLength>6){size_t nameOffset=offset+6;if(ReadDnsName(reply,(size_t)received,nameOffset,candidate)){std::wstring lower=candidate;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);size_t local=lower.rfind(L".local");if(local!=std::wstring::npos&&local+6==lower.size())candidate.resize(local);}}
            else if(type==16){size_t txtOffset=0;while(txtOffset<dataLength){unsigned itemLength=reply[offset+txtOffset++];if(txtOffset+itemLength>dataLength)break;std::string item((const char*)reply+offset+txtOffset,itemLength);txtOffset+=itemLength;size_t equals=item.find('=');if(equals==std::string::npos)continue;std::string key=item.substr(0,equals);std::transform(key.begin(),key.end(),key.begin(),[](unsigned char ch){return (char)tolower(ch);});if(key=="fn"||key=="name"){candidate=Utf8ToWide(item.substr(equals+1));break;}}}
            candidate=Trim(candidate);if(IsValidDeviceName(candidate)&&candidate.size()<128&&ip.find(L'.')!=std::wstring::npos){
                std::wstring lowerOwner=owner;std::transform(lowerOwner.begin(),lowerOwner.end(),lowerOwner.begin(),towlower);auto found=devices.find(ip);
                if(found==devices.end()||IsInferredName(found->second)){
                    Device device;device.ip=ip;device.name=candidate;device.online=true;
                    if(lowerOwner.find(L"_ipp._tcp")!=std::wstring::npos||lowerOwner.find(L"_ipps._tcp")!=std::wstring::npos||lowerOwner.find(L"_printer._tcp")!=std::wstring::npos)device.type=L"Printer";
                    devices[ip]=std::move(device);
                }
            }
            offset+=dataLength;
        }
    }
    closesocket(socketHandle);std::vector<Device> results;results.reserve(devices.size());for(auto& entry:devices)results.push_back(std::move(entry.second));return results;
}
std::wstring XmlTagWithPrefix(const std::wstring& xml,const QString& localName) {
    QRegularExpression expression(QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?%1\\b[^>]*>(.*?)</(?:[A-Za-z0-9_.-]+:)?%1\\s*>").arg(QRegularExpression::escape(localName)),QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption);
    auto match=expression.match(Q(xml));if(!match.hasMatch())return L"";std::wstring value=Trim(match.captured(1).toStdWString());
    const std::pair<std::wstring,std::wstring> entities[]={ {L"&amp;",L"&"},{L"&lt;",L"<"},{L"&gt;",L">"},{L"&quot;",L"\""},{L"&apos;",L"'"} };
    for(const auto& entity:entities){size_t pos=0;while((pos=value.find(entity.first,pos))!=std::wstring::npos){value.replace(pos,entity.first.size(),entity.second);pos+=entity.second.size();}}
    return Trim(value);
}
std::vector<Device> DiscoverWsdDevices() {
    SOCKET socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(socketHandle==INVALID_SOCKET)return {};
    unsigned char ttl=2;setsockopt(socketHandle,IPPROTO_IP,IP_MULTICAST_TTL,reinterpret_cast<const char*>(&ttl),sizeof(ttl));
    sockaddr_in multicast{};multicast.sin_family=AF_INET;multicast.sin_port=htons(3702);InetPtonW(AF_INET,L"239.255.255.250",&multicast.sin_addr);
    std::wstring id=L"urn:uuid:"+std::to_wstring(GetTickCount64())+L"-aips";
    std::wstring probe=L"<?xml version=\"1.0\" encoding=\"UTF-8\"?><e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\"><e:Header><w:MessageID>"+id+L"</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>wsdp:Device</d:Types></d:Probe></e:Body></e:Envelope>";
    std::string bytes=WideToUtf8(probe);sendto(socketHandle,bytes.data(),(int)bytes.size(),0,reinterpret_cast<sockaddr*>(&multicast),sizeof(multicast));
    const ULONGLONG deadline=GetTickCount64()+2200;std::map<std::wstring,Device> devices;
    while(GetTickCount64()<deadline){ULONGLONG remaining=deadline-GetTickCount64();fd_set readable;FD_ZERO(&readable);FD_SET(socketHandle,&readable);timeval timeout{(long)(remaining/1000),(long)((remaining%1000)*1000)};if(select(0,&readable,nullptr,nullptr,&timeout)<=0)break;
        unsigned char response[16384]{};sockaddr_in source{};int sourceLength=sizeof(source);int received=recvfrom(socketHandle,reinterpret_cast<char*>(response),sizeof(response)-1,0,reinterpret_cast<sockaddr*>(&source),&sourceLength);if(received<=0)continue;
        std::wstring xml=Utf8ToWide(std::string((const char*)response,(size_t)received));std::wstring ip=IpToString(source.sin_addr);if(ip.empty())continue;
        std::wstring name=XmlTagWithPrefix(xml,QStringLiteral("FriendlyName")),scopes=XmlTagWithPrefix(xml,QStringLiteral("Scopes")),xaddrs=XmlTagWithPrefix(xml,QStringLiteral("XAddrs"));
        if(name.empty()&&!scopes.empty()){QRegularExpression scopeName(QStringLiteral("/(?:computer|printer|device)/([^/\\s]+)"),QRegularExpression::CaseInsensitiveOption);auto match=scopeName.match(Q(scopes));if(match.hasMatch())name=match.captured(1).toStdWString();}
        if(name.empty()&&!xaddrs.empty()){QString first=Q(xaddrs).section(QLatin1Char(' '),0,0);QString host=QUrl(first).host();if(!host.isEmpty()&&host!=Q(ip))name=host.toStdWString();}
        Device device;device.ip=ip;device.name=Trim(name);device.online=true;std::wstring lower=scopes+L" "+device.name;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);if(lower.find(L"printer")!=std::wstring::npos)device.type=L"Printer";
        auto found=devices.find(ip);if(found==devices.end()||(IsFallbackName(found->second.name,ip)&&!IsFallbackName(device.name,ip))||(!IsFallbackName(device.name,ip)&&device.name.size()>found->second.name.size()))devices[ip]=std::move(device);
    }
    closesocket(socketHandle);std::vector<Device> results;results.reserve(devices.size());for(auto& entry:devices)results.push_back(std::move(entry.second));return results;
}
std::wstring BrandFromText(const std::wstring& text) {
    std::wstring lower=text;std::transform(lower.begin(),lower.end(),lower.begin(),towlower);
    const std::array<std::pair<const wchar_t*,const wchar_t*>,18> brands={{{L"tp-link",L"TP-Link"},{L"netgear",L"NETGEAR"},{L"asus",L"ASUS"},{L"linksys",L"Linksys"},{L"d-link",L"D-Link"},{L"tenda",L"Tenda"},{L"mikrotik",L"MikroTik"},{L"ubiquiti",L"Ubiquiti"},{L"cisco",L"Cisco"},{L"huawei",L"Huawei"},{L"zte",L"ZTE"},{L"zyxel",L"Zyxel"},{L"fritz",L"AVM FRITZ!Box"},{L"technicolor",L"Technicolor"},{L"arris",L"ARRIS"},{L"motorola",L"Motorola"},{L"sagemcom",L"Sagemcom"},{L"nokia",L"Nokia"}}};
    for(const auto& brand:brands)if(lower.find(brand.first)!=std::wstring::npos)return brand.second;
    return L"";
}
std::wstring RouterRoundTrip(IN_ADDR address) {
    HANDLE handle=IcmpCreateFile();if(handle==INVALID_HANDLE_VALUE)return L"Unavailable";
    char payload[8]={'A','I','P','S','-','P','I','N'};unsigned char reply[sizeof(ICMP_ECHO_REPLY)+32]{};DWORD best=INFINITE;
    for(int attempt=0;attempt<3;++attempt) {
        DWORD count=IcmpSendEcho(handle,address.S_un.S_addr,payload,sizeof(payload),nullptr,reply,sizeof(reply),250);
        if(count){auto* echo=reinterpret_cast<ICMP_ECHO_REPLY*>(reply);if(echo->Status==IP_SUCCESS)best=std::min(best,echo->RoundTripTime);}
    }
    IcmpCloseHandle(handle);if(best==INFINITE)return L"Timeout";return best==0?L"<1 ms":std::to_wstring(best)+L" ms";
}
std::vector<std::wstring> RunCommonSiteScan(uint32_t first,uint32_t last) {
    g_routerSiteCheckRunning=true;g_routerSiteCheckProgress=0;g_routerSiteCheckTotal=0;g_routerSiteTimeoutCount=0;g_routerSiteBlockedCount=0;
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerSiteListVersion=g_checkBlockedUrls.load()?L"Fetching latest ranking":L"Disabled";g_routerAccessChecks.clear();}
    if(!g_checkBlockedUrls.load()){g_routerSiteCheckRunning=false;if(g_scanning.load())PublishScanPhase(3,L"Blocked URL checks disabled; checking router details",0,2,first,last);return {};}
    const unsigned requested=std::max(1u,std::min(1000u,g_trancoSiteLimit.load()));const unsigned pendingTotal=requested+2;if(g_scanning.load())PublishScanPhase(3,L"Fetching the latest Tranco ranking for "+std::to_wstring(requested)+L" sites",0,pendingTotal,first,last);
    CommonSiteList list=LoadLatestTrancoSites(requested);
    if(g_cancelRequested.load()){g_routerSiteCheckRunning=false;return {};}
    if(list.domains.empty()){
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerSiteListVersion=L"Unavailable";}g_routerSiteCheckRunning=false;
        if(g_scanning.load())PublishScanPhase(3,L"Latest Tranco ranking unavailable; checking router details",0,2,first,last);
        return {};
    }
    const unsigned total=(unsigned)list.domains.size();g_routerSiteCheckTotal=total;g_routerSiteCheckProgress=0;
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerSiteListVersion=list.version;}
    if(g_scanning.load())PublishScanPhase(3,L"Checking ranked websites for network restrictions",1,total+2,first,last);
    std::vector<CommonSiteProbeResult> results(list.domains.size());std::atomic<size_t> next{0};std::atomic<unsigned> completed{0},timeouts{0};
    const unsigned workerCount=(unsigned)std::min<size_t>(16,list.domains.size());std::vector<std::thread> workers;workers.reserve(workerCount);std::atomic<unsigned> lastPercent{0};
    for(unsigned worker=0;worker<workerCount;++worker)workers.emplace_back([&](){for(;;){if(PauseOrCancelScan())break;size_t index=next.fetch_add(1);if(index>=list.domains.size())break;try{results[index]=ProbeCommonSite(list.domains[index]);if(results[index].status.empty())++timeouts;}catch(...){results[index].domain=list.domains[index];++timeouts;}if(g_cancelRequested.load())break;
        unsigned done=++completed;g_routerSiteCheckProgress=done;if(g_scanning.load()){unsigned percent=(unsigned)(((uint64_t)done*100u)/total),previous=lastPercent.load();if(percent!=previous&&lastPercent.compare_exchange_strong(previous,percent))PublishScanPhase(3,L"Checking ranked websites for network restrictions",1+done,total+2,first,last);}
    }});
    for(auto& worker:workers)worker.join();
    if(g_cancelRequested.load()){g_routerSiteCheckRunning=false;return {};}
    g_routerSiteTimeoutCount=timeouts.load();std::vector<std::wstring> blocked=ClassifyCommonSiteBlocks(results);g_routerSiteBlockedCount=(unsigned)blocked.size();
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerAccessChecks=blocked;}
    if(g_scanning.load())PublishScanPhase(3,L"Ranked website checks complete; checking router details",1+total,total+2,first,last);
    return blocked;
}
void FinishRouterSiteChecks(uint32_t first,uint32_t last) {
    const unsigned sites=g_routerSiteCheckTotal.load();const unsigned total=sites?sites+2:2;const unsigned complete=total;
    g_routerSiteCheckRunning=false;
    if(g_scanning.load()&&!g_cancelRequested.load())PublishScanPhase(3,L"Router and blocked-page checks complete",complete,total,first,last);
}
void CheckRouter(uint32_t first,uint32_t last) {
    std::vector<std::wstring> accessChecks=RunCommonSiteScan(first,last);
    if(g_cancelRequested.load()){FinishRouterSiteChecks(first,last);return;}
    if(!g_network.gateway.s_addr){
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerCheckStatus=L"No gateway was detected. "+std::to_wstring(accessChecks.size())+L" likely blocked pages found in the Tranco ranking.";g_routerResponseTime=L"Unavailable";g_routerPages.clear();g_routerMetadata.clear();g_routerVendor=L"Unknown vendor";g_routerModel.clear();g_routerMac.clear();g_routerAccessChecks=std::move(accessChecks);}
        FinishRouterSiteChecks(first,last);return;
    }
    std::wstring responseTime=RouterRoundTrip(g_network.gateway),macText;
    ULONG mac[2]{};ULONG macLength=sizeof(mac);std::wstring vendor=L"Unknown vendor";
    if(SendARP(g_network.gateway.S_un.S_addr,0,mac,&macLength)==NO_ERROR&&macLength>=6){
        unsigned char* bytes=reinterpret_cast<unsigned char*>(mac);vendor=LookupVendor(bytes,macLength);if(vendor.empty())vendor=L"Unknown vendor";
        wchar_t formatted[18]{};swprintf_s(formatted,L"%02X:%02X:%02X:%02X:%02X:%02X",bytes[0],bytes[1],bytes[2],bytes[3],bytes[4],bytes[5]);macText=formatted;
    }
    std::vector<std::wstring> pages,metadata;std::vector<unsigned short> routerServicePorts;std::wstring gateway=g_network.gatewayText,routerModel;{std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& device:g_devices)if(device.ip==gateway){routerServicePorts=device.ports;break;}}
    if(!g_routerMetadataScan.load()){
        {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerVendor=vendor;g_routerModel.clear();g_routerPages.clear();g_routerAccessChecks=std::move(accessChecks);g_routerResponseTime=responseTime;g_routerMac=macText;g_routerMetadata.clear();g_routerCheckStatus=L"Gateway response measured. Router metadata scanning is disabled in Settings. "+std::to_wstring(g_routerAccessChecks.size())+L" likely blocked pages found.";}
        FinishRouterSiteChecks(first,last);return;
    }
    std::wstring descriptionUrl=SsdpLocation(g_network.gateway);
    if(!descriptionUrl.empty()){
        std::wstring xml=HttpGetBody(descriptionUrl);
        const std::array<std::pair<const wchar_t*,const wchar_t*>,10> tags={{{L"Manufacturer",L"manufacturer"},{L"Manufacturer URL",L"manufacturerURL"},{L"Model name",L"modelName"},{L"Model number",L"modelNumber"},{L"Model description",L"modelDescription"},{L"Serial number",L"serialNumber"},{L"Device type",L"deviceType"},{L"Friendly name",L"friendlyName"},{L"Presentation page",L"presentationURL"},{L"UPnP identity",L"UDN"}}};
        for(const auto& tag:tags){std::wstring value=XmlTag(xml,tag.second);if(!value.empty())metadata.push_back(std::wstring(tag.first)+L": "+value);}
        std::wstring manufacturer=XmlTag(xml,L"manufacturer");
        if(!manufacturer.empty())vendor=manufacturer;
        std::wstring modelName=XmlTag(xml,L"modelName"),modelNumber=XmlTag(xml,L"modelNumber");routerModel=modelName;if(!modelNumber.empty()){if(!routerModel.empty())routerModel+=L" ";routerModel+=modelNumber;}
    }
    struct RouterWebPort{INTERNET_PORT port;bool secure;int rootCode=0;};
    const std::array<RouterWebPort,4> candidates={{{80,false},{443,true},{8080,false},{8443,true}}};
    struct RouterWebResult{std::wstring status,finalUrl,body;};
    std::array<std::future<RouterWebResult>,4> rootChecks;
    for(size_t i=0;i<candidates.size();++i){auto candidate=candidates[i];rootChecks[i]=std::async(std::launch::async,[gateway,candidate](){RouterWebResult result;HostedPageResolution page=ResolveHostedPage(DevicePageUrl(gateway,candidate.port,L"/",candidate.secure),kHostedPageTimeoutMs);result.status=page.status;result.finalUrl=page.effectiveUrl;result.body=page.body;return result;});}
    std::vector<RouterWebPort> responding;bool plainHttpAvailable=false;
    for(size_t i=0;i<candidates.size();++i){
        auto candidate=candidates[i];RouterWebResult result;try{result=rootChecks[i].get();}catch(...){}std::wstring status=result.status;
        std::wstring url=(candidate.secure?L"https://":L"http://")+gateway+L":"+std::to_wstring(candidate.port)+L"/";
        candidate.rootCode=_wtoi(status.c_str());
        std::wstring pageBody=result.body;
        std::wstring effective=result.finalUrl.empty()?url:result.finalUrl;if(candidate.rootCode==200)CacheHostedPageHtml(effective,pageBody);if(HttpPageAvailable(status)&&candidate.rootCode!=404&&!HostedPageConflictsWithService(routerServicePorts,effective))pages.push_back(HttpPageRecord(url,status,effective));else if(status.empty()&&!HostedPageConflictsWithService(routerServicePorts,url))pages.push_back(url+L" (timeout)");
        std::wstring accessFinding=RouterPageRestrictionFinding(url,status,effective,pageBody);if(!accessFinding.empty()&&std::find(accessChecks.begin(),accessChecks.end(),accessFinding)==accessChecks.end())accessChecks.push_back(std::move(accessFinding));
        if((candidate.rootCode>=200&&candidate.rootCode<400)||candidate.rootCode==404){responding.push_back(candidate);plainHttpAvailable|=!candidate.secure&&(candidate.port==80||candidate.port==8080);}
        if(!status.empty()&&candidate.rootCode!=404){
            std::wstring title=XmlTag(pageBody,L"title"),brand=BrandFromText(title);
            if(!title.empty()&&!IsGenericPageTitle(title))metadata.push_back(L"Web page title: "+title);
            if(routerModel.empty()&&title.find(L"Router")!=std::wstring::npos&&!IsGenericPageTitle(title))routerModel=title;
            if(vendor==L"Unknown vendor"&&!brand.empty())vendor=brand;
            std::wstring server=HttpHeader(gateway,candidate.port,L"/",WINHTTP_QUERY_SERVER);
            if(!server.empty())metadata.push_back(L"HTTP server: "+server);
            std::wstring contentType=HttpHeader(gateway,candidate.port,L"/",WINHTTP_QUERY_CONTENT_TYPE);
            if(!contentType.empty())metadata.push_back(L"Web content type: "+contentType);
            const std::array<std::pair<const wchar_t*,const wchar_t*>,6> extraHeaders={{{L"WWW-Authenticate",L"WWW-Authenticate"},{L"X-Powered-By",L"X-Powered-By"},{L"Location",L"Location"},{L"Date",L"Date"},{L"Content-Length",L"Content-Length"},{L"Last-Modified",L"Last-Modified"}}};
            for(const auto& header:extraHeaders){std::wstring value=HttpHeader(gateway,candidate.port,L"/",WINHTTP_QUERY_CUSTOM,header.second);if(!value.empty())metadata.push_back(std::wstring(L"HTTP ")+header.first+L": "+value);}
        }
    }
    if(plainHttpAvailable){
        const std::array<const wchar_t*,5> paths={L"/index.html",L"/login.html",L"/login",L"/cgi-bin/luci",L"/webpages/index.html"};
        std::vector<std::future<RouterWebResult>> pageChecks;std::vector<std::wstring> pageUrls;
        for(const auto& candidate:responding)if(!candidate.secure)for(const auto* path:paths){if(candidate.rootCode==200&&wcscmp(path,L"/index.html")==0)continue;std::wstring route=path;pageUrls.push_back(L"http://"+gateway+L":"+std::to_wstring(candidate.port)+route);pageChecks.push_back(std::async(std::launch::async,[gateway,candidate,route](){RouterWebResult result;HostedPageResolution page=ResolveHostedPage(DevicePageUrl(gateway,candidate.port,route,false),kHostedPageTimeoutMs);result.status=page.status;result.finalUrl=page.effectiveUrl;result.body=page.body;return result;}));}
        for(size_t i=0;i<pageChecks.size();++i){try{RouterWebResult result=pageChecks[i].get();std::wstring effective=result.finalUrl.empty()?pageUrls[i]:result.finalUrl;if(_wtoi(result.status.c_str())==200)CacheHostedPageHtml(effective,result.body);if(!result.status.empty()&&_wtoi(result.status.c_str())!=404&&!HostedPageConflictsWithService(routerServicePorts,effective))pages.push_back(HttpPageRecord(pageUrls[i],result.status,effective));else if(result.status.empty()&&!HostedPageConflictsWithService(routerServicePorts,pageUrls[i]))pages.push_back(pageUrls[i]+L" (timeout)");std::wstring accessFinding=RouterPageRestrictionFinding(pageUrls[i],result.status,effective,result.body);if(!accessFinding.empty()&&std::find(accessChecks.begin(),accessChecks.end(),accessFinding)==accessChecks.end())accessChecks.push_back(std::move(accessFinding));}catch(...){}}
    }
    NormalizePageRecords(pages);
    {
        std::lock_guard<std::mutex> lock(g_dataMutex);g_routerVendor=vendor;g_routerModel=routerModel;g_routerPages=std::move(pages);g_routerAccessChecks=std::move(accessChecks);g_routerResponseTime=responseTime;g_routerMac=macText;g_routerMetadata=std::move(metadata);
        for(const auto& pageRecord:g_routerPages){if(PageCode(pageRecord)!=200)continue;QString keyText=CanonicalUrlKey(PageUrl(pageRecord));if(keyText.isEmpty())continue;auto captured=g_hostedPageMetadata.find(keyText.toStdWString());if(captured==g_hostedPageMetadata.end())continue;std::wstring renderedTitle=Trim(captured->second.title);if(renderedTitle.empty()||IsGenericPageTitle(renderedTitle))continue;
            g_routerMetadata.erase(std::remove_if(g_routerMetadata.begin(),g_routerMetadata.end(),[](const std::wstring& item){return item.rfind(L"Hosted page title:",0)==0||item.rfind(L"Web page title:",0)==0;}),g_routerMetadata.end());g_routerMetadata.push_back(L"Web page title: "+renderedTitle);if(g_routerModel.empty()||g_routerModel==L"Unknown model")g_routerModel=renderedTitle;break;}
        for(auto& device:g_devices)if(device.ip==gateway){if(device.vendor.empty()||device.vendor==L"Unknown vendor")device.vendor=vendor;device.mac=macText.empty()?device.mac:macText;break;}
        g_routerCheckStatus=L"Check complete. Response time: "+responseTime+L"; "+std::to_wstring(g_routerPages.size())+L" router pages checked; "+std::to_wstring(g_routerAccessChecks.size())+L" likely blocked pages found in Tranco "+g_routerSiteListVersion+L".";
    }
    FinishRouterSiteChecks(first,last);
}
void StartRouterCheck() {
    if(g_scanning.load())return;
    bool expected=false;if(!g_routerChecking.compare_exchange_strong(expected,true))return;
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_routerCheckStatus=L"Checking gateway metadata and hosted pages…";g_routerAccessChecks.clear();}
    if(g_routerStatusLabel)g_routerStatusLabel->setText(Q(L"Checking gateway metadata and hosted pages…"));
    RefreshRouterPage();
    if(g_routerButton)g_routerButton->setEnabled(false);
    try {std::thread([](){CheckRouter();g_routerChecking=false;PostMessageW(g_main,kRouterFinishedMessage,0,0);}).detach();}
    catch(...){g_routerChecking=false;{std::lock_guard<std::mutex> lock(g_dataMutex);g_routerCheckStatus=L"Could not start the router check.";}if(g_routerButton)g_routerButton->setEnabled(true);if(g_routerStatusLabel)g_routerStatusLabel->setText(Q(g_routerCheckStatus));}
}

void BeginScan(const std::wstring& range);
void CheckRouter(uint32_t first,uint32_t last);
void StartRouterCheck();
void RefreshMap();
LRESULT CALLBACK MainWindowProc(HWND,UINT,WPARAM,LPARAM);

std::wstring SelectedScanRange() {
    if(!g_mcpScanRangeOverride.empty())return g_mcpScanRangeOverride;
    bool useIp=g_useIpMask.load(),useClassC=g_useClassC.load();if(!useIp&&!useClassC)return L"";
    uint32_t first=UINT32_MAX,last=0;
    if(useIp){uint32_t a=0,b=0;if(!ParseScanRange(g_network.cidr,a,b))return L"";first=std::min(first,a);last=std::max(last,b);}
    if(useClassC){uint32_t local=IPv4Number(g_network.localText);if(local==UINT32_MAX)return L"";uint32_t network=local&0xffffff00u;uint32_t a=network+1,b=network+254;first=std::min(first,a);last=std::max(last,b);}
    return first==UINT32_MAX?L"":FormatRange(first,last);
}
void NotifyNoScanMaskSelected() {if(g_statusBar)g_statusBar->showMessage(QStringLiteral("Select IP or C before scanning."),4000);}
void RunScanButtonAction() {if(g_scanning.load()){RequestScanCancel();return;}std::wstring range=SelectedScanRange();if(range.empty())NotifyNoScanMaskSelected();else BeginScan(range);}
class ScanButtonFilter final : public QObject {
public:
    explicit ScanButtonFilter(QObject* parent=nullptr):QObject(parent){}
protected:
    bool eventFilter(QObject* watched,QEvent* event) override {
        if(watched!=g_originalScanButton)return QObject::eventFilter(watched,event);
        if(event->type()==QEvent::MouseButtonPress||event->type()==QEvent::MouseButtonDblClick){auto* mouse=static_cast<QMouseEvent*>(event);if(mouse->button()!=Qt::LeftButton)return QObject::eventFilter(watched,event);QSignalBlocker blockSignals(g_originalScanButton);g_originalScanButton->setDown(true);return true;}
        if(event->type()==QEvent::MouseButtonRelease){auto* mouse=static_cast<QMouseEvent*>(event);if(mouse->button()!=Qt::LeftButton)return QObject::eventFilter(watched,event);{QSignalBlocker blockSignals(g_originalScanButton);g_originalScanButton->setDown(false);}RunScanButtonAction();return true;}
        if(event->type()==QEvent::KeyPress||event->type()==QEvent::KeyRelease){auto* key=static_cast<QKeyEvent*>(event);if(key->key()!=Qt::Key_Space&&key->key()!=Qt::Key_Return&&key->key()!=Qt::Key_Enter)return QObject::eventFilter(watched,event);if(event->type()==QEvent::KeyPress){QSignalBlocker blockSignals(g_originalScanButton);g_originalScanButton->setDown(true);return true;}{QSignalBlocker blockSignals(g_originalScanButton);g_originalScanButton->setDown(false);}RunScanButtonAction();return true;}
        if(event->type()==QEvent::Shortcut){RunScanButtonAction();return true;}
        return QObject::eventFilter(watched,event);
    }
};
class PauseButtonFilter final : public QObject {
public: explicit PauseButtonFilter(QObject* parent=nullptr):QObject(parent){}
protected: bool eventFilter(QObject* watched,QEvent* event) override {
    if(watched!=g_originalPauseButton)return QObject::eventFilter(watched,event);
    if(event->type()==QEvent::MouseButtonPress||event->type()==QEvent::MouseButtonDblClick){auto* mouse=static_cast<QMouseEvent*>(event);if(mouse->button()!=Qt::LeftButton)return QObject::eventFilter(watched,event);QSignalBlocker blocker(g_originalPauseButton);g_originalPauseButton->setDown(true);return true;}
    if(event->type()==QEvent::MouseButtonRelease){auto* mouse=static_cast<QMouseEvent*>(event);if(mouse->button()!=Qt::LeftButton)return QObject::eventFilter(watched,event);{QSignalBlocker blocker(g_originalPauseButton);g_originalPauseButton->setDown(false);}ToggleScanPause();return true;}
    if(event->type()==QEvent::KeyPress||event->type()==QEvent::KeyRelease){auto* key=static_cast<QKeyEvent*>(event);if(key->key()!=Qt::Key_Space&&key->key()!=Qt::Key_Return&&key->key()!=Qt::Key_Enter)return QObject::eventFilter(watched,event);if(event->type()==QEvent::KeyRelease)ToggleScanPause();return true;}
    if(event->type()==QEvent::Shortcut){ToggleScanPause();return true;}return QObject::eventFilter(watched,event);
}};
void ExerciseScanButtonInput() {
    if(!g_originalScanButton)return;QPointF point(g_originalScanButton->rect().center());
    QMouseEvent press(QEvent::MouseButtonPress,point,Qt::LeftButton,Qt::LeftButton,Qt::NoModifier);
    QApplication::sendEvent(g_originalScanButton,&press);
    QMouseEvent release(QEvent::MouseButtonRelease,point,Qt::LeftButton,Qt::NoButton,Qt::NoModifier);
    QApplication::sendEvent(g_originalScanButton,&release);
}
class ResponsiveMapView final : public QGraphicsView {
public:
    explicit ResponsiveMapView(QGraphicsScene* scene,QWidget* parent=nullptr):QGraphicsView(scene,parent){setDragMode(QGraphicsView::ScrollHandDrag);setTransformationAnchor(QGraphicsView::AnchorUnderMouse);setResizeAnchor(QGraphicsView::AnchorViewCenter);}
protected:
    void mousePressEvent(QMouseEvent* event) override {if(event->button()==Qt::LeftButton)m_pressPosition=event->pos();QGraphicsView::mousePressEvent(event);}
    void mouseMoveEvent(QMouseEvent* event) override {if((event->buttons()&Qt::LeftButton)&&(event->pos()-m_pressPosition).manhattanLength()>4)g_mapUserNavigated=true;QGraphicsView::mouseMoveEvent(event);}
    void wheelEvent(QWheelEvent* event) override {
        g_mapUserNavigated=true;
        const qreal current=transform().m11();const qreal requested=current*std::pow(1.15,event->angleDelta().y()/120.0);const qreal target=std::max<qreal>(0.28,std::min<qreal>(2.8,requested));
        if(current>0)setTransform(QTransform::fromScale(target,target));event->accept();
    }
    void resizeEvent(QResizeEvent* event) override {
        QGraphicsView::resizeEvent(event);if(m_refreshQueued)return;m_refreshQueued=true;
        QTimer::singleShot(0,this,[this](){m_refreshQueued=false;RefreshMap();});
    }
private:
    bool m_refreshQueued=false;
    QPoint m_pressPosition;
};

void SaveAppSetting(const QString& key,const QVariant& value) {
    QSettings settings(QStringLiteral("Advanced IP Scanner"),QStringLiteral("Advanced IP Scanner Extended"));
    settings.setValue(key,value);settings.sync();
}
QJsonArray DeviceCountersToJson(const std::vector<DeviceCounter>& counters) {
    QJsonArray array;for(const auto& counter:counters){QJsonObject item;item.insert(QStringLiteral("name"),counter.name);QJsonArray rules;for(const auto& rule:counter.rules){QJsonObject value;value.insert(QStringLiteral("field"),rule.field);value.insert(QStringLiteral("operation"),rule.operation);value.insert(QStringLiteral("value"),rule.value);rules.append(value);}item.insert(QStringLiteral("rules"),rules);array.append(item);}return array;
}
std::vector<DeviceCounter> DeviceCountersFromJson(const QByteArray& bytes) {
    std::vector<DeviceCounter> counters;QJsonParseError error{};QJsonDocument document=QJsonDocument::fromJson(bytes,&error);if(error.error!=QJsonParseError::NoError||!document.isArray())return counters;
    for(const auto& value:document.array()){
        if(!value.isObject()||counters.size()>=100)continue;
        QJsonObject item=value.toObject();DeviceCounter counter;counter.name=item.value(QStringLiteral("name")).toString().trimmed();if(counter.name.isEmpty())continue;
        for(const auto& ruleValue:item.value(QStringLiteral("rules")).toArray()){
            if(!ruleValue.isObject()||counter.rules.size()>=50)continue;
            QJsonObject ruleObject=ruleValue.toObject();DeviceCounterRule rule;rule.field=ruleObject.value(QStringLiteral("field")).toString();rule.operation=ruleObject.value(QStringLiteral("operation")).toString();rule.value=ruleObject.value(QStringLiteral("value")).toString();
            if(rule.field==QStringLiteral("Has service")){rule.field=QStringLiteral("Open services");rule.operation=QStringLiteral("contains");}
            if(!rule.field.isEmpty()&&!rule.operation.isEmpty())counter.rules.push_back(std::move(rule));
        }
        counters.push_back(std::move(counter));
    }
    return counters;
}
void SaveAllScanPreferences() {
    QSettings settings(QStringLiteral("Advanced IP Scanner"),QStringLiteral("Advanced IP Scanner Extended"));
    auto saveBool=[&](const QString& key,const std::atomic<bool>& value){settings.setValue(QStringLiteral("Scan/")+key,value.load());};
    saveBool(QStringLiteral("originalEngine"),g_useOriginalEngine);saveBool(QStringLiteral("icmp"),g_icmpDiscovery);saveBool(QStringLiteral("tcpPresence"),g_tcpPresenceDiscovery);
    saveBool(QStringLiteral("upnp"),g_upnpDiscovery);saveBool(QStringLiteral("mdns"),g_mdnsDiscovery);saveBool(QStringLiteral("wsd"),g_wsdDiscovery);saveBool(QStringLiteral("udpDiscovery"),g_udpDiscovery);saveBool(QStringLiteral("arpDiscovery"),g_arpDiscovery);
    saveBool(QStringLiteral("bluetoothScan"),g_bluetoothScan);
    saveBool(QStringLiteral("hostname"),g_hostnameDiscovery);saveBool(QStringLiteral("hostedPages"),g_hostedPageScan);saveBool(QStringLiteral("sharedFolders"),g_sharedFolderScan);saveBool(QStringLiteral("printerMetadata"),g_printerMetadataScan);
    saveBool(QStringLiteral("routerMetadata"),g_routerMetadataScan);saveBool(QStringLiteral("pagePreviews"),g_pagePreviewCapture);saveBool(QStringLiteral("dnsNames"),g_nameDns);saveBool(QStringLiteral("netbiosNames"),g_nameNetbios);saveBool(QStringLiteral("llmnrNames"),g_nameLlmnr);
    saveBool(QStringLiteral("mdnsNames"),g_nameMdns);saveBool(QStringLiteral("snmpNames"),g_nameSnmp);saveBool(QStringLiteral("smbNames"),g_nameSmb);saveBool(QStringLiteral("bannerNames"),g_nameBanners);
    saveBool(QStringLiteral("osChromeOS"),g_osChromeOS);saveBool(QStringLiteral("osHarmonyOS"),g_osHarmonyOS);saveBool(QStringLiteral("osTizen"),g_osTizen);saveBool(QStringLiteral("osFireOS"),g_osFireOS);saveBool(QStringLiteral("osWearOS"),g_osWearOS);
    saveBool(QStringLiteral("osTvOS"),g_osTvOS);saveBool(QStringLiteral("osWatchOS"),g_osWatchOS);saveBool(QStringLiteral("osWebOS"),g_osWebOS);saveBool(QStringLiteral("osFreeRTOS"),g_osFreeRTOS);saveBool(QStringLiteral("osFreeBSD"),g_osFreeBSD);
    saveBool(QStringLiteral("osIOS"),g_osIOS);saveBool(QStringLiteral("osMacOS"),g_osMacOS);saveBool(QStringLiteral("osWindows"),g_osWindows);saveBool(QStringLiteral("osAndroid"),g_osAndroid);saveBool(QStringLiteral("osLinux"),g_osLinux);
    saveBool(QStringLiteral("lenovoDiscovery"),g_lenovoDiscovery);saveBool(QStringLiteral("smartboardDiscovery"),g_smartboardDiscovery);saveBool(QStringLiteral("optimizeSpeed"),g_optimizeSpeed);saveBool(QStringLiteral("blockedUrlCheck"),g_checkBlockedUrls);
    saveBool(QStringLiteral("showOfflineV2"),g_showOfflineDevices);settings.setValue(QStringLiteral("Scan/ipMaskV2"),g_useIpMask.load());settings.setValue(QStringLiteral("Scan/classCV2"),g_useClassC.load());
    settings.setValue(QStringLiteral("Scan/trancoSiteLimit"),(int)g_trancoSiteLimit.load());settings.setValue(QStringLiteral("Map/newColoringV1"),g_newColoring.load());settings.setValue(QStringLiteral("Scan/showTimedOutMapPages"),g_showTimedOutMapPages.load());
    settings.setValue(QStringLiteral("DeviceCounters/definitions"),QJsonDocument(DeviceCountersToJson(g_deviceCounters)).toJson(QJsonDocument::Compact));
    {std::lock_guard<std::mutex> lock(g_settingsMutex);for(unsigned short port:kPorts)settings.setValue(QStringLiteral("Services/%1").arg(port),g_enabledPorts.find(port)!=g_enabledPorts.end());}
    settings.sync();
}
void SaveMainWindowGeometry() {
    if(!g_mainWidget||g_mainWidget->isMinimized())return;
    SaveAppSetting(QStringLiteral("UI/mainWindowGeometry"),g_mainWidget->saveGeometry());
}
class MainWindowGeometryFilter final : public QObject {
public:
    explicit MainWindowGeometryFilter(QObject* parent=nullptr):QObject(parent),m_saveTimer(this) {
        m_saveTimer.setSingleShot(true);m_saveTimer.setInterval(300);
        QObject::connect(&m_saveTimer,&QTimer::timeout,this,[](){SaveMainWindowGeometry();});
    }
protected:
    bool eventFilter(QObject* watched,QEvent* event) override {
        if(watched==g_mainWidget){
            if(event->type()==QEvent::Move||event->type()==QEvent::Resize||event->type()==QEvent::WindowStateChange){
                if(g_mainWidget->isMinimized())m_saveTimer.stop();else m_saveTimer.start();
            }else if(event->type()==QEvent::Close){m_saveTimer.stop();SaveAllScanPreferences();SaveMainWindowGeometry();}
        }
        return QObject::eventFilter(watched,event);
    }
private:
    QTimer m_saveTimer;
};
void RestoreMainWindowGeometry() {
    if(!g_mainWidget)return;
    QSettings settings(QStringLiteral("Advanced IP Scanner"),QStringLiteral("Advanced IP Scanner Extended"));
    QByteArray geometry=settings.value(QStringLiteral("UI/mainWindowGeometry")).toByteArray();
    if(!geometry.isEmpty()&&!g_mainWidget->restoreGeometry(geometry)){settings.remove(QStringLiteral("UI/mainWindowGeometry"));settings.sync();}
    auto* filter=new MainWindowGeometryFilter(g_mainWidget);g_mainWidget->installEventFilter(filter);
}
void LoadScanPreferences() {
    QSettings settings(QStringLiteral("Advanced IP Scanner"),QStringLiteral("Advanced IP Scanner Extended"));
    auto read=[&](const QString& key,std::atomic<bool>& target){target=settings.value(QStringLiteral("Scan/")+key,true).toBool();};
    read(QStringLiteral("originalEngine"),g_useOriginalEngine);read(QStringLiteral("icmp"),g_icmpDiscovery);read(QStringLiteral("tcpPresence"),g_tcpPresenceDiscovery);
    read(QStringLiteral("upnp"),g_upnpDiscovery);read(QStringLiteral("mdns"),g_mdnsDiscovery);read(QStringLiteral("wsd"),g_wsdDiscovery);read(QStringLiteral("udpDiscovery"),g_udpDiscovery);read(QStringLiteral("arpDiscovery"),g_arpDiscovery);
    g_bluetoothScan=settings.value(QStringLiteral("Scan/bluetoothScan"),false).toBool();
    read(QStringLiteral("hostname"),g_hostnameDiscovery);read(QStringLiteral("hostedPages"),g_hostedPageScan);read(QStringLiteral("sharedFolders"),g_sharedFolderScan);
    read(QStringLiteral("printerMetadata"),g_printerMetadataScan);read(QStringLiteral("routerMetadata"),g_routerMetadataScan);read(QStringLiteral("pagePreviews"),g_pagePreviewCapture);
    read(QStringLiteral("dnsNames"),g_nameDns);read(QStringLiteral("netbiosNames"),g_nameNetbios);read(QStringLiteral("llmnrNames"),g_nameLlmnr);
    read(QStringLiteral("mdnsNames"),g_nameMdns);read(QStringLiteral("snmpNames"),g_nameSnmp);read(QStringLiteral("smbNames"),g_nameSmb);read(QStringLiteral("bannerNames"),g_nameBanners);
    read(QStringLiteral("lenovoDiscovery"),g_lenovoDiscovery);read(QStringLiteral("smartboardDiscovery"),g_smartboardDiscovery);
    read(QStringLiteral("osChromeOS"),g_osChromeOS);read(QStringLiteral("osHarmonyOS"),g_osHarmonyOS);read(QStringLiteral("osTizen"),g_osTizen);read(QStringLiteral("osFireOS"),g_osFireOS);read(QStringLiteral("osWearOS"),g_osWearOS);
    read(QStringLiteral("osTvOS"),g_osTvOS);read(QStringLiteral("osWatchOS"),g_osWatchOS);read(QStringLiteral("osWebOS"),g_osWebOS);read(QStringLiteral("osFreeRTOS"),g_osFreeRTOS);read(QStringLiteral("osFreeBSD"),g_osFreeBSD);
    read(QStringLiteral("osIOS"),g_osIOS);read(QStringLiteral("osMacOS"),g_osMacOS);read(QStringLiteral("osWindows"),g_osWindows);read(QStringLiteral("osAndroid"),g_osAndroid);read(QStringLiteral("osLinux"),g_osLinux);
    read(QStringLiteral("optimizeSpeed"),g_optimizeSpeed);
    read(QStringLiteral("blockedUrlCheck"),g_checkBlockedUrls);
    g_trancoSiteLimit=(unsigned)std::max(1,std::min(1000,settings.value(QStringLiteral("Scan/trancoSiteLimit"),1000).toInt()));
    g_showOfflineDevices=settings.value(QStringLiteral("Scan/showOfflineV2"),false).toBool();
    g_useIpMask=settings.value(QStringLiteral("Scan/ipMaskV2"),true).toBool();g_useClassC=settings.value(QStringLiteral("Scan/classCV2"),true).toBool();
    g_newColoring=settings.value(QStringLiteral("Map/newColoringV1"),false).toBool();
    g_showTimedOutMapPages=settings.value(QStringLiteral("Scan/showTimedOutMapPages"),true).toBool();
    g_deviceCounters=DeviceCountersFromJson(settings.value(QStringLiteral("DeviceCounters/definitions")).toByteArray());
    std::lock_guard<std::mutex> lock(g_settingsMutex);g_enabledPorts.clear();for(auto port:kPorts)if(settings.value(QStringLiteral("Services/%1").arg(port),true).toBool())g_enabledPorts.insert(port);
}
struct StoredZipMember { QByteArray name,data;uint32_t crc=0,offset=0; };
void ZipAppend16(QByteArray& out,uint16_t value){out.append((char)(value&0xff));out.append((char)((value>>8)&0xff));}
void ZipAppend32(QByteArray& out,uint32_t value){ZipAppend16(out,(uint16_t)(value&0xffff));ZipAppend16(out,(uint16_t)(value>>16));}
uint32_t ZipCrc32(const QByteArray& data){uint32_t crc=0xffffffffu;for(unsigned char byte:data){crc^=byte;for(int bit=0;bit<8;++bit)crc=(crc&1)?(crc>>1)^0xedb88320u:crc>>1;}return ~crc;}
QByteArray BuildStoredZip(const std::vector<std::pair<QByteArray,QByteArray>>& entries){if(entries.size()>65535)return QByteArray();QByteArray out;std::vector<StoredZipMember> members;members.reserve(entries.size());for(const auto& entry:entries){if(entry.first.size()>65535)return QByteArray();StoredZipMember member;member.name=entry.first;member.data=entry.second;member.crc=ZipCrc32(member.data);member.offset=(uint32_t)out.size();out.append("PK\003\004",4);ZipAppend16(out,20);ZipAppend16(out,0x0800);ZipAppend16(out,0);ZipAppend16(out,0);ZipAppend16(out,0x0021);ZipAppend32(out,member.crc);ZipAppend32(out,(uint32_t)member.data.size());ZipAppend32(out,(uint32_t)member.data.size());ZipAppend16(out,(uint16_t)member.name.size());ZipAppend16(out,0);out.append(member.name);out.append(member.data);members.push_back(std::move(member));}
    uint32_t directoryOffset=(uint32_t)out.size();for(const auto& member:members){out.append("PK\001\002",4);ZipAppend16(out,0x0314);ZipAppend16(out,20);ZipAppend16(out,0x0800);ZipAppend16(out,0);ZipAppend16(out,0);ZipAppend16(out,0x0021);ZipAppend32(out,member.crc);ZipAppend32(out,(uint32_t)member.data.size());ZipAppend32(out,(uint32_t)member.data.size());ZipAppend16(out,(uint16_t)member.name.size());ZipAppend16(out,0);ZipAppend16(out,0);ZipAppend16(out,0);ZipAppend16(out,0);ZipAppend32(out,0);ZipAppend32(out,member.offset);out.append(member.name);}
    uint32_t directorySize=(uint32_t)out.size()-directoryOffset;out.append("PK\005\006",4);ZipAppend16(out,0);ZipAppend16(out,0);ZipAppend16(out,(uint16_t)members.size());ZipAppend16(out,(uint16_t)members.size());ZipAppend32(out,directorySize);ZipAppend32(out,directoryOffset);ZipAppend16(out,0);return out;
}
bool ZipRead16(const QByteArray& data,int position,uint16_t& value){if(position<0||position+2>data.size())return false;value=(uint8_t)data[position]|((uint16_t)(uint8_t)data[position+1]<<8);return true;}
bool ZipRead32(const QByteArray& data,int position,uint32_t& value){uint16_t low=0,high=0;if(!ZipRead16(data,position,low)||!ZipRead16(data,position+2,high))return false;value=(uint32_t)low|((uint32_t)high<<16);return true;}
bool ExtractStoredZip(const QByteArray& archive,std::map<std::string,QByteArray>& files){int end=archive.lastIndexOf(QByteArray("PK\005\006",4));if(end<0||end+22>archive.size())return false;uint16_t count=0,commentLength=0;if(!ZipRead16(archive,end+10,count)||!ZipRead16(archive,end+20,commentLength)||end+22+commentLength>archive.size()||count>20000)return false;uint32_t directoryOffset=0;if(!ZipRead32(archive,end+16,directoryOffset)||directoryOffset>(uint32_t)archive.size())return false;int position=(int)directoryOffset;for(uint16_t index=0;index<count;++index){if(position+46>archive.size()||archive.mid(position,4)!=QByteArray("PK\001\002",4))return false;uint16_t flags=0,method=0,nameLength=0,extraLength=0,comment=0;uint32_t crc=0,compressed=0,uncompressed=0,localOffset=0;if(!ZipRead16(archive,position+8,flags)||!ZipRead16(archive,position+10,method)||!ZipRead32(archive,position+16,crc)||!ZipRead32(archive,position+20,compressed)||!ZipRead32(archive,position+24,uncompressed)||!ZipRead16(archive,position+28,nameLength)||!ZipRead16(archive,position+30,extraLength)||!ZipRead16(archive,position+32,comment)||!ZipRead32(archive,position+42,localOffset))return false;if(method!=0||(flags&1)||compressed!=uncompressed)return false;int nameStart=position+46;if(nameStart+nameLength+extraLength+comment>archive.size())return false;QByteArray nameBytes=archive.mid(nameStart,nameLength);std::string name=nameBytes.toStdString();if(name.find("..")!=std::string::npos||(!name.empty()&&(name[0]=='/'||name[0]=='\\')))return false;int local=(int)localOffset;uint16_t localName=0,localExtra=0;if(local<0||local+30>archive.size()||archive.mid(local,4)!=QByteArray("PK\003\004",4)||!ZipRead16(archive,local+26,localName)||!ZipRead16(archive,local+28,localExtra))return false;int dataStart=local+30+localName+localExtra;if(dataStart<0||dataStart>archive.size()||uncompressed>(uint32_t)(archive.size()-dataStart))return false;QByteArray data=archive.mid(dataStart,(int)uncompressed);if(ZipCrc32(data)!=crc)return false;files[name]=std::move(data);position=nameStart+nameLength+extraLength+comment;}return true;}
QByteArray JsonBytes(const QJsonValue& value){if(value.isObject())return QJsonDocument(value.toObject()).toJson(QJsonDocument::Indented);if(value.isArray())return QJsonDocument(value.toArray()).toJson(QJsonDocument::Indented);return QByteArray();}
void SaveScan() {
    if(!g_mainWidget)return;QString path=g_mcpFilePath.empty()?QFileDialog::getSaveFileName(g_mainWidget,QStringLiteral("Save scan"),QStringLiteral("scan.scan"),QStringLiteral("Advanced IP Scanner scan (*.scan)")):Q(g_mcpFilePath);if(path.isEmpty())return;if(!path.endsWith(QStringLiteral(".scan"),Qt::CaseInsensitive))path+=QStringLiteral(".scan");
    QJsonObject manifest;manifest.insert(QStringLiteral("format"),QStringLiteral("AdvancedIPScannerExtended"));manifest.insert(QStringLiteral("version"),2);manifest.insert(QStringLiteral("range"),Q(g_scanRange));manifest.insert(QStringLiteral("savedAt"),QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    QJsonArray devices,pages;QJsonObject router;std::map<std::string,QByteArray> assets;
    auto addImage=[&](const QImage& image)->QString{if(image.isNull())return QString();QByteArray bytes;QBuffer buffer(&bytes);if(!buffer.open(QIODevice::WriteOnly)||!image.save(&buffer,"PNG"))return QString();QByteArray digest=QCryptographicHash::hash(bytes,QCryptographicHash::Sha256).toHex();QString name=QStringLiteral("assets/")+QString::fromLatin1(digest)+QStringLiteral(".png");assets[name.toStdString()]=std::move(bytes);return name;};
    {std::lock_guard<std::mutex> lock(g_dataMutex);for(const auto& device:g_devices){QJsonObject item;item.insert(QStringLiteral("ip"),Q(device.ip));item.insert(QStringLiteral("bluetooth"),device.bluetooth);item.insert(QStringLiteral("name"),Q(device.name));item.insert(QStringLiteral("type"),Q(device.type));item.insert(QStringLiteral("os"),Q(device.os));item.insert(QStringLiteral("mac"),Q(device.mac));item.insert(QStringLiteral("vendor"),Q(device.vendor));item.insert(QStringLiteral("model"),Q(device.model));item.insert(QStringLiteral("user"),Q(device.user));item.insert(QStringLiteral("printerInfo"),Q(device.printerInfo));item.insert(QStringLiteral("ttl"),(int)device.ttl);item.insert(QStringLiteral("online"),device.online);item.insert(QStringLiteral("observed"),device.observed);QJsonArray ports,pageList,shares,files,detailList;for(auto port:device.ports)ports.append((int)port);for(const auto& page:device.pages)pageList.append(Q(page));for(const auto& share:device.shares)shares.append(Q(share));for(const auto& file:device.sharedFiles)files.append(Q(file));for(const auto& detail:device.detailLines)detailList.append(Q(detail));item.insert(QStringLiteral("ports"),ports);item.insert(QStringLiteral("pages"),pageList);item.insert(QStringLiteral("shares"),shares);item.insert(QStringLiteral("sharedFiles"),files);item.insert(QStringLiteral("detailLines"),detailList);devices.append(item);}
         router.insert(QStringLiteral("vendor"),Q(g_routerVendor));router.insert(QStringLiteral("model"),Q(g_routerModel));router.insert(QStringLiteral("responseTime"),Q(g_routerResponseTime));router.insert(QStringLiteral("mac"),Q(g_routerMac));router.insert(QStringLiteral("status"),Q(g_routerCheckStatus));router.insert(QStringLiteral("trancoVersion"),Q(g_routerSiteListVersion));QJsonArray routerPages,routerDetails,routerBlockedPages;for(const auto& page:g_routerPages)routerPages.append(Q(page));for(const auto& detail:g_routerMetadata)routerDetails.append(Q(detail));for(const auto& check:g_routerAccessChecks)routerBlockedPages.append(Q(check));router.insert(QStringLiteral("pages"),routerPages);router.insert(QStringLiteral("metadata"),routerDetails);router.insert(QStringLiteral("blockedPages"),routerBlockedPages);
        for(const auto& entry:g_hostedPageMetadata){QJsonObject page;page.insert(QStringLiteral("key"),Q(entry.first));page.insert(QStringLiteral("title"),Q(entry.second.title));page.insert(QStringLiteral("icon"),addImage(entry.second.icon));page.insert(QStringLiteral("preview"),addImage(entry.second.preview));pages.append(page);}}
    std::vector<std::pair<QByteArray,QByteArray>> entries;entries.emplace_back(QByteArray("manifest.json"),JsonBytes(manifest));entries.emplace_back(QByteArray("devices.json"),JsonBytes(devices));entries.emplace_back(QByteArray("router.json"),JsonBytes(router));entries.emplace_back(QByteArray("pages.json"),JsonBytes(pages));entries.emplace_back(QByteArray("assets/"),QByteArray());for(auto& asset:assets)entries.emplace_back(QByteArray(asset.first.data(),(int)asset.first.size()),asset.second);
    QByteArray archive=BuildStoredZip(entries);QSaveFile file(path);if(archive.isEmpty()||!file.open(QIODevice::WriteOnly)||file.write(archive)!=archive.size()||!file.commit()){QMessageBox::warning(g_mainWidget,QStringLiteral("Save scan"),QStringLiteral("Could not create the .scan archive."));return;}if(g_statusBar)g_statusBar->showMessage(QStringLiteral("Scan saved as a .scan archive."),3500);
}
void LoadScan() {
    if(!g_mainWidget)return;QString path=g_mcpFilePath.empty()?QFileDialog::getOpenFileName(g_mainWidget,QStringLiteral("Load scan"),QString(),QStringLiteral("Advanced IP Scanner scan (*.scan);;Legacy JSON scan (*.json)")):Q(g_mcpFilePath);if(path.isEmpty())return;
    QFile file(path);if(!file.open(QIODevice::ReadOnly)){QMessageBox::warning(g_mainWidget,QStringLiteral("Load scan"),QStringLiteral("Could not open the scan file."));return;}QByteArray bytes=file.readAll();QJsonObject root;std::map<std::wstring,HostedPageMetadata> pageAssets;bool archiveFormat=bytes.startsWith("PK\003\004");
    if(archiveFormat){std::map<std::string,QByteArray> members;if(!ExtractStoredZip(bytes,members)){QMessageBox::warning(g_mainWidget,QStringLiteral("Load scan"),QStringLiteral("This .scan archive is invalid or uses an unsupported compression method."));return;}auto parseMember=[&](const char* name){auto found=members.find(name);if(found==members.end())return QJsonDocument();QJsonParseError error;return QJsonDocument::fromJson(found->second,&error);};QJsonDocument manifestDoc=parseMember("manifest.json"),devicesDoc=parseMember("devices.json"),routerDoc=parseMember("router.json"),pagesDoc=parseMember("pages.json");if(!manifestDoc.isObject()||!devicesDoc.isArray()||!routerDoc.isObject()){QMessageBox::warning(g_mainWidget,QStringLiteral("Load scan"),QStringLiteral("The .scan archive is missing required JSON files."));return;}QJsonObject manifest=manifestDoc.object(),router=routerDoc.object();root.insert(QStringLiteral("range"),manifest.value(QStringLiteral("range")));root.insert(QStringLiteral("devices"),devicesDoc.array());root.insert(QStringLiteral("routerVendor"),router.value(QStringLiteral("vendor")));root.insert(QStringLiteral("routerModel"),router.value(QStringLiteral("model")));root.insert(QStringLiteral("routerResponseTime"),router.value(QStringLiteral("responseTime")));root.insert(QStringLiteral("routerMac"),router.value(QStringLiteral("mac")));root.insert(QStringLiteral("routerStatus"),router.value(QStringLiteral("status")));root.insert(QStringLiteral("routerPages"),router.value(QStringLiteral("pages")));root.insert(QStringLiteral("routerMetadata"),router.value(QStringLiteral("metadata")));root.insert(QStringLiteral("routerAccessChecks"),router.value(QStringLiteral("blockedPages")).isArray()?router.value(QStringLiteral("blockedPages")):router.value(QStringLiteral("accessChecks")));root.insert(QStringLiteral("routerTrancoVersion"),router.value(QStringLiteral("trancoVersion")));
        if(pagesDoc.isArray())for(const auto& value:pagesDoc.array()){if(!value.isObject())continue;QJsonObject item=value.toObject();std::wstring key=item.value(QStringLiteral("key")).toString().toStdWString();if(key.empty())continue;HostedPageMetadata metadata;metadata.title=item.value(QStringLiteral("title")).toString().toStdWString();auto readImage=[&](const QString& name){QImage image;if(name.isEmpty())return image;auto found=members.find(name.toStdString());if(found!=members.end())image.loadFromData(found->second,"PNG");return image;};metadata.icon=readImage(item.value(QStringLiteral("icon")).toString());metadata.preview=readImage(item.value(QStringLiteral("preview")).toString());if(IsLoadingPlaceholderTitle(metadata.title))metadata.preview=QImage();pageAssets[key]=std::move(metadata);}}
    else{QJsonParseError parseError;QJsonDocument document=QJsonDocument::fromJson(bytes,&parseError);if(parseError.error!=QJsonParseError::NoError||!document.isObject()){QMessageBox::warning(g_mainWidget,QStringLiteral("Load scan"),QStringLiteral("This is not a valid scan file."));return;}root=document.object();}
    std::vector<Device> devices;QJsonArray entries=root.value(QStringLiteral("devices")).toArray();if(entries.size()>10000){QMessageBox::warning(g_mainWidget,QStringLiteral("Load scan"),QStringLiteral("The scan file contains too many devices."));return;}
    for(const auto& value:entries){if(!value.isObject())continue;QJsonObject item=value.toObject();Device device;device.bluetooth=item.value(QStringLiteral("bluetooth")).toBool();device.ip=item.value(QStringLiteral("ip")).toString().toStdWString();IN_ADDR address{};if(!device.bluetooth&&InetPtonW(AF_INET,device.ip.c_str(),&address)!=1)continue;device.name=item.value(QStringLiteral("name")).toString().toStdWString();device.type=item.value(QStringLiteral("type")).toString().toStdWString();device.os=item.value(QStringLiteral("os")).toString().toStdWString();device.mac=item.value(QStringLiteral("mac")).toString().toStdWString();device.vendor=item.value(QStringLiteral("vendor")).toString().toStdWString();device.model=item.value(QStringLiteral("model")).toString().toStdWString();device.user=item.value(QStringLiteral("user")).toString().toStdWString();device.printerInfo=item.value(QStringLiteral("printerInfo")).toString().toStdWString();device.ttl=(unsigned char)std::max(0,std::min(255,item.value(QStringLiteral("ttl")).toInt()));device.online=item.value(QStringLiteral("online")).toBool();device.observed=item.value(QStringLiteral("observed")).toBool(device.online);device.detailsScanned=true;device.portsScanned=true;for(const auto& port:item.value(QStringLiteral("ports")).toArray()){int number=port.toInt();if(number>0&&number<=65535)device.ports.push_back((unsigned short)number);}for(const auto& page:item.value(QStringLiteral("pages")).toArray())device.pages.push_back(page.toString().toStdWString());for(const auto& share:item.value(QStringLiteral("shares")).toArray())device.shares.push_back(share.toString().toStdWString());for(const auto& name:item.value(QStringLiteral("sharedFiles")).toArray())device.sharedFiles.push_back(name.toString().toStdWString());for(const auto& detail:item.value(QStringLiteral("detailLines")).toArray())device.detailLines.push_back(detail.toString().toStdWString());if(device.bluetooth){if(device.name.empty()||device.name==(std::wstring(L"Bluetooth device ")+device.mac))device.name=device.mac;device.type=L"Bluetooth device";device.os.clear();device.vendor.clear();device.model.clear();device.user.clear();device.printerInfo.clear();device.ttl=0;device.ports.clear();device.pages.clear();device.shares.clear();device.sharedFiles.clear();device.detailLines.clear();}NormalizePageRecords(device.pages);devices.push_back(std::move(device));}
    std::sort(devices.begin(),devices.end(),[](const Device& a,const Device& b){return IPv4Number(a.ip)<IPv4Number(b.ip);});
    ++g_scanGeneration;{std::lock_guard<std::mutex> lock(g_previewMutex);g_previewQueue.clear();}{std::lock_guard<std::mutex> lock(g_iconQueueMutex);g_iconQueue.clear();}
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_devices=std::move(devices);g_scanRange=root.value(QStringLiteral("range")).toString().toStdWString();g_routerVendor=root.value(QStringLiteral("routerVendor")).toString(QStringLiteral("Unknown vendor")).toStdWString();g_routerModel=root.value(QStringLiteral("routerModel")).toString(QStringLiteral("Unknown model")).toStdWString();g_routerResponseTime=root.value(QStringLiteral("routerResponseTime")).toString(QStringLiteral("Not measured")).toStdWString();g_routerMac=root.value(QStringLiteral("routerMac")).toString().toStdWString();g_routerCheckStatus=root.value(QStringLiteral("routerStatus")).toString(QStringLiteral("Loaded from scan file.")).toStdWString();g_routerSiteListVersion=root.value(QStringLiteral("routerTrancoVersion")).toString(QStringLiteral("Not checked")).toStdWString();g_routerPages.clear();g_routerMetadata.clear();g_routerAccessChecks.clear();g_hostedPageHtml.clear();for(const auto& page:root.value(QStringLiteral("routerPages")).toArray())g_routerPages.push_back(page.toString().toStdWString());for(const auto& detail:root.value(QStringLiteral("routerMetadata")).toArray())g_routerMetadata.push_back(detail.toString().toStdWString());for(const auto& check:root.value(QStringLiteral("routerAccessChecks")).toArray())g_routerAccessChecks.push_back(check.toString().toStdWString());g_hostedPageMetadata=std::move(pageAssets);}
    g_mapPositions.clear();g_mapUserNavigated=false;g_showOfflineDevices=false;SaveAppSetting(QStringLiteral("Scan/showOfflineV2"),false);if(g_showOfflineToggle){QSignalBlocker blocker(g_showOfflineToggle);g_showOfflineToggle->setChecked(false);}if(g_resultsSortProxy)g_resultsSortProxy->invalidateFilter();RefreshTable();RefreshMap();RefreshRouterPage();RefreshPrinterTable();if(g_statusBar)g_statusBar->showMessage(archiveFormat?QStringLiteral("Scan loaded from .scan archive."):QStringLiteral("Legacy JSON scan loaded."),4000);
}
void ClearScanData() {
    if(g_scanning.load()){if(g_statusBar)g_statusBar->showMessage(QStringLiteral("Wait for the active scan to finish before clearing its results."),4000);return;}
    ++g_scanGeneration;{std::lock_guard<std::mutex> lock(g_previewMutex);g_previewQueue.clear();}{std::lock_guard<std::mutex> lock(g_iconQueueMutex);g_iconQueue.clear();}
    {std::lock_guard<std::mutex> lock(g_dataMutex);g_devices.clear();g_hostedPageMetadata.clear();g_hostedPageHtml.clear();g_routerPages.clear();g_routerMetadata.clear();g_routerAccessChecks.clear();g_routerVendor=L"Unknown vendor";g_routerModel.clear();g_routerResponseTime=L"Not measured";g_routerMac.clear();g_routerSiteListVersion=L"Not checked";g_routerCheckStatus=L"Router has not been checked.";g_scanMessage=L"Scan data cleared.";}
    g_mapPositions.clear();g_mapUserNavigated=false;g_scanProgress=0;g_scanTotal=0;g_scanPhase=0;g_routerSiteCheckProgress=0;g_routerSiteCheckTotal=0;g_routerSiteTimeoutCount=0;g_routerSiteBlockedCount=0;g_showOfflineDevices=false;
    if(g_showOfflineToggle){QSignalBlocker blocker(g_showOfflineToggle);g_showOfflineToggle->setChecked(false);}SaveAppSetting(QStringLiteral("Scan/showOfflineV2"),false);
    if(g_resultsSortProxy)g_resultsSortProxy->invalidateFilter();RefreshTable();RefreshMap();RefreshRouterPage();RefreshPrinterTable();UpdateScanProgressUi(false);if(g_statusBar)g_statusBar->showMessage(QStringLiteral("Scan data cleared."),3000);
}
void AddBoolSetting(QVBoxLayout* layout,const QString& label,const QString& key,std::atomic<bool>& target) {
    auto* check=new QCheckBox(label,layout->parentWidget());check->setChecked(target.load());layout->addWidget(check);
    QObject::connect(check,&QCheckBox::toggled,check,[&target,key,check](bool enabled){target=enabled;SaveAppSetting(QStringLiteral("Scan/")+key,enabled);if(&target==&g_showOfflineDevices){if(g_showOfflineToggle&&g_showOfflineToggle!=check){QSignalBlocker blocker(g_showOfflineToggle);g_showOfflineToggle->setChecked(enabled);}if(g_resultsSortProxy)g_resultsSortProxy->invalidateFilter();RefreshTable();RefreshMap();}else if(&target==&g_showTimedOutMapPages)RefreshMap();});
}
QStringList DeviceCounterOperatingSystems() {
    return {QStringLiteral("Unknown / empty"),QStringLiteral("Windows"),QStringLiteral("macOS"),QStringLiteral("iOS"),QStringLiteral("tvOS"),QStringLiteral("watchOS"),QStringLiteral("Android"),QStringLiteral("Linux"),QStringLiteral("ChromeOS"),QStringLiteral("HarmonyOS"),QStringLiteral("Tizen OS"),QStringLiteral("Fire OS"),QStringLiteral("Wear OS"),QStringLiteral("webOS"),QStringLiteral("FreeRTOS"),QStringLiteral("FreeBSD")};
}
QStringList DeviceCounterFields() {
    return {QStringLiteral("Manufacturer"),QStringLiteral("Name"),QStringLiteral("Comments"),QStringLiteral("IP address"),QStringLiteral("Operating system"),QStringLiteral("Device type"),QStringLiteral("Online status"),QStringLiteral("Hosted pages"),QStringLiteral("Hosted page icons"),QStringLiteral("Open services")};
}
bool DeviceCounterTextField(const QString& field) {
    return field==QStringLiteral("Manufacturer")||field==QStringLiteral("Name")||field==QStringLiteral("Comments")||field==QStringLiteral("IP address")||field==QStringLiteral("Device type");
}
bool DeviceCounterNumberField(const QString& field) {
    return field==QStringLiteral("Hosted pages")||field==QStringLiteral("Hosted page icons")||field==QStringLiteral("Open services");
}
QString DeviceCounterRuleSummary(const DeviceCounterRule& rule) {
    if(rule.field==QStringLiteral("Has service")||(rule.field==QStringLiteral("Open services")&&rule.operation==QStringLiteral("contains"))){bool ok=false;unsigned short port=(unsigned short)rule.value.toUShort(&ok);QString value=ok?QStringLiteral("%1 (%2)").arg(Q(ServiceLabel(port))).arg(port):rule.value;return QStringLiteral("Open services contains %1").arg(value);}
    QString operation=rule.operation;if(operation==QStringLiteral("equals"))operation=QStringLiteral("is");else if(operation==QStringLiteral("contains"))operation=QStringLiteral("contains");else if(operation==QStringLiteral("gte"))operation=QStringLiteral("at least");else if(operation==QStringLiteral("lte"))operation=QStringLiteral("at most");
    QString value=rule.value;if(rule.field==QStringLiteral("Operating system")&&value.isEmpty())value=QStringLiteral("Unknown / empty");
    if(DeviceCounterNumberField(rule.field))return QStringLiteral("%1 %2 %3").arg(rule.field,operation,value);
    return QStringLiteral("%1 %2 \"%3\"").arg(rule.field,operation,value);
}
bool EditDeviceCounterRule(QWidget* parent,DeviceCounterRule& rule) {
    if(rule.field==QStringLiteral("Has service")){rule.field=QStringLiteral("Open services");rule.operation=QStringLiteral("contains");}
    QDialog dialog(parent);dialog.setWindowTitle(QStringLiteral("Device counter rule"));dialog.setMinimumWidth(440);auto* root=new QVBoxLayout(&dialog);auto* form=new QFormLayout();root->addLayout(form);
    auto* field=new QComboBox(&dialog);for(const auto& item:DeviceCounterFields())field->addItem(item,item);form->addRow(QStringLiteral("Device field"),field);
    auto* operation=new QComboBox(&dialog);form->addRow(QStringLiteral("Requirement"),operation);
    auto* valueWidget=new QWidget(&dialog);auto* valueLayout=new QHBoxLayout(valueWidget);valueLayout->setContentsMargins(0,0,0,0);auto* textValue=new QLineEdit(valueWidget);auto* choiceValue=new QComboBox(valueWidget);auto* numberValue=new QSpinBox(valueWidget);numberValue->setRange(0,10000);valueLayout->addWidget(textValue);valueLayout->addWidget(choiceValue);valueLayout->addWidget(numberValue);auto* valueLabel=new QLabel(QStringLiteral("Value"),&dialog);form->addRow(valueLabel,valueWidget);
    auto updateValueWidget=[&](){
        QString key=field->currentData().toString(),operationKey=operation->currentData().toString();bool serviceSelection=key==QStringLiteral("Open services")&&operationKey==QStringLiteral("contains");bool text=DeviceCounterTextField(key);bool numeric=DeviceCounterNumberField(key)&&!serviceSelection;bool choice=(!text&&!numeric)||serviceSelection;
        choiceValue->clear();
        if(key==QStringLiteral("Operating system")){choiceValue->addItem(QStringLiteral("Unknown / empty"),QString());for(const auto& os:DeviceCounterOperatingSystems())if(os!=QStringLiteral("Unknown / empty"))choiceValue->addItem(os,os);}
        else if(key==QStringLiteral("Online status")){choiceValue->addItem(QStringLiteral("Online"),QStringLiteral("Online"));choiceValue->addItem(QStringLiteral("Offline"),QStringLiteral("Offline"));}
        else if(serviceSelection){std::set<unsigned short> ports(kPorts.begin(),kPorts.end());for(unsigned short port:ports)choiceValue->addItem(QStringLiteral("%1 (%2)").arg(Q(ServiceLabel(port))).arg(port),QString::number(port));}
        textValue->setVisible(text);numberValue->setVisible(numeric);choiceValue->setVisible(choice);valueLabel->setText(serviceSelection?QStringLiteral("Service"):QStringLiteral("Value"));valueWidget->setVisible(true);
    };
    auto populateValue=[&](){
        QString key=field->currentData().toString();QSignalBlocker blocker(operation);operation->clear();
        if(DeviceCounterNumberField(key)){operation->addItem(QStringLiteral("is exactly"),QStringLiteral("equals"));operation->addItem(QStringLiteral("is at least"),QStringLiteral("gte"));operation->addItem(QStringLiteral("is at most"),QStringLiteral("lte"));if(key==QStringLiteral("Open services"))operation->addItem(QStringLiteral("contains"),QStringLiteral("contains"));}
        else if(DeviceCounterTextField(key)){operation->addItem(QStringLiteral("is"),QStringLiteral("equals"));operation->addItem(QStringLiteral("contains"),QStringLiteral("contains"));}
        else operation->addItem(QStringLiteral("is"),QStringLiteral("equals"));
        updateValueWidget();
    };
    QObject::connect(field,static_cast<void(QComboBox::*)(int)>(&QComboBox::currentIndexChanged),&dialog,[&](){populateValue();});
    QObject::connect(operation,static_cast<void(QComboBox::*)(int)>(&QComboBox::currentIndexChanged),&dialog,[&](){updateValueWidget();});
    if(!rule.field.isEmpty()){int index=field->findData(rule.field);if(index>=0)field->setCurrentIndex(index);}populateValue();
    int operationIndex=operation->findData(rule.operation);if(operationIndex>=0)operation->setCurrentIndex(operationIndex);
    QString currentField=field->currentData().toString(),currentOperation=operation->currentData().toString();bool serviceSelection=currentField==QStringLiteral("Open services")&&currentOperation==QStringLiteral("contains");
    if(DeviceCounterTextField(currentField))textValue->setText(rule.value);else if(DeviceCounterNumberField(currentField)&&!serviceSelection){bool ok=false;int number=rule.value.toInt(&ok);numberValue->setValue(ok?number:0);}else{int index=choiceValue->findData(rule.value);if(index>=0)choiceValue->setCurrentIndex(index);}
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Save|QDialogButtonBox::Cancel,&dialog);root->addWidget(buttons);QObject::connect(buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);if(dialog.exec()!=QDialog::Accepted)return false;
    rule.field=field->currentData().toString();rule.operation=operation->currentData().toString();if(DeviceCounterTextField(rule.field))rule.value=textValue->text().trimmed();else if(DeviceCounterNumberField(rule.field)&&rule.operation!=QStringLiteral("contains"))rule.value=QString::number(numberValue->value());else rule.value=choiceValue->currentData().toString();return true;
}
bool DeviceCounterRuleMatches(const DeviceCounterRule& rule,const Device& device,const QString& comments,int iconCount) {
    const QString& field=rule.field;
    if(DeviceCounterTextField(field)){
        QString actual;if(field==QStringLiteral("Manufacturer"))actual=Q(device.vendor);else if(field==QStringLiteral("Name"))actual=Q(DisplayDeviceName(device));else if(field==QStringLiteral("Comments"))actual=comments;else if(field==QStringLiteral("IP address"))actual=device.bluetooth?QString():Q(device.ip);else if(field==QStringLiteral("Device type"))actual=device.bluetooth?QString():Q(InferDeviceType(device));
        return rule.operation==QStringLiteral("contains")?actual.contains(rule.value,Qt::CaseInsensitive):actual.compare(rule.value,Qt::CaseInsensitive)==0;
    }
    if(field==QStringLiteral("Operating system")){QString actual=device.bluetooth?QString():Q(DetectOperatingSystem(device));return actual.compare(rule.value,Qt::CaseInsensitive)==0;}
    if(field==QStringLiteral("Online status"))return (device.online?QStringLiteral("Online"):QStringLiteral("Offline")).compare(rule.value,Qt::CaseInsensitive)==0;
    if(field==QStringLiteral("Has service")||(field==QStringLiteral("Open services")&&rule.operation==QStringLiteral("contains"))){bool ok=false;unsigned short port=(unsigned short)rule.value.toUShort(&ok);return ok&&std::find(device.ports.begin(),device.ports.end(),port)!=device.ports.end();}
    int actual=field==QStringLiteral("Hosted pages")?(int)device.pages.size():field==QStringLiteral("Hosted page icons")?iconCount:field==QStringLiteral("Open services")?(int)device.ports.size():-1;bool ok=false;int wanted=rule.value.toInt(&ok);if(actual<0||!ok)return false;
    if(rule.operation==QStringLiteral("gte"))return actual>=wanted;if(rule.operation==QStringLiteral("lte"))return actual<=wanted;return actual==wanted;
}
void RebuildDeviceCounterToolbar();
void UpdateDeviceCounterToolbarCounts() {
    if(!g_deviceCounterContainer||g_deviceCounterLabels.size()!=g_deviceCounters.size())return;
    std::vector<Device> devices;std::set<QString> iconKeys;{std::lock_guard<std::mutex> lock(g_dataMutex);devices=g_devices;for(const auto& entry:g_hostedPageMetadata)if(!entry.second.icon.isNull())iconKeys.insert(Q(entry.first));}
    std::map<QString,QString> comments;if(g_servicesProxy)comments=g_servicesProxy->CommentsByIp();
    for(size_t counterIndex=0;counterIndex<g_deviceCounters.size();++counterIndex){const DeviceCounter& counter=g_deviceCounters[counterIndex];bool needsIcons=std::any_of(counter.rules.begin(),counter.rules.end(),[](const DeviceCounterRule& rule){return rule.field==QStringLiteral("Hosted page icons");});int count=0;
        for(const auto& device:devices){int icons=0;if(needsIcons){std::set<QString> seen;for(const auto& page:device.pages){QString key=CanonicalPageKey(page);if(key.isEmpty()||seen.find(key)!=seen.end())continue;seen.insert(key);if(iconKeys.find(key)!=iconKeys.end())++icons;}}
            QString comment;auto commentEntry=comments.find(Q(device.ip));if(commentEntry!=comments.end())comment=commentEntry->second;bool matches=true;for(const auto& rule:counter.rules)if(!DeviceCounterRuleMatches(rule,device,comment,icons)){matches=false;break;}if(matches)++count;
        }
        g_deviceCounterLabels[counterIndex]->setText(QStringLiteral("%1: %2").arg(counter.name).arg(count));g_deviceCounterLabels[counterIndex]->setToolTip(QStringLiteral("Devices matching all %1 rule(s)").arg(counter.rules.size()));
    }
}
void RebuildDeviceCounterToolbar() {
    if(!g_deviceCounterLayout||!g_deviceCounterContainer)return;while(QLayoutItem* item=g_deviceCounterLayout->takeAt(0)){if(QWidget* widget=item->widget())widget->deleteLater();delete item;}g_deviceCounterLabels.clear();
    for(size_t index=0;index<g_deviceCounters.size();++index){if(index){auto* divider=new QFrame(g_deviceCounterContainer);divider->setFrameShape(QFrame::VLine);divider->setFrameShadow(QFrame::Sunken);divider->setFixedSize(7,18);g_deviceCounterLayout->addWidget(divider);}auto* label=new QLabel(g_deviceCounterContainer);label->setObjectName(QStringLiteral("aipsDeviceCounter_%1").arg(index));label->setMinimumWidth(70);g_deviceCounterLayout->addWidget(label);g_deviceCounterLabels.push_back(label);}
    g_deviceCounterContainer->setVisible(!g_deviceCounters.empty());UpdateDeviceCounterToolbarCounts();
}
void ShowDeviceCounters() {
    if(!g_mainWidget)return;std::vector<DeviceCounter> working=g_deviceCounters;QDialog dialog(g_mainWidget);dialog.setWindowTitle(QStringLiteral("Device counters"));dialog.resize(820,520);auto* dialogLayout=new QVBoxLayout(&dialog);auto* root=new QHBoxLayout();dialogLayout->addLayout(root,1);
    auto* left=new QWidget(&dialog);left->setMinimumWidth(210);auto* leftLayout=new QVBoxLayout(left);leftLayout->addWidget(new QLabel(QStringLiteral("Counters"),left));auto* counterList=new QListWidget(left);counterList->setObjectName(QStringLiteral("aipsDeviceCounterList"));leftLayout->addWidget(counterList,1);auto* newCounterButton=new QPushButton(QStringLiteral("New counter"),left);auto* removeCounterButton=new QPushButton(QStringLiteral("Remove counter"),left);leftLayout->addWidget(newCounterButton);leftLayout->addWidget(removeCounterButton);root->addWidget(left);
    auto* right=new QWidget(&dialog);auto* rightLayout=new QVBoxLayout(right);auto* nameForm=new QFormLayout();auto* nameEdit=new QLineEdit(right);nameEdit->setObjectName(QStringLiteral("aipsDeviceCounterName"));nameForm->addRow(QStringLiteral("Counter name"),nameEdit);rightLayout->addLayout(nameForm);auto* ruleHint=new QLabel(QStringLiteral("All rules must match. A counter with no rules counts every device."),right);rightLayout->addWidget(ruleHint);auto* ruleTable=new QTableWidget(0,2,right);ruleTable->setObjectName(QStringLiteral("aipsDeviceCounterRules"));ruleTable->setHorizontalHeaderLabels(QStringList()<<QStringLiteral("Field")<<QStringLiteral("Requirement"));ruleTable->setSelectionBehavior(QAbstractItemView::SelectRows);ruleTable->setSelectionMode(QAbstractItemView::SingleSelection);ruleTable->setEditTriggers(QAbstractItemView::NoEditTriggers);ruleTable->horizontalHeader()->setStretchLastSection(true);rightLayout->addWidget(ruleTable,1);auto* ruleButtons=new QHBoxLayout();auto* addRuleButton=new QPushButton(QStringLiteral("Add rule"),right);auto* editRuleButton=new QPushButton(QStringLiteral("Edit rule"),right);auto* removeRuleButton=new QPushButton(QStringLiteral("Remove rule"),right);ruleButtons->addWidget(addRuleButton);ruleButtons->addWidget(editRuleButton);ruleButtons->addWidget(removeRuleButton);ruleButtons->addStretch(1);rightLayout->addLayout(ruleButtons);root->addWidget(right,1);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Save|QDialogButtonBox::Cancel,&dialog);dialogLayout->addWidget(buttons);
    int current=-1;auto storeCurrentName=[&](){if(current>=0&&current<(int)working.size())working[(size_t)current].name=nameEdit->text().trimmed();};
    auto refreshRules=[&](){ruleTable->setRowCount(0);if(current<0||current>=(int)working.size())return;const auto& rules=working[(size_t)current].rules;ruleTable->setRowCount((int)rules.size());for(size_t row=0;row<rules.size();++row){auto* fieldItem=new QTableWidgetItem(rules[row].field);auto* conditionItem=new QTableWidgetItem(DeviceCounterRuleSummary(rules[row]));fieldItem->setFlags(fieldItem->flags()&~Qt::ItemIsEditable);conditionItem->setFlags(conditionItem->flags()&~Qt::ItemIsEditable);ruleTable->setItem((int)row,0,fieldItem);ruleTable->setItem((int)row,1,conditionItem);}ruleTable->resizeColumnsToContents();};
    auto loadCounter=[&](int index){current=index;bool valid=current>=0&&current<(int)working.size();nameEdit->setEnabled(valid);ruleTable->setEnabled(valid);addRuleButton->setEnabled(valid);editRuleButton->setEnabled(false);removeRuleButton->setEnabled(false);removeCounterButton->setEnabled(valid);nameEdit->setText(valid?working[(size_t)current].name:QString());refreshRules();};
    auto refreshCounterList=[&](int selected){QSignalBlocker blocker(counterList);counterList->clear();for(const auto& counter:working)counterList->addItem(counter.name);if(selected>=0&&selected<counterList->count())counterList->setCurrentRow(selected);else counterList->setCurrentRow(-1);loadCounter(selected>=0&&selected<counterList->count()?selected:-1);};
    QObject::connect(counterList,&QListWidget::currentRowChanged,&dialog,[&](int index){storeCurrentName();loadCounter(index);});
    QObject::connect(newCounterButton,&QPushButton::clicked,&dialog,[&](){storeCurrentName();DeviceCounter counter;counter.name=QStringLiteral("Counter %1").arg(working.size()+1);working.push_back(std::move(counter));refreshCounterList((int)working.size()-1);nameEdit->selectAll();nameEdit->setFocus();});
    QObject::connect(removeCounterButton,&QPushButton::clicked,&dialog,[&](){if(current<0||current>=(int)working.size())return;storeCurrentName();int selected=current;working.erase(working.begin()+current);if(selected>=(int)working.size())selected=(int)working.size()-1;refreshCounterList(selected);});
    auto editRuleAt=[&](int row){if(current<0||current>=(int)working.size()||row<0||row>=(int)working[(size_t)current].rules.size())return;DeviceCounterRule rule=working[(size_t)current].rules[(size_t)row];if(EditDeviceCounterRule(&dialog,rule)){working[(size_t)current].rules[(size_t)row]=std::move(rule);refreshRules();ruleTable->selectRow(row);}};
    QObject::connect(addRuleButton,&QPushButton::clicked,&dialog,[&](){if(current<0||current>=(int)working.size())return;DeviceCounterRule rule;if(EditDeviceCounterRule(&dialog,rule)){working[(size_t)current].rules.push_back(std::move(rule));refreshRules();ruleTable->selectRow(ruleTable->rowCount()-1);}});
    QObject::connect(editRuleButton,&QPushButton::clicked,&dialog,[&](){editRuleAt(ruleTable->currentRow());});QObject::connect(ruleTable,&QTableWidget::cellDoubleClicked,&dialog,[&](int row,int){editRuleAt(row);});
    QObject::connect(removeRuleButton,&QPushButton::clicked,&dialog,[&](){if(current<0||current>=(int)working.size())return;int row=ruleTable->currentRow();if(row<0||row>=(int)working[(size_t)current].rules.size())return;working[(size_t)current].rules.erase(working[(size_t)current].rules.begin()+row);refreshRules();});
    QObject::connect(ruleTable,&QTableWidget::itemSelectionChanged,&dialog,[&](){bool selected=ruleTable->currentRow()>=0;editRuleButton->setEnabled(current>=0&&selected);removeRuleButton->setEnabled(current>=0&&selected);});
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);QObject::connect(buttons,&QDialogButtonBox::accepted,&dialog,[&](){storeCurrentName();for(size_t i=0;i<working.size();++i){working[i].name=working[i].name.trimmed();if(working[i].name.isEmpty()){QMessageBox::information(&dialog,QStringLiteral("Device counters"),QStringLiteral("Give each counter a name before saving."));return;}for(size_t j=0;j<i;++j)if(working[i].name.compare(working[j].name,Qt::CaseInsensitive)==0){QMessageBox::information(&dialog,QStringLiteral("Device counters"),QStringLiteral("Counter names must be unique."));return;}}g_deviceCounters=working;SaveAppSetting(QStringLiteral("DeviceCounters/definitions"),QJsonDocument(DeviceCountersToJson(g_deviceCounters)).toJson(QJsonDocument::Compact));RebuildDeviceCounterToolbar();dialog.accept();});
    refreshCounterList(working.empty()?-1:0);dialog.exec();
}
void ShowScanSettings() {
    if(!g_mainWidget)return;QDialog dialog(g_mainWidget);dialog.setWindowTitle(QStringLiteral("Scan settings"));dialog.resize(720,650);auto* root=new QVBoxLayout(&dialog);auto* scroll=new QScrollArea(&dialog);scroll->setWidgetResizable(true);auto* content=new QWidget(scroll);auto* contentLayout=new QVBoxLayout(content);scroll->setWidget(content);root->addWidget(scroll,1);
    auto addGroup=[&](const QString& title){auto* group=new QGroupBox(title,content);auto* layout=new QVBoxLayout(group);contentLayout->addWidget(group);return layout;};
    AddBoolSetting(contentLayout,QStringLiteral("Show offline addresses in results"),QStringLiteral("showOfflineV2"),g_showOfflineDevices);
    auto* discovery=addGroup(QStringLiteral("Discovery methods"));AddBoolSetting(discovery,QStringLiteral("Advanced IP Scanner original discovery engine"),QStringLiteral("originalEngine"),g_useOriginalEngine);AddBoolSetting(discovery,QStringLiteral("ICMP echo discovery"),QStringLiteral("icmp"),g_icmpDiscovery);AddBoolSetting(discovery,QStringLiteral("TCP presence checks"),QStringLiteral("tcpPresence"),g_tcpPresenceDiscovery);AddBoolSetting(discovery,QStringLiteral("UDP name and time-service checks"),QStringLiteral("udpDiscovery"),g_udpDiscovery);AddBoolSetting(discovery,QStringLiteral("Neighbor table discovery (ARP)"),QStringLiteral("arpDiscovery"),g_arpDiscovery);AddBoolSetting(discovery,QStringLiteral("UPnP / SSDP discovery"),QStringLiteral("upnp"),g_upnpDiscovery);AddBoolSetting(discovery,QStringLiteral("mDNS discovery"),QStringLiteral("mdns"),g_mdnsDiscovery);AddBoolSetting(discovery,QStringLiteral("Windows device discovery (WSD)"),QStringLiteral("wsd"),g_wsdDiscovery);AddBoolSetting(discovery,QStringLiteral("Bluetooth scanning"),QStringLiteral("bluetoothScan"),g_bluetoothScan);
    auto* vendorDiscovery=addGroup(QStringLiteral("Device-specific methods"));AddBoolSetting(vendorDiscovery,QStringLiteral("Lenovo"),QStringLiteral("lenovoDiscovery"),g_lenovoDiscovery);AddBoolSetting(vendorDiscovery,QStringLiteral("Smartboards"),QStringLiteral("smartboardDiscovery"),g_smartboardDiscovery);
    auto* identity=addGroup(QStringLiteral("Device names and details"));AddBoolSetting(identity,QStringLiteral("Resolve device names"),QStringLiteral("hostname"),g_hostnameDiscovery);AddBoolSetting(identity,QStringLiteral("DNS reverse lookup"),QStringLiteral("dnsNames"),g_nameDns);AddBoolSetting(identity,QStringLiteral("NetBIOS name lookup"),QStringLiteral("netbiosNames"),g_nameNetbios);AddBoolSetting(identity,QStringLiteral("LLMNR name lookup"),QStringLiteral("llmnrNames"),g_nameLlmnr);AddBoolSetting(identity,QStringLiteral("mDNS name lookup"),QStringLiteral("mdnsNames"),g_nameMdns);AddBoolSetting(identity,QStringLiteral("SNMP system name lookup"),QStringLiteral("snmpNames"),g_nameSnmp);AddBoolSetting(identity,QStringLiteral("SMB computer name lookup"),QStringLiteral("smbNames"),g_nameSmb);AddBoolSetting(identity,QStringLiteral("Service banner name lookup"),QStringLiteral("bannerNames"),g_nameBanners);
    auto* operatingSystems=addGroup(QStringLiteral("Operating system detection"));AddBoolSetting(operatingSystems,QStringLiteral("Windows"),QStringLiteral("osWindows"),g_osWindows);AddBoolSetting(operatingSystems,QStringLiteral("macOS"),QStringLiteral("osMacOS"),g_osMacOS);AddBoolSetting(operatingSystems,QStringLiteral("iOS"),QStringLiteral("osIOS"),g_osIOS);AddBoolSetting(operatingSystems,QStringLiteral("tvOS"),QStringLiteral("osTvOS"),g_osTvOS);AddBoolSetting(operatingSystems,QStringLiteral("watchOS"),QStringLiteral("osWatchOS"),g_osWatchOS);AddBoolSetting(operatingSystems,QStringLiteral("Android"),QStringLiteral("osAndroid"),g_osAndroid);AddBoolSetting(operatingSystems,QStringLiteral("Linux"),QStringLiteral("osLinux"),g_osLinux);AddBoolSetting(operatingSystems,QStringLiteral("ChromeOS"),QStringLiteral("osChromeOS"),g_osChromeOS);AddBoolSetting(operatingSystems,QStringLiteral("HarmonyOS"),QStringLiteral("osHarmonyOS"),g_osHarmonyOS);AddBoolSetting(operatingSystems,QStringLiteral("Tizen OS"),QStringLiteral("osTizen"),g_osTizen);AddBoolSetting(operatingSystems,QStringLiteral("Fire OS"),QStringLiteral("osFireOS"),g_osFireOS);AddBoolSetting(operatingSystems,QStringLiteral("Wear OS"),QStringLiteral("osWearOS"),g_osWearOS);AddBoolSetting(operatingSystems,QStringLiteral("webOS"),QStringLiteral("osWebOS"),g_osWebOS);AddBoolSetting(operatingSystems,QStringLiteral("FreeRTOS"),QStringLiteral("osFreeRTOS"),g_osFreeRTOS);AddBoolSetting(operatingSystems,QStringLiteral("FreeBSD"),QStringLiteral("osFreeBSD"),g_osFreeBSD);
    auto* detail=addGroup(QStringLiteral("Additional scans"));AddBoolSetting(detail,QStringLiteral("Optimize Speed (skip offline device details)"),QStringLiteral("optimizeSpeed"),g_optimizeSpeed);AddBoolSetting(detail,QStringLiteral("Hosted pages"),QStringLiteral("hostedPages"),g_hostedPageScan);AddBoolSetting(detail,QStringLiteral("Shared folders and sample files"),QStringLiteral("sharedFolders"),g_sharedFolderScan);AddBoolSetting(detail,QStringLiteral("Printer metadata"),QStringLiteral("printerMetadata"),g_printerMetadataScan);AddBoolSetting(detail,QStringLiteral("Router metadata and hosted pages"),QStringLiteral("routerMetadata"),g_routerMetadataScan);AddBoolSetting(detail,QStringLiteral("Capture page icons and previews"),QStringLiteral("pagePreviews"),g_pagePreviewCapture);AddBoolSetting(detail,QStringLiteral("Check blocked URLs using the latest Tranco ranking"),QStringLiteral("blockedUrlCheck"),g_checkBlockedUrls);
    auto* mapSettings=addGroup(QStringLiteral("Network map"));AddBoolSetting(mapSettings,QStringLiteral("Show timed-out hosted pages"),QStringLiteral("showTimedOutMapPages"),g_showTimedOutMapPages);
    auto* trancoLimitRow=new QHBoxLayout();auto* trancoLimitLabel=new QLabel(QStringLiteral("Tranco sites to check per scan"),content);auto* trancoLimit=new QSpinBox(content);trancoLimit->setObjectName(QStringLiteral("aipsTrancoSiteLimit"));trancoLimit->setRange(1,1000);trancoLimit->setValue((int)g_trancoSiteLimit.load());trancoLimit->setSuffix(QStringLiteral(" sites"));trancoLimitRow->addWidget(trancoLimitLabel);trancoLimitRow->addStretch(1);trancoLimitRow->addWidget(trancoLimit);detail->addLayout(trancoLimitRow);QObject::connect(trancoLimit,static_cast<void(QSpinBox::*)(int)>(&QSpinBox::valueChanged),trancoLimit,[](int value){g_trancoSiteLimit=(unsigned)std::max(1,std::min(1000,value));SaveAppSetting(QStringLiteral("Scan/trancoSiteLimit"),(int)g_trancoSiteLimit.load());});
    auto* serviceGroup=new QGroupBox(QStringLiteral("TCP services (%1 ports)").arg(kPorts.size()),content);auto* serviceGrid=new QGridLayout(serviceGroup);contentLayout->addWidget(serviceGroup);
    QSettings saved(QStringLiteral("Advanced IP Scanner"),QStringLiteral("Advanced IP Scanner Extended"));for(size_t i=0;i<kPorts.size();++i){unsigned short port=kPorts[i];auto* check=new QCheckBox(QStringLiteral("%1 — %2").arg(port).arg(Q(ServiceLabel(port))),serviceGroup);check->setChecked(saved.value(QStringLiteral("Services/%1").arg(port),true).toBool());serviceGrid->addWidget(check,(int)(i/2),(int)(i%2));QObject::connect(check,&QCheckBox::toggled,check,[port](bool enabled){std::lock_guard<std::mutex> lock(g_settingsMutex);if(enabled)g_enabledPorts.insert(port);else g_enabledPorts.erase(port);SaveAppSetting(QStringLiteral("Services/%1").arg(port),enabled);});}
    contentLayout->addStretch(1);auto* buttons=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);QObject::connect(buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);root->addWidget(buttons);dialog.exec();
}

void InstallQtTabs() {
    if(g_mainWidget)return;
    QApplication* app=qobject_cast<QApplication*>(QCoreApplication::instance());if(!app)return;
    const auto windows=QApplication::topLevelWidgets();
    for(QWidget* widget:windows){
        auto* main=qobject_cast<QMainWindow*>(widget);if(!main)continue;
        const QString currentTitle=main->windowTitle();
        if(currentTitle!=QString::fromWCharArray(kMainTitle)&&currentTitle!=QString::fromWCharArray(kExtendedTitle))continue;
        const auto tabs=main->findChildren<QTabWidget*>();
        for(QTabWidget* candidate:tabs){
            if(candidate->count()<1)continue;
            int resultsIndex=-1;for(int i=0;i<candidate->count();++i)if(candidate->tabText(i).compare(QStringLiteral("Results"),Qt::CaseInsensitive)==0){resultsIndex=i;break;}
            if(resultsIndex>=0){g_mainWidget=main;g_mainTabs=candidate;g_resultsPage=candidate->widget(resultsIndex);
                for(int i=candidate->count()-1;i>=0;--i)if(candidate->tabText(i).compare(QStringLiteral("Favorites"),Qt::CaseInsensitive)==0)candidate->removeTab(i);
                g_resultsTabIndex=candidate->indexOf(g_resultsPage);break;}
        }
        if(g_mainTabs)break;
    }
    if(!g_mainTabs)return;
    g_mainWidget->setWindowTitle(QString::fromWCharArray(kExtendedTitle));
    LoadScanPreferences();
    if(auto* bar=g_mainWidget->menuBar()){
        bar->clear();QMenu* file=bar->addMenu(QStringLiteral("File"));file->addAction(QStringLiteral("Save scan"),g_mainWidget,[](){SaveScan();});file->addAction(QStringLiteral("Load scan"),g_mainWidget,[](){LoadScan();});
        QAction* settings=bar->addAction(QStringLiteral("Settings"));QObject::connect(settings,&QAction::triggered,g_mainWidget,[](){ShowScanSettings();});
        QAction* deviceCounters=bar->addAction(QStringLiteral("Device counter"));deviceCounters->setObjectName(QStringLiteral("aipsDeviceCounterMenu"));QObject::connect(deviceCounters,&QAction::triggered,g_mainWidget,[](){ShowDeviceCounters();});
    }
    if(g_resultsPage){
        const auto views=g_resultsPage->findChildren<QAbstractItemView*>(QString(),Qt::FindChildrenRecursively);
        qint64 bestScore=-1;for(auto* view:views){if(!view->model())continue;qint64 score=(qint64)view->width()*view->height();if(view->isVisibleTo(g_resultsPage))score+=1000000000LL;if(qobject_cast<QTableView*>(view))score+=10000000LL;if(view->model()->columnCount()>1)score+=1000000LL;if(score>bestScore){bestScore=score;g_resultsView=view;}}
        if(g_resultsView){g_resultsViewClass=QString::fromLatin1(g_resultsView->metaObject()->className()).toStdWString();g_resultsViewName=g_resultsView->objectName().toStdWString();}
    }
    FindNetwork(g_network);
    int rangeScore=-1;for(auto* edit:g_mainWidget->findChildren<QLineEdit*>()){
        std::wstring value=edit->text().trimmed().toStdWString();QString objectName=edit->objectName().toLower();QRegularExpression ipExpression(QStringLiteral("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"));int addresses=0;auto matches=ipExpression.globalMatch(edit->text());while(matches.hasNext()){matches.next();++addresses;}
        bool rangeField=objectName.contains(QStringLiteral("range"))||addresses>=2||(addresses==1&&edit->text().contains(QLatin1Char('-')));if(!rangeField)continue;
        int score=addresses>=2?150:addresses==1?100:10;if(objectName.contains(QStringLiteral("range")))score+=200;if(objectName.contains(QStringLiteral("scan")))score+=40;if(edit->isVisible())score+=5;
        if(score>rangeScore){rangeScore=score;g_rangeEdit=edit;g_originalRangeControlText=value;g_originalRangeControlName=edit->objectName().toStdWString();}
    }
    int scanScore=-1;for(auto* button:g_mainWidget->findChildren<QAbstractButton*>()){
        QString caption=button->text().simplified().toLower(),objectName=button->objectName().toLower();int score=-1;
        if(caption==QStringLiteral("ip")||caption.contains(QStringLiteral("my ip"))||objectName==QStringLiteral("ip")||objectName.contains(QStringLiteral("myip")))g_ipMaskButton=button;
        if(caption==QStringLiteral("c")||(caption.contains(QStringLiteral("class"))&&caption.contains(QStringLiteral("network")))||objectName==QStringLiteral("c")||objectName.contains(QStringLiteral("classc")))g_cMaskButton=button;
        QString pauseIdentity=caption+QStringLiteral(" ")+objectName+QStringLiteral(" ")+button->toolTip().toLower()+QStringLiteral(" ")+button->accessibleName().toLower();if(pauseIdentity.contains(QStringLiteral("pause")))g_originalPauseButton=button;
        if(caption==QStringLiteral("scan"))score=100;else if(caption.startsWith(QStringLiteral("scan")))score=70;else if(caption.contains(QStringLiteral("scan")))score=45;
        if(objectName.contains(QStringLiteral("scan")))score=std::max(score,40);
        if(score<0)continue;if(button->isVisible())score+=5;if(score>scanScore){scanScore=score;g_originalScanButton=button;g_originalScanButtonText=button->text().toStdWString();g_originalScanButtonName=button->objectName().toStdWString();}
    }
    if(!g_originalPauseButton&&g_originalScanButton){for(auto* toolbar:g_mainWidget->findChildren<QToolBar*>()){bool afterScan=false;for(auto* action:toolbar->actions()){QWidget* widget=toolbar->widgetForAction(action);if(widget==g_originalScanButton){afterScan=true;continue;}if(afterScan){if(auto* button=qobject_cast<QAbstractButton*>(widget)){g_originalPauseButton=button;break;}}}if(g_originalPauseButton)break;}}
    if(g_rangeEdit){QWidget* rangeControl=g_rangeEdit;for(QWidget* parent=g_rangeEdit->parentWidget();parent&&parent!=g_mainWidget;parent=parent->parentWidget()){if(qobject_cast<QComboBox*>(parent)){rangeControl=parent;break;}if(parent->metaObject()->className()&&QString::fromLatin1(parent->metaObject()->className()).contains(QStringLiteral("ComboBox"),Qt::CaseInsensitive)){rangeControl=parent;break;}}rangeControl->hide();g_rangeEdit->hide();g_originalRangeControlText.clear();}
    QAbstractButton* originalIpButton=g_ipMaskButton;QAbstractButton* originalCButton=g_cMaskButton;
    if(originalIpButton)originalIpButton->hide();if(originalCButton)originalCButton->hide();
    for(auto* toolbar:g_mainWidget->findChildren<QToolBar*>())for(auto* action:toolbar->actions()){QWidget* widget=toolbar->widgetForAction(action);if((originalIpButton&&widget==originalIpButton)||(originalCButton&&widget==originalCButton)){action->setVisible(false);if(widget)widget->hide();}}
    g_ipMaskButton=nullptr;g_cMaskButton=nullptr;
    const QList<QToolBar*> originalToolbars=g_mainWidget->findChildren<QToolBar*>();
    auto* optionsToolbar=new QToolBar(QStringLiteral("Scanner options"),g_mainWidget);g_optionsToolbar=optionsToolbar;optionsToolbar->setObjectName(QStringLiteral("aipsOptionsToolbar"));optionsToolbar->setMovable(false);optionsToolbar->setFloatable(false);g_mainWidget->addToolBar(Qt::TopToolBarArea,optionsToolbar);
    auto moveToOptionsToolbar=[&](QWidget* widget){if(!widget)return;for(auto* toolbar:g_mainWidget->findChildren<QToolBar*>())if(toolbar!=optionsToolbar){for(auto* action:toolbar->actions())if(toolbar->widgetForAction(action)==widget){toolbar->removeAction(action);widget->setParent(g_mainWidget);break;}}widget->setVisible(true);optionsToolbar->addWidget(widget);};
    auto* ipButton=new QToolButton(optionsToolbar);ipButton->setText(QStringLiteral("IP"));ipButton->setObjectName(QStringLiteral("aipsIpMask"));ipButton->setCheckable(true);ipButton->setChecked(g_useIpMask.load());ipButton->setToolTip(QStringLiteral("Include the active adapter's IP subnet."));g_ipMaskButton=ipButton;optionsToolbar->addWidget(ipButton);
    auto* cButton=new QToolButton(optionsToolbar);cButton->setText(QStringLiteral("C"));cButton->setObjectName(QStringLiteral("aipsClassCMask"));cButton->setCheckable(true);cButton->setChecked(g_useClassC.load());cButton->setToolTip(QStringLiteral("Include the local Class C subnet."));g_cMaskButton=cButton;optionsToolbar->addWidget(cButton);
    if(!g_originalScanButton){auto* fallback=new QToolButton(optionsToolbar);fallback->setText(QStringLiteral("Scan"));fallback->setObjectName(QStringLiteral("aipsScanButtonFallback"));fallback->setMinimumWidth(84);g_originalScanButton=fallback;g_originalScanButtonText=L"Scan";g_originalScanButtonName=L"aipsScanButtonFallback";}moveToOptionsToolbar(g_originalScanButton);g_globalScanButton=g_originalScanButton;
    if(g_originalPauseButton){g_pauseButton=g_originalPauseButton;moveToOptionsToolbar(g_pauseButton);}else{auto* pause=new QToolButton(optionsToolbar);pause->setText(QStringLiteral("Pause"));pause->setObjectName(QStringLiteral("aipsPauseScan"));pause->setEnabled(false);optionsToolbar->addWidget(pause);g_pauseButton=pause;QObject::connect(pause,&QAbstractButton::clicked,pause,[](){ToggleScanPause();});}
    g_showOfflineToggle=new QCheckBox(QStringLiteral("Show offline devices"),optionsToolbar);g_showOfflineToggle->setObjectName(QStringLiteral("aipsShowOffline"));g_showOfflineToggle->setChecked(g_showOfflineDevices.load());optionsToolbar->addWidget(g_showOfflineToggle);
    auto* invisibleWindowsSeparator=new QFrame(optionsToolbar);invisibleWindowsSeparator->setObjectName(QStringLiteral("aipsInvisibleWindowsSeparator"));invisibleWindowsSeparator->setFrameShape(QFrame::VLine);invisibleWindowsSeparator->setFrameShadow(QFrame::Sunken);invisibleWindowsSeparator->setFixedSize(9,18);optionsToolbar->addWidget(invisibleWindowsSeparator);
    g_invisibleWindowsLabel=new QLabel(QStringLiteral("Invisible Windows Open: 0"),optionsToolbar);g_invisibleWindowsLabel->setObjectName(QStringLiteral("aipsInvisibleWindows"));optionsToolbar->addWidget(g_invisibleWindowsLabel);
    for(QToolBar* oldBar:originalToolbars){if(!oldBar||oldBar==optionsToolbar)continue;bool hasSearch=false;QLineEdit* searchEdit=nullptr;for(auto* edit:oldBar->findChildren<QLineEdit*>()){if(edit==g_rangeEdit)continue;QString identity=edit->objectName()+QStringLiteral(" ")+edit->placeholderText()+QStringLiteral(" ")+edit->toolTip();if(identity.contains(QStringLiteral("search"),Qt::CaseInsensitive)||!searchEdit){hasSearch=true;searchEdit=edit;if(identity.contains(QStringLiteral("search"),Qt::CaseInsensitive))break;}}
        const auto actions=oldBar->actions();for(QAction* action:actions){QWidget* widget=oldBar->widgetForAction(action);bool ownsSearch=hasSearch&&widget&&searchEdit&&(widget==searchEdit||widget->isAncestorOf(searchEdit));if(ownsSearch)continue;oldBar->removeAction(action);if(widget)widget->deleteLater();action->deleteLater();}
        if(!hasSearch){g_mainWidget->removeToolBar(oldBar);oldBar->deleteLater();}else oldBar->show();}
    if(g_originalPauseButton){g_originalPauseButton->setEnabled(false);auto* filter=new PauseButtonFilter(g_mainWidget);g_originalPauseButton->installEventFilter(filter);}
    if(g_originalScanButton){auto* filter=new ScanButtonFilter(g_mainWidget);g_originalScanButton->installEventFilter(filter);}
    QWidget* toolbarSpacer=new QWidget(optionsToolbar);toolbarSpacer->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Preferred);optionsToolbar->addWidget(toolbarSpacer);
    g_deviceCounterContainer=new QWidget(optionsToolbar);g_deviceCounterContainer->setObjectName(QStringLiteral("aipsDeviceCounterContainer"));g_deviceCounterLayout=new QHBoxLayout(g_deviceCounterContainer);g_deviceCounterLayout->setContentsMargins(2,0,2,0);g_deviceCounterLayout->setSpacing(4);optionsToolbar->addWidget(g_deviceCounterContainer);RebuildDeviceCounterToolbar();
    g_clearScanButton=new QPushButton(QStringLiteral("Clear"),optionsToolbar);g_clearScanButton->setObjectName(QStringLiteral("aipsClearScan"));optionsToolbar->addWidget(g_clearScanButton);QObject::connect(g_clearScanButton,&QPushButton::clicked,g_clearScanButton,[](){ClearScanData();});
    auto* deviceCounterTimer=new QTimer(g_mainWidget);deviceCounterTimer->setInterval(1000);QObject::connect(deviceCounterTimer,&QTimer::timeout,g_mainWidget,[](){UpdateDeviceCounterToolbarCounts();});deviceCounterTimer->start();
    g_statusBar=g_mainWidget->findChild<QStatusBar*>();if(!g_statusBar){g_statusBar=g_mainWidget->statusBar();g_createdStatusBar=true;g_statusBar->hide();}
    auto* resultsFooterTimer=new QTimer(g_mainWidget);resultsFooterTimer->setInterval(250);QObject::connect(resultsFooterTimer,&QTimer::timeout,g_mainWidget,[](){if(g_invisibleWindowsLabel)g_invisibleWindowsLabel->setText(QStringLiteral("Invisible Windows Open: %1").arg(g_invisibleWindowCount.load()));if(g_routerSiteProgressLabel&&g_routerSiteProgressBar){const unsigned done=g_routerSiteCheckProgress.load(),total=g_routerSiteCheckTotal.load();const bool running=g_routerSiteCheckRunning.load();std::wstring version;{std::lock_guard<std::mutex> lock(g_dataMutex);version=g_routerSiteListVersion;}if(version==L"Disabled"&&!running&&total==0){g_routerSiteProgressLabel->setText(QStringLiteral("Blocked URL checks disabled in Settings"));g_routerSiteProgressBar->setRange(0,100);g_routerSiteProgressBar->setValue(0);g_routerSiteProgressBar->setFormat(QStringLiteral("Disabled"));}else if(running&&total==0){g_routerSiteProgressLabel->setText(QStringLiteral("Fetching latest Tranco ranking…"));g_routerSiteProgressBar->setRange(0,100);g_routerSiteProgressBar->setValue(0);g_routerSiteProgressBar->setFormat(QStringLiteral("Fetching…"));}else if(total){const unsigned safeDone=std::min(done,total);g_routerSiteProgressLabel->setText(QStringLiteral("Tranco %1 — %2 / %3 websites checked").arg(Q(version)).arg(safeDone).arg(total));g_routerSiteProgressBar->setRange(0,(int)total);g_routerSiteProgressBar->setValue((int)safeDone);g_routerSiteProgressBar->setFormat(QStringLiteral("%p%"));}else{g_routerSiteProgressLabel->setText(version==L"Unavailable"?QStringLiteral("Latest Tranco ranking unavailable"):QStringLiteral("No ranked-site check yet"));g_routerSiteProgressBar->setRange(0,100);g_routerSiteProgressBar->setValue(0);g_routerSiteProgressBar->setFormat(QStringLiteral("%p%"));}}if(g_scanning.load())UpdateScanProgressUi(true);else UpdateResultsFooter();});resultsFooterTimer->start();
    for(auto* oldBar:g_statusBar->findChildren<QProgressBar*>())oldBar->hide();g_statusBar->setSizeGripEnabled(false);g_statusBar->setMinimumHeight(42);
    g_scanProgressWidget=new QWidget(g_statusBar);g_scanProgressWidget->setObjectName(QStringLiteral("aipsScanProgressPanel"));auto* progressLayout=new QVBoxLayout(g_scanProgressWidget);progressLayout->setContentsMargins(2,1,6,1);progressLayout->setSpacing(1);
    g_scanProgressLabel=new QLabel(QStringLiteral("Ready"),g_scanProgressWidget);g_scanProgressLabel->setObjectName(QStringLiteral("aipsScanProgressLabel"));progressLayout->addWidget(g_scanProgressLabel);
    g_scanProgressBar=new QProgressBar(g_scanProgressWidget);g_scanProgressBar->setObjectName(QStringLiteral("aipsScanProgress"));g_scanProgressBar->setTextVisible(true);g_scanProgressBar->setFixedHeight(15);g_scanProgressBar->setRange(0,100);g_scanProgressBar->setValue(0);g_scanProgressBar->setFormat(QStringLiteral("%p%"));progressLayout->addWidget(g_scanProgressBar);
    g_statusBar->addPermanentWidget(g_scanProgressWidget,1);g_scanProgressWidget->setMinimumWidth(420);g_scanProgressWidget->setVisible(false);
    if(g_resultsView&&g_resultsView->model()){
        QAbstractItemModel* originalModel=g_resultsView->model();int originalColumns=originalModel->columnCount();
        g_servicesProxy=new AugmentedResultsModel(g_resultsView);g_servicesProxy->SetSource(originalModel);g_resultsSortProxy=new ResultsSortProxy(g_resultsView);g_resultsSortProxy->setSourceModel(g_servicesProxy);g_resultsSortProxy->setDynamicSortFilter(true);g_resultsView->setModel(g_resultsSortProxy);for(int column=0;column<g_servicesProxy->columnCount();++column)g_resultsView->setItemDelegateForColumn(column,new RouterDividerDelegate(g_resultsView));
        if(auto* table=qobject_cast<QTableView*>(g_resultsView)){table->setColumnWidth(originalColumns,170);table->setColumnWidth(originalColumns+1,260);table->setSortingEnabled(true);table->horizontalHeader()->setSortIndicatorShown(true);int statusColumn=-1;for(int column=0;column<g_servicesProxy->columnCount();++column)if(IsResultsStatusHeader(g_servicesProxy->headerData(column,Qt::Horizontal,Qt::DisplayRole).toString().toUpper())){statusColumn=column;break;}if(statusColumn>=0){table->setItemDelegateForColumn(statusColumn,new StatusDotDelegate(table));table->sortByColumn(statusColumn,Qt::AscendingOrder);}}
        else if(auto* tree=qobject_cast<QTreeView*>(g_resultsView)){tree->setColumnWidth(originalColumns,170);tree->setColumnWidth(originalColumns+1,260);tree->setSortingEnabled(true);int statusColumn=-1;for(int column=0;column<g_servicesProxy->columnCount();++column)if(IsResultsStatusHeader(g_servicesProxy->headerData(column,Qt::Horizontal,Qt::DisplayRole).toString().toUpper())){statusColumn=column;break;}if(statusColumn>=0){tree->setItemDelegateForColumn(statusColumn,new StatusDotDelegate(tree));tree->sortByColumn(statusColumn,Qt::AscendingOrder);}}
        QHeaderView* resultsHeader=nullptr;if(auto* table=qobject_cast<QTableView*>(g_resultsView))resultsHeader=table->horizontalHeader();else if(auto* tree=qobject_cast<QTreeView*>(g_resultsView))resultsHeader=tree->header();
        if(resultsHeader)QObject::connect(resultsHeader,&QHeaderView::sortIndicatorChanged,resultsHeader,[=](int column,Qt::SortOrder order){if(g_resultsSortProxy)g_resultsSortProxy->sort(column,order);});
        int commentsColumn=-1,operatingSystemColumn=-1,externalIconsColumn=-1,servicesColumn=-1;for(int column=0;column<g_servicesProxy->columnCount();++column){QString header=g_servicesProxy->headerData(column,Qt::Horizontal,Qt::DisplayRole).toString().trimmed().toUpper();if(header.contains(QStringLiteral("OPERATING"))||header==QStringLiteral("OS")){operatingSystemColumn=column;g_resultsView->setItemDelegateForColumn(column,new OperatingSystemIconDelegate(g_resultsView));}if(header==QStringLiteral("EXTERNAL ICONS")){externalIconsColumn=column;g_resultsView->setItemDelegateForColumn(column,new ExternalIconsDelegate(g_resultsView));}if(header==QStringLiteral("OPEN SERVICES"))servicesColumn=column;if(header==QStringLiteral("COMMENTS")||header==QStringLiteral("COMMENT"))commentsColumn=column;}
        if(operatingSystemColumn>=0){if(auto* table=qobject_cast<QTableView*>(g_resultsView))table->setColumnWidth(operatingSystemColumn,150);else if(auto* tree=qobject_cast<QTreeView*>(g_resultsView))tree->setColumnWidth(operatingSystemColumn,150);}
        if(externalIconsColumn>=0){if(auto* table=qobject_cast<QTableView*>(g_resultsView))table->setColumnWidth(externalIconsColumn,52);else if(auto* tree=qobject_cast<QTreeView*>(g_resultsView))tree->setColumnWidth(externalIconsColumn,52);}
        if(resultsHeader&&commentsColumn>=0)resultsHeader->moveSection(resultsHeader->visualIndex(commentsColumn),resultsHeader->count()-1);
        g_resultsView->setContextMenuPolicy(Qt::CustomContextMenu);QObject::connect(g_resultsView,&QWidget::customContextMenuRequested,g_resultsView,[=](const QPoint& point){QModelIndex index=g_resultsView->indexAt(point);if(!index.isValid()||index.column()!=externalIconsColumn||!g_resultsSortProxy||!g_servicesProxy)return;QModelIndex source=g_resultsSortProxy->mapToSource(index);QString ip=g_servicesProxy->IpForRow(source.row());if(!ip.isEmpty())ShowExternalIconsMenu(ip,g_resultsView->viewport()->mapToGlobal(point));});
        QObject::connect(g_resultsView,&QAbstractItemView::clicked,g_resultsView,[=](const QModelIndex& index){if(!g_servicesProxy||!g_resultsSortProxy||!index.isValid()||index.column()!=servicesColumn)return;QModelIndex source=g_resultsSortProxy->mapToSource(index);QString ip=g_servicesProxy->IpForRow(source.row());if(ip.isEmpty())return;QRect rect=g_resultsView->visualRect(index);ShowDeviceActions(ip,g_resultsView->viewport()->mapToGlobal(rect.center()));});
        g_resultsProxyRows=(unsigned)g_resultsSortProxy->rowCount();g_resultsProxyColumns=(unsigned)g_resultsSortProxy->columnCount();
    }

    QWidget* mapPage=new QWidget(g_mainTabs);auto* mapLayout=new QVBoxLayout(mapPage);auto* mapHeader=new QHBoxLayout();
    g_statusLabel=new QLabel(QStringLiteral("Run a scan from the shared toolbar to discover devices and their details."),mapPage);g_statusLabel->setObjectName(QStringLiteral("aipsStatus"));g_newColoringToggle=new QCheckBox(QStringLiteral("New Coloring"),mapPage);g_newColoringToggle->setObjectName(QStringLiteral("aipsNewColoring"));g_newColoringToggle->setChecked(g_newColoring.load());auto* rebuildMapButton=new QPushButton(QStringLiteral("Rebuild diagram"),mapPage);rebuildMapButton->setObjectName(QStringLiteral("aipsRebuildMap"));auto* fitMapButton=new QPushButton(QStringLiteral("Fit map"),mapPage);fitMapButton->setObjectName(QStringLiteral("aipsFitMap"));mapHeader->addWidget(g_statusLabel,1);mapHeader->addWidget(g_newColoringToggle);mapHeader->addWidget(rebuildMapButton);mapHeader->addWidget(fitMapButton);mapLayout->addLayout(mapHeader);
    g_mapScene=new QGraphicsScene(mapPage);g_mapView=new ResponsiveMapView(g_mapScene,mapPage);g_mapView->setObjectName(QStringLiteral("aipsMapView"));g_mapView->setRenderHint(QPainter::Antialiasing,true);mapLayout->addWidget(g_mapView,1);
    g_mapTabIndex=g_mainTabs->addTab(mapPage,QStringLiteral("Network map"));
    QObject::connect(fitMapButton,&QPushButton::clicked,[=](){RequestMapFit();});
    QObject::connect(rebuildMapButton,&QPushButton::clicked,[=](){g_mapPositions.clear();g_mapUserNavigated=false;RefreshMap();});
    QObject::connect(g_newColoringToggle,&QCheckBox::toggled,g_newColoringToggle,[](bool enabled){g_newColoring=enabled;SaveAppSetting(QStringLiteral("Map/newColoringV1"),enabled);RefreshMap();});

    QWidget* printerPage=new QWidget(g_mainTabs);auto* printerLayout=new QVBoxLayout(printerPage);auto* printerControls=new QHBoxLayout();auto* printerHint=new QLabel(QStringLiteral("Checks IPP/IPPS, LPR, JetDirect, WSD, AirPrint/Bonjour, SMB and SNMP; printer-reported formats appear in the final column."),printerPage);g_printToPrinterButton=new QPushButton(QStringLiteral("Print document or image…"),printerPage);g_printToPrinterButton->setObjectName(QStringLiteral("aipsPrintToPrinter"));g_openPrinterPageButton=new QPushButton(QStringLiteral("Open printer page"),printerPage);g_openPrinterPageButton->setObjectName(QStringLiteral("aipsOpenPrinterPage"));printerControls->addWidget(printerHint,1);printerControls->addWidget(g_openPrinterPageButton);printerControls->addWidget(g_printToPrinterButton);printerLayout->addLayout(printerControls);
    g_printerTable=new QTableWidget(0,7,printerPage);g_printerTable->setObjectName(QStringLiteral("aipsPrinterTable"));g_printerTable->setHorizontalHeaderLabels(QStringList()<<QStringLiteral("Status")<<QStringLiteral("Name")<<QStringLiteral("IP")<<QStringLiteral("Company")<<QStringLiteral("Operating system")<<QStringLiteral("Detected services")<<QStringLiteral("IPP details / formats"));g_printerTable->setSelectionBehavior(QAbstractItemView::SelectRows);g_printerTable->setSelectionMode(QAbstractItemView::SingleSelection);g_printerTable->setEditTriggers(QAbstractItemView::NoEditTriggers);g_printerTable->horizontalHeader()->setStretchLastSection(true);printerLayout->addWidget(g_printerTable,1);g_printerTabIndex=g_mainTabs->addTab(printerPage,QStringLiteral("Printers"));QObject::connect(g_printToPrinterButton,&QPushButton::clicked,[=](){PrintSelectedPrinterFile();});QObject::connect(g_openPrinterPageButton,&QPushButton::clicked,[=](){OpenSelectedPrinterPage();});QObject::connect(g_printerTable,&QTableWidget::cellDoubleClicked,[=](int,int){OpenSelectedPrinterPage();});

    QWidget* routerPage=new QWidget(g_mainTabs);auto* routerLayout=new QVBoxLayout(routerPage);auto* routerControls=new QHBoxLayout();
    g_routerStatusLabel=new QLabel(QStringLiteral("Router details and hosted pages update as part of each normal scan."),routerPage);
    routerControls->addWidget(g_routerStatusLabel,1);routerLayout->addLayout(routerControls);
    auto* blockedControls=new QHBoxLayout();g_routerBlockedSearch=new QLineEdit(routerPage);g_routerBlockedSearch->setObjectName(QStringLiteral("aipsBlockedPagesSearch"));g_routerBlockedSearch->setPlaceholderText(QStringLiteral("Search blocked pages"));blockedControls->addWidget(g_routerBlockedSearch,1);g_routerSiteProgressLabel=new QLabel(QStringLiteral("No ranked-site check yet"),routerPage);blockedControls->addWidget(g_routerSiteProgressLabel);g_routerSiteProgressBar=new QProgressBar(routerPage);g_routerSiteProgressBar->setObjectName(QStringLiteral("aipsBlockedPagesProgress"));g_routerSiteProgressBar->setRange(0,100);g_routerSiteProgressBar->setValue(0);g_routerSiteProgressBar->setFormat(QStringLiteral("%p%"));g_routerSiteProgressBar->setFixedWidth(190);blockedControls->addWidget(g_routerSiteProgressBar);routerLayout->addLayout(blockedControls);
    QObject::connect(g_routerBlockedSearch,&QLineEdit::textChanged,g_routerBlockedSearch,[](const QString&){RefreshRouterPage();});
    g_routerInfo=new QTextBrowser(routerPage);g_routerInfo->setObjectName(QStringLiteral("aipsRouterInfo"));g_routerInfo->setOpenLinks(false);QObject::connect(g_routerInfo,&QTextBrowser::anchorClicked,g_routerInfo,[](const QUrl& target){OpenMapLink(target.toString());});routerLayout->addWidget(g_routerInfo,1);
    g_routerTabIndex=g_mainTabs->addTab(routerPage,QStringLiteral("Router"));

    g_useIpMask=g_ipMaskButton->isChecked();g_useClassC=g_cMaskButton->isChecked();
    QObject::connect(g_showOfflineToggle,&QCheckBox::toggled,[=](bool show){g_showOfflineDevices=show;SaveAppSetting(QStringLiteral("Scan/showOfflineV2"),show);if(g_resultsSortProxy)g_resultsSortProxy->invalidateFilter();RefreshTable();if(g_mapScene)RefreshMap();});
    QObject::connect(g_ipMaskButton,&QAbstractButton::toggled,[=](bool checked){g_useIpMask=checked;SaveAppSetting(QStringLiteral("Scan/ipMaskV2"),checked);if(g_originalScanButton)g_originalScanButton->setToolTip(SelectedScanRange().empty()?QStringLiteral("Select IP or C before scanning."):QStringLiteral("Scan the selected IP subnet mask."));});
    QObject::connect(g_cMaskButton,&QAbstractButton::toggled,[=](bool checked){g_useClassC=checked;SaveAppSetting(QStringLiteral("Scan/classCV2"),checked);if(g_originalScanButton)g_originalScanButton->setToolTip(SelectedScanRange().empty()?QStringLiteral("Select IP or C before scanning."):QStringLiteral("Scan the selected IP subnet mask."));});
    QObject::connect(g_mainTabs,&QTabWidget::currentChanged,[=](int index){{std::lock_guard<std::mutex> lock(g_dataMutex);g_uiTab=g_mainTabs->tabText(index);}if(index==g_resultsTabIndex)RefreshTable();if(index==g_mapTabIndex&&g_mapView){if(!g_mapViewInitialized){g_mapUserNavigated=false;g_mapView->setTransform(QTransform());g_mapView->horizontalScrollBar()->setValue(0);g_mapView->verticalScrollBar()->setValue(0);}RefreshMap();}if(g_scanning.load())UpdateScanProgressUi(true);else UpdateResultsFooter();});
    RestoreMainWindowGeometry();RefreshTable();RefreshMap();RefreshRouterPage();
    g_extensionReady=true;
    auto* wifiMonitorTimer=new QTimer(g_mainWidget);wifiMonitorTimer->setInterval(1000);
    QObject::connect(wifiMonitorTimer,&QTimer::timeout,g_mainWidget,[](){MonitorNetworkConnection();});
    wifiMonitorTimer->start();MonitorNetworkConnection();
}

void PublishScanStatus(const std::wstring& status) {
    std::lock_guard<std::mutex> lock(g_dataMutex);g_scanMessage=status;
    PostMessageW(g_main,kScanStatusMessage,0,0);
}
void BeginScan(const std::wstring& range) {
    if(g_scanning.load()){RequestScanCancel();return;}
    uint32_t first=0,last=0;if(!ParseScanRange(range,first,last))return;
    bool expected=false;if(!g_scanning.compare_exchange_strong(expected,true))return;
    ++g_scanGeneration;g_cancelRequested=false;{std::lock_guard<std::mutex> lock(g_previewMutex);g_previewQueue.clear();}{std::lock_guard<std::mutex> lock(g_iconQueueMutex);g_iconQueue.clear();}
    g_pauseRequested=false;g_pauseReplay=false;g_connectionAutoPause=false;g_pauseCondition.notify_all();if(g_pauseButton){if(g_pauseButton!=g_originalPauseButton)g_pauseButton->setText(QStringLiteral("Pause"));g_pauseButton->setToolTip(QStringLiteral("Pause the current scan."));g_pauseButton->setChecked(false);g_pauseButton->setEnabled(true);}
    {
        std::lock_guard<std::mutex> lock(g_dataMutex);
        g_devices.clear();g_hostedPageMetadata.clear();g_hostedPageHtml.clear();g_routerPages.clear();g_routerMetadata.clear();g_routerAccessChecks.clear();
        g_routerVendor=L"Unknown vendor";g_routerModel.clear();g_routerResponseTime=L"Not measured";g_routerMac.clear();g_routerSiteListVersion=L"Not checked";g_routerCheckStatus=L"Router has not been checked.";
        g_scanRange=range;g_scanMessage=L"Scanning with Advanced IP Scanner's original engine…";
    }
    g_routerSiteCheckProgress=0;g_routerSiteCheckTotal=0;g_routerSiteTimeoutCount=0;g_routerSiteBlockedCount=0;
    g_mapPositions.clear();g_mapUserNavigated=false;
    g_scanProgress=0;g_scanTotal=(unsigned)(last-first+1);g_scanPhase=1;PublishScanPhase(1,L"Discovering devices across the selected range",0,(unsigned)(last-first+1),first,last);if(g_statusLabel){std::lock_guard<std::mutex> lock(g_dataMutex);g_statusLabel->setText(Q(g_scanMessage));}UpdateScanProgressUi(true);
    if(g_resultsSortProxy)g_resultsSortProxy->invalidateFilter();RefreshTable();if(g_mapScene)RefreshMap();RefreshRouterPage();RefreshPrinterTable();MonitorNetworkConnection();
    std::thread([range](){
        std::wstring error;bool ok=RunOriginalConsoleScan(range,error);
        const bool cancelled=g_cancelRequested.load();
        {std::lock_guard<std::mutex> lock(g_dataMutex);if(cancelled){g_devices.clear();g_hostedPageMetadata.clear();g_hostedPageHtml.clear();g_routerPages.clear();g_routerMetadata.clear();g_routerAccessChecks.clear();g_routerVendor=L"Unknown vendor";g_routerModel.clear();g_routerResponseTime=L"Not measured";g_routerMac.clear();g_routerSiteListVersion=L"Not checked";g_routerCheckStatus=L"Scan cancelled.";g_scanMessage=L"Scan cancelled. Partial results cleared.";}else g_scanMessage=ok?(error.empty()?L"Scan finished.":L"Scan finished with some incomplete batches: "+error):error;}
        if(cancelled){g_mapPositions.clear();g_mapUserNavigated=false;g_routerSiteCheckProgress=0;g_routerSiteCheckTotal=0;g_routerSiteTimeoutCount=0;g_routerSiteBlockedCount=0;}
        g_scanning=false;g_cancelRequested=false;g_routerSiteCheckRunning=false;g_pauseRequested=false;g_connectionAutoPause=false;g_pauseCondition.notify_all();
        PostMessageW(g_main,kScanFinishedMessage,ok?1:0,0);
    }).detach();
}

std::string DispatchBridge(const std::string& command) {
    if(command=="state")return StateJson();
    if(command=="results")return ResultsJson();
    if(command=="router")return RouterJson();
    if(command=="clear_scan"){if(g_scanning.load())return "{\"accepted\":false,\"error\":\"A scan is running.\"}";auto* request=new BridgeCommand{"clear",L""};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true}";}
    if(command.rfind("screenshot\t",0)==0){std::wstring path=Utf8ToWide(command.substr(11));if(path.empty())return "{\"accepted\":false,\"error\":\"A screenshot output path is required.\"}";auto* request=new BridgeCommand{"screenshot",path};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true,\"path\":\""+JsonEscape(path)+"\"}";}
    if(command=="press_scan"||command.rfind("press_scan\t",0)==0){if(!g_originalScanButton)return "{\"accepted\":false,\"error\":\"The original Results Scan button was not found.\"}";std::wstring range=command.size()>11?Utf8ToWide(command.substr(11)):L"";if(!range.empty()){uint32_t first=0,last=0;if(!ParseScanRange(range,first,last))return "{\"accepted\":false,\"error\":\"Use an IPv4 CIDR /20 through /32 or an address range of up to 5,000 hosts.\"}";}auto* request=new BridgeCommand{"test_button",range};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true}";}
    if(command.rfind("scan\t",0)==0){std::wstring range=Utf8ToWide(command.substr(5));uint32_t first=0,last=0;if(!ParseScanRange(range,first,last))return "{\"accepted\":false,\"error\":\"Use an IPv4 CIDR /20 through /32 or an address range of up to 5,000 hosts.\"}";auto* request=new BridgeCommand{"scan",range};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true,\"range\":\""+JsonEscape(range)+"\"}";}
    if(command=="pause_scan"){if(!g_scanning.load())return "{\"accepted\":false,\"error\":\"No scan is running.\"}";auto* request=new BridgeCommand{"pause",L""};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true}";}
    if(command.rfind("save_scan\t",0)==0||command.rfind("load_scan\t",0)==0||command.rfind("save_json\t",0)==0||command.rfind("load_json\t",0)==0){bool save=command.rfind("save_scan\t",0)==0||command.rfind("save_json\t",0)==0;std::wstring path=Utf8ToWide(command.substr(10));if(path.empty())return "{\"accepted\":false,\"error\":\"A .scan file path is required.\"}";if(!save&&g_scanning.load())return "{\"accepted\":false,\"error\":\"Wait for the active scan before loading a saved scan.\"}";auto* request=new BridgeCommand{save?"save_json":"load_json",path};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true}";}
    if(command.rfind("map_move\t",0)==0){std::wstring argument=Utf8ToWide(command.substr(9));if(argument.empty())return "{\"accepted\":false,\"error\":\"A node id and coordinates are required.\"}";size_t separator=argument.find(L'\t');std::wstring nodeId=separator==std::wstring::npos?argument:argument.substr(0,separator);if(nodeId.rfind(L"page:",0)==0)return "{\"accepted\":false,\"error\":\"Hosted-page cards follow their device or router.\"}";auto* request=new BridgeCommand{"map_move",argument};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true}";}
    if(command=="map_fit"){auto* request=new BridgeCommand{"map_fit",L""};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false,\"error\":\"Scanner window is unavailable.\"}";}return "{\"accepted\":true}";}
    if(command.rfind("tab\t",0)==0){std::wstring tab=Utf8ToWide(command.substr(4));auto* request=new BridgeCommand{"tab",tab};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false}";}return "{\"accepted\":true}";}
    if(command=="check_router"){auto* request=new BridgeCommand{"router",L""};if(!PostMessageW(g_main,kBridgeMessage,0,(LPARAM)request)){delete request;return "{\"accepted\":false}";}return "{\"accepted\":true}";}
    return "{\"error\":\"Unknown scanner bridge command.\"}";
}
DWORD WINAPI PipeServer(void*) {
    for(;;){
        HANDLE pipe=CreateNamedPipeW(kPipeName,PIPE_ACCESS_DUPLEX,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_WAIT,1,65536,4096,0,nullptr);
        if(pipe==INVALID_HANDLE_VALUE){Sleep(1000);continue;}
        BOOL connected=ConnectNamedPipe(pipe,nullptr)?TRUE:(GetLastError()==ERROR_PIPE_CONNECTED);
        if(connected){char buffer[4096]{};DWORD read=0;std::string command;while(command.size()<sizeof(buffer)-1&&ReadFile(pipe,buffer,(DWORD)(sizeof(buffer)-command.size()-1),&read,nullptr)&&read){command.append(buffer,read);if(command.find('\n')!=std::string::npos)break;}auto nl=command.find('\n');if(nl!=std::string::npos)command.resize(nl);if(!command.empty()&&command.back()=='\r')command.pop_back();std::string reply=DispatchBridge(command)+"\n";DWORD written=0;WriteFile(pipe,reply.data(),(DWORD)reply.size(),&written,nullptr);FlushFileBuffers(pipe);}
        DisconnectNamedPipe(pipe);CloseHandle(pipe);
    }
    return 0;
}

LRESULT CALLBACK MainWindowProc(HWND hwnd,UINT msg,WPARAM wp,LPARAM lp) {
    if(msg==kInstallMessage){InstallQtTabs();return 0;}
    if(msg==kBridgeMessage){std::unique_ptr<BridgeCommand> request(reinterpret_cast<BridgeCommand*>(lp));if(request->action=="scan"){std::wstring originalRange=request->argument.find(L'/')==std::wstring::npos?request->argument:ToOriginalRange(request->argument);if(g_rangeEdit&&!originalRange.empty())g_rangeEdit->setText(Q(originalRange));BeginScan(request->argument);}else if(request->action=="test_button"){g_mcpScanRangeOverride=request->argument;ExerciseScanButtonInput();g_mcpScanRangeOverride.clear();}else if(request->action=="pause")ToggleScanPause();else if(request->action=="clear")ClearScanData();else if(request->action=="screenshot"&&g_mainWidget){QString path=Q(request->argument);QDir().mkpath(QFileInfo(path).absolutePath());g_mainWidget->grab().save(path,"PNG");}else if(request->action=="save_json"||request->action=="load_json"){g_mcpFilePath=request->argument;if(request->action=="save_json")SaveScan();else LoadScan();g_mcpFilePath.clear();}else if(request->action=="tab"&&g_mainTabs){QString name=Q(request->argument);for(int i=0;i<g_mainTabs->count();++i)if(g_mainTabs->tabText(i).compare(name,Qt::CaseInsensitive)==0)g_mainTabs->setCurrentIndex(i);}else if(request->action=="router")StartRouterCheck();else if(request->action=="map_move"){std::wistringstream args(request->argument);std::wstring nodeId;double x=0,y=0;if(args>>nodeId>>x>>y)MoveMapNode(Q(nodeId),QPointF(x,y));}else if(request->action=="map_fit")RequestMapFit();return 0;}
    if(msg==kHostedPreviewReadyMessage){std::unique_ptr<std::wstring> key(reinterpret_cast<std::wstring*>(lp));if(key){RefreshMap();RefreshRouterPage();RefreshTable();}return 0;}
    if(msg==kDevicesChangedMessage){if(!g_deviceRefreshPending.exchange(true))QTimer::singleShot(120,g_mainWidget,[](){g_deviceRefreshPending=false;RefreshTable();if(g_mapScene&&g_mainTabs&&g_mainTabs->currentIndex()==g_mapTabIndex){if(g_scanning.load())RefreshMapDuringScan();else RefreshMap();}});return 0;}
    if(msg==kScanFinishedMessage){g_deviceRefreshPending=false;if(g_pauseButton){if(g_pauseButton!=g_originalPauseButton)g_pauseButton->setText(QStringLiteral("Pause"));g_pauseButton->setChecked(false);g_pauseButton->setEnabled(false);g_pauseButton->setToolTip(QStringLiteral("Pause the current scan."));}RefreshTable();if(g_mapScene&&g_mainTabs&&g_mainTabs->currentIndex()==g_mapTabIndex){g_mapUserNavigated=false;RefreshMap();}UpdateScanProgressUi(false);ShowCompletedProgressUi();if(g_statusLabel){std::lock_guard<std::mutex> lock(g_dataMutex);g_statusLabel->setText(Q(g_scanMessage));}return 0;}
    if(msg==kScanStatusMessage){if(g_statusLabel){std::lock_guard<std::mutex> lock(g_dataMutex);g_statusLabel->setText(Q(g_scanMessage));}UpdateScanProgressUi(true);return 0;}
    if(msg==kRouterFinishedMessage){RefreshRouterPage();RefreshMap();RefreshTable();if(g_routerStatusLabel){std::lock_guard<std::mutex> lock(g_dataMutex);g_routerStatusLabel->setText(Q(g_routerCheckStatus));}if(g_routerButton)g_routerButton->setEnabled(true);return 0;}
    WNDPROC original=g_originalWndProc;
    LRESULT result=original?CallWindowProcW(original,hwnd,msg,wp,lp):DefWindowProcW(hwnd,msg,wp,lp);
    if(msg==WM_NCDESTROY){g_main=nullptr;g_originalWndProc=nullptr;}
    return result;
}
BOOL CALLBACK FindMainWindow(HWND hwnd,LPARAM process) {
    DWORD pid=0;GetWindowThreadProcessId(hwnd,&pid);if(pid!=(DWORD)process||!IsWindowVisible(hwnd))return TRUE;
    wchar_t title[256]{};GetWindowTextW(hwnd,title,_countof(title));if(wcsstr(title,kMainTitle)){g_main=hwnd;return FALSE;}return TRUE;
}
DWORD WINAPI InitializeExtension(void*) {
    WSADATA wsa{};if(WSAStartup(MAKEWORD(2,2),&wsa)!=0)return 1;
    for(int i=0;i<600&&!g_main;++i){EnumWindows(FindMainWindow,GetCurrentProcessId());if(!g_main)Sleep(100);}
    if(!g_main)return 2;
    FindNetwork(g_network);
    HANDLE pipe=CreateThread(nullptr,0,PipeServer,nullptr,0,nullptr);if(pipe)CloseHandle(pipe);
    SetLastError(0);g_originalWndProc=reinterpret_cast<WNDPROC>(SetWindowLongPtrW(g_main,GWLP_WNDPROC,reinterpret_cast<LONG_PTR>(MainWindowProc)));
    if(!g_originalWndProc)return 3;
    PostMessageW(g_main,kInstallMessage,0,0);
    return 0;
}
}

BOOL WINAPI DllMain(HINSTANCE instance,DWORD reason,LPVOID) {
    if(reason==DLL_PROCESS_ATTACH){DisableThreadLibraryCalls(instance);HANDLE thread=CreateThread(nullptr,0,InitializeExtension,nullptr,0,nullptr);if(thread)CloseHandle(thread);}return TRUE;
}
