# Advanced IP Scanner analysis

This repository contains the official Advanced IP Scanner 2.5.4594.1 package and a Ghidra decompilation for local reverse-engineering work. The original interface and signed executable are retained.

## Original application

- Installer: [vendor_reference/Advanced_IP_Scanner_2.5.4594.1.exe](vendor_reference/Advanced_IP_Scanner_2.5.4594.1.exe)
- Extracted GUI: [advanced_ip_scanner.exe](vendor_reference/extracted/app/Advanced%20IP%20Scanner%20v2/advanced_ip_scanner.exe)
- Extracted console scanner: [advanced_ip_scanner_console.exe](vendor_reference/extracted/app/Advanced%20IP%20Scanner%20v2/advanced_ip_scanner_console.exe)
- The installer and both executables have a valid Famatech Corp. Authenticode signature.
- Installer SHA-256: `26d5748ffe6bd95e3fee6ce184d388a1a681006dc23a0f08d53c083c593c193b`

## Reverse-engineering output

- [GUI decompiler output](vendor_reference/decompiled/functions.c): pseudocode for 10,133 recovered functions.
- [Console decompiler output](vendor_reference/console_decompiled/functions.c): pseudocode for 2,354 recovered functions.
- Ghidra analysis projects are under `vendor_reference/analysis` and `vendor_reference/console_analysis`.

The scanner is a stripped 32-bit native Qt 5.6.3 application. These C files are Ghidra pseudocode, not the vendor's original source and cannot be compiled back into the application. No source code or public application plug-in interface was included in the package.

The existing application already implements ICMP and ARP discovery, DNS/NetBIOS lookups, Windows share enumeration, SNMP system-name queries, and service identification using its bundled `service_probes` database. The GUI's device detail template is also included in the extracted package.

## Extension

`dist/AdvancedIPScannerExtended.exe` launches the signed, original scanner and injects `dist/extension/AIPSInsightsQt.dll` into its process. The extension adds **Network map**, **Printers**, and **Router** tabs to the scanner's existing Qt tab control and removes the Favorites tab. It appends an **Open services** column to the original Results model. Added controls use the scanner's Qt runtime and style.

The original **Scan** control is moved into the shared toolbar and starts the enhanced flow, including router metadata and hosted-page checks. Its scanning state persists across tabs. The bottom progress panel shows the current phase, percentage, address/device progress, and live-device count. Advanced IP Scanner's bundled console engine runs in parallel batches alongside ICMP/TCP, UDP, ARP, UPnP, mDNS, and WSD discovery. Device names use DNS, NetBIOS, mDNS, LLMNR, SNMP, SMB, service greetings, HTTP page titles, and TLS certificates. Unresponsive range addresses are not inserted as placeholder devices. Previously reported offline devices remain available with **Show offline devices** enabled. Clicking **Open services** opens available service and hosted-page actions for that device. The **Clear** control removes scan data.

The map uses the available window width and grows with the number of devices. Every device connects directly to the router; hosted-page cards sit under their host and move with it. The **New Coloring** toggle switches between the legacy colors and green/red device cards with blue successful-page cards. Drag empty space with the left mouse button to pan, use the wheel to zoom, and drag router or device cards to arrange the diagram. The **Fit map** control restores a whole-diagram view. Page cards omit HTTP 404 responses, open their links when clicked, show the browser title and favicon when available, and load a small Edge-rendered preview after navigation. Client-side router redirects are normalized to the effective hosted page. Supported service links can open web/FTP clients, remote desktop, printer pages, or shared folders in Explorer.

Each scan checks the gateway's MAC vendor, ping response time, UPnP identity fields, HTTP server/content type, and common hosted HTTP(S) paths. A `.scan` file is a ZIP archive with `manifest.json`, `devices.json`, `router.json`, and `pages.json`, plus a deduplicated `assets` folder for page icons and previews. Legacy JSON scan files can still be loaded. Router model reporting is best-effort because many routers do not publish their hardware model without authenticated access. Port detection is TCP-based, so UDP-only services are not included. SMB inspection lists share names and a limited number of first-level file names accessible to the current Windows account. It does not read file contents.

The **Device-specific methods** settings add optional Lenovo and Smartboards checks to the existing discovery and service-detail probes. The standard discovery methods stay enabled, and these options do not add a second mDNS query. Lenovo checks probe Intel AMT/DASH TCP ports 664 and 16992–16995, read AMT WebUI paths `/`, `/index.htm`, and `/logon.htm` over available HTTP and HTTPS, and capture server and authentication headers plus WinRM metadata at `/wsman`. Smartboards checks probe the Prowise TCP/IP control port 4660, Reflect and casting ports 3689, 5297, 5298, 554, 7000, 7100, 7236, 7250, 8008, 8009, 8082, 8085, and 8443, inspect the Chromecast DIAL device description, and read AirPlay RTSP response headers. The port list follows Prowise's documented Reflect and casting requirements and its diagnostics checks. These methods do not send display-control or management commands and do not try credentials. Results depend on services being enabled, and Intel AMT WebUI pages can require administrator authentication.

Scan settings are saved as they change and flushed again when the app closes. The scanner restores its last window position, size, and maximized state on the next launch using the current Windows user's settings.

### Build and launch

Run `build.ps1` from this repository on Windows with .NET 10 and Visual Studio 2022 C++ Build Tools. The native extension targets the original Qt 5.6.3 runtime. The build script currently expects its matching header/import-library build cache at `%LOCALAPPDATA%\Temp\AIPSQtSource\qtbase`.

Launch `dist/AdvancedIPScannerExtended.exe`. It opens the original signed Advanced IP Scanner window with the extension attached. The built MCP server is `dist/AdvancedIPScannerMcp.exe`; start it from an MCP client configuration such as:

```json
{
  "mcpServers": {
    "advanced-ip-scanner": {
      "command": "C:\\path\\to\\Internet Searcher\\dist\\AdvancedIPScannerMcp.exe"
    }
  }
}
```

Keep the scanner running while using MCP. Tools include get_state, capture_screenshot, scan_range, press_scan_button, get_scan_results, clear_scan, save_scan, load_scan, move_map_node, fit_map, check_router, get_router_info, and select_tab. `scan_range` accepts IPv4 CIDR ranges from /20 through /32 or an inclusive address range up to 5,000 hosts. Scans should be limited to networks you are authorized to inspect. MCP can capture the app window directly, control scanner tabs, exercise the original Scan control, move router/device nodes, clear or save scan data, and report live results.

The installer was obtained from [Advanced IP Scanner's official download page](https://www.advanced-ip-scanner.com/download/). Keep vendor binaries and their license notices intact when using or sharing this repository.
