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

`dist/AdvancedIPScannerExtended.exe` launches the signed, original scanner and injects `dist/extension/AIPSInsightsQt.dll` into its process. The extension adds **Network map** and **Router** tabs to the scanner's existing Qt tab control. It appends an **Open services** column to the original Results model. Favorites and the original scanner controls remain in place. Added controls use the scanner's Qt runtime and style.

<<<<<<< HEAD
<<<<<<< HEAD
The original toolbar **Scan** button starts the enhanced flow, including router metadata and hosted-page checks, and remains available across tabs. It shows a scanning state, and the bottom bar reports the current phase, percent, address/device progress, and number of live devices found. A parallel quick pass discovers live hosts while Advanced IP Scanner's bundled console engine runs in parallel batches. The extension scans common TCP services, also checks UDP discovery protocols and the Windows neighbor table, and resolves names through DNS, NetBIOS, mDNS, LLMNR, SNMP, SMB, service greetings, HTTP page titles, and TLS certificates. Hosts that do not publish or answer name queries remain labeled by IP. It keeps every address in the selected range in Results and marks nonresponsive addresses offline. Live devices appear as discovery progresses and are enriched concurrently. Clicking the **Open services** cell opens the available service and hosted-page actions for that device.
=======
The original Results **Scan** control starts the enhanced scan, changes to a scanning state, and shows progress in the bottom status bar. A parallel quick pass discovers live hosts while Advanced IP Scanner's bundled console engine runs in parallel batches. The extension scans 50 common TCP service ports and looks up names through the original scanner, NetBIOS, reverse DNS, mDNS service advertisements, SNMP system names, SMB server metadata, and SSDP/UPnP friendly names. An informative title from an HTTP 200 page can supplement the device label when the host does not publish a name. Hosts that do not publish or answer name queries remain labeled by IP. It keeps every address in the selected range in Results and marks nonresponsive addresses offline. Live devices appear as discovery progresses and are enriched concurrently. Clicking the **Open services** cell opens the available service and hosted-page actions for that device.
>>>>>>> parent of d2e12cf (f)
=======
The original Results **Scan** control starts the enhanced scan, changes to a scanning state, and shows progress in the bottom status bar. A parallel quick pass discovers live hosts while Advanced IP Scanner's bundled console engine runs in parallel batches. The extension scans 50 common TCP service ports and looks up names through the original scanner, NetBIOS, reverse DNS, mDNS service advertisements, SNMP system names, SMB server metadata, and SSDP/UPnP friendly names. An informative title from an HTTP 200 page can supplement the device label when the host does not publish a name. Hosts that do not publish or answer name queries remain labeled by IP. It keeps every address in the selected range in Results and marks nonresponsive addresses offline. Live devices appear as discovery progresses and are enriched concurrently. Clicking the **Open services** cell opens the available service and hosted-page actions for that device.
>>>>>>> parent of d2e12cf (f)

The map uses the available window width and grows with the number of devices. Every device connects directly to the router; hosted-page cards sit under their host and move with it. Printer and file-service devices are highlighted without separate class boxes. Drag empty space with the left mouse button to pan, use the wheel to zoom, and drag router or device cards to arrange the diagram. The **Fit map** control restores a whole-diagram view. Page cards omit HTTP 404 responses, open their links when clicked, show the page title or host/path and a success icon for HTTP 200, and load a small Edge-rendered preview five seconds after navigation. Authorized pages remain visible. Supported service links can open web/FTP clients, remote desktop, printer pages, or shared folders in Explorer. Online and offline device dots are green and red.

Each scan checks the gateway's MAC vendor, ping response time, UPnP identity fields, HTTP server/content type, and common hosted HTTP(S) paths. Router model reporting is best-effort: many routers do not publish their hardware model without authenticated access. Port detection is TCP-based; UDP-only services are not included. SMB inspection lists share names and a limited number of first-level file names accessible to the current Windows account; it does not read file contents.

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

Keep the scanner running while using MCP. Tools are get_state, scan_range, press_scan_button, get_scan_results, move_map_node, fit_map, check_router, get_router_info, and select_tab. scan_range accepts IPv4 CIDR ranges from /20 through /32 or an inclusive address range up to 5,000 hosts. Scans should be limited to networks you are authorized to inspect. MCP controls the actual scanner tabs, exercises the original Scan button, moves router/device nodes for layout checks, fits the full diagram, and reports live scan results.

The installer was obtained from [Advanced IP Scanner's official download page](https://www.advanced-ip-scanner.com/download/). Keep vendor binaries and their license notices intact when using or sharing this repository.
