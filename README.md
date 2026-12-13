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

## Feature work status

The official binaries and their UI have not been modified. Adding new views and network discovery behavior requires a supported extension interface or the vendor's source/build toolchain; neither is present here. Avoid treating the decompiler output as source or replacing the scanner with a newly written interface. The next safe step is to obtain source or a documented plug-in/SDK route from Famatech, then implement the requested enhancements against the original UI.

The installer was obtained from [Advanced IP Scanner's official download page](https://www.advanced-ip-scanner.com/download/). Keep the vendor binaries and their license notices intact when using or sharing this repository.
