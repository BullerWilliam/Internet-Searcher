using System.IO.Pipes;
using System.IO;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class Program
{
    private const string PipeName = "AdvancedIPScannerInsights";
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private static async Task<int> Main()
    {
        string? line;
        while ((line = await Console.In.ReadLineAsync()) is not null)
        {
            JsonNode? request;
            try { request = JsonNode.Parse(line); }
            catch { continue; }
            if (request is not JsonObject obj) continue;
            JsonNode? id = obj["id"]?.DeepClone();
            string method = obj["method"]?.GetValue<string>() ?? "";
            JsonNode? result = null;
            JsonObject? error = null;
            try
            {
                if (method == "initialize")
                {
                    result = JsonNode.Parse("""
                    {"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"advanced-ip-scanner","version":"1.0.0"}}
                    """);
                }
                else if (method == "notifications/initialized" || method == "notifications/cancelled")
                {
                    continue;
                }
                else if (method == "ping") result = new JsonObject();
                else if (method == "tools/list") result = ToolList();
                else if (method == "tools/call") result = await CallTool(obj["params"] as JsonObject);
                else if (obj["id"] is not null) error = new JsonObject { ["code"] = -32601, ["message"] = "Method not found." };
                else continue;
            }
            catch (Exception ex)
            {
                error = new JsonObject { ["code"] = -32000, ["message"] = ex.Message };
            }
            var response = new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id };
            if (error is not null) response["error"] = error;
            else response["result"] = result;
            await Console.Out.WriteLineAsync(response.ToJsonString(JsonOptions));
            await Console.Out.FlushAsync();
        }
        return 0;
    }

    private static JsonObject ToolList() => new()
    {
        ["tools"] = new JsonArray
        {
            Tool("get_state", "Read the running scanner state, selected tab, local IP, gateway, and scan progress."),
            Tool("capture_screenshot", "Capture the visible scanner window through the in-app MCP bridge, without desktop automation.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["path"]=new JsonObject { ["type"]="string", ["description"]="Optional PNG destination path. A unique temporary path is used when omitted." } } }),
            Tool("scan_range", "Scan an IPv4 CIDR range or an inclusive address range with Advanced IP Scanner's original console engine. Only use on networks you are authorized to inspect.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["cidr"]=new JsonObject { ["type"]="string", ["description"]="IPv4 CIDR /20 through /32, or inclusive IPv4 address range up to 5,000 hosts." } }, ["required"]=new JsonArray("cidr") }),
            Tool("press_scan_button", "Exercise the original Results Scan button through the extension's input handler.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["cidr"]=new JsonObject { ["type"]="string", ["description"]="Optional IPv4 CIDR /20 through /32 or inclusive address range up to 5,000 hosts." } } }),
            Tool("pause_scan", "Toggle pause or resume for the active scan. Resuming repeats the interrupted batch or device step."),
            Tool("clear_scan", "Clear the current scan results and saved in-memory page assets."),
            Tool("save_scan", "Save the current scan as a .scan ZIP archive with separate JSON files and deduplicated image assets.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["path"]=new JsonObject { ["type"]="string", ["description"]="Destination .scan file path." } }, ["required"]=new JsonArray("path") }),
            Tool("load_scan", "Load a .scan archive, including its JSON data and page assets.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["path"]=new JsonObject { ["type"]="string", ["description"]="Existing .scan archive path. Legacy JSON scan files remain supported." } }, ["required"]=new JsonArray("path") }),
            Tool("get_scan_results", "Read discovered device names and types, configured TCP service results, hosted HTTP pages, SMB shared folders, and first-level shared file names."),
            Tool("move_map_node", "Move a router or device card on the network map. Hosted-page cards follow their device or router.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["id"]=new JsonObject { ["type"]="string" }, ["x"]=new JsonObject { ["type"]="number" }, ["y"]=new JsonObject { ["type"]="number" } }, ["required"]=new JsonArray("id","x","y") }),
            Tool("fit_map", "Fit the complete network diagram into the map viewport."),
            Tool("check_router", "Identify the local gateway vendor and check common router web pages. This also runs automatically when a network scan starts."),
            Tool("get_router_info", "Read the latest gateway vendor, model or web server hint, and hosted pages."),
            Tool("select_tab", "Select one of the scanner tabs.", new JsonObject { ["type"]="object", ["properties"]=new JsonObject { ["tab"]=new JsonObject { ["type"]="string", ["enum"]=new JsonArray("Results","Network map","Printers","Router") } }, ["required"]=new JsonArray("tab") })
        }
    };

    private static JsonObject Tool(string name, string description, JsonObject? schema = null) => new()
    {
        ["name"] = name,
        ["description"] = description,
        ["inputSchema"] = schema ?? new JsonObject { ["type"] = "object", ["properties"] = new JsonObject() }
    };

    private static async Task<JsonObject> CallTool(JsonObject? parameters)
    {
        string name = parameters?["name"]?.GetValue<string>() ?? "";
        JsonObject args = parameters?["arguments"] as JsonObject ?? new JsonObject();
        string command = name switch
        {
            "get_state" => "state",
            "capture_screenshot" => "screenshot\t" + (args["path"]?.GetValue<string>() ?? Path.Combine(Path.GetTempPath(), "aips-" + Guid.NewGuid().ToString("N") + ".png")),
            "get_scan_results" => "results",
            "get_router_info" => "router",
            "check_router" => "check_router",
            "scan_range" => "scan\t" + (args["cidr"]?.GetValue<string>() ?? ""),
            "press_scan_button" => "press_scan" + (args["cidr"] is JsonValue cidr ? "\t" + cidr.GetValue<string>() : ""),
            "pause_scan" => "pause_scan",
            "clear_scan" => "clear_scan",
            "save_scan" => "save_scan\t" + (args["path"]?.GetValue<string>() ?? ""),
            "load_scan" => "load_scan\t" + (args["path"]?.GetValue<string>() ?? ""),
            "move_map_node" => "map_move\t" + (args["id"]?.GetValue<string>() ?? "") + "\t" + (args["x"]?.GetValue<double>() ?? 0).ToString("R",CultureInfo.InvariantCulture) + "\t" + (args["y"]?.GetValue<double>() ?? 0).ToString("R",CultureInfo.InvariantCulture),
            "fit_map" => "map_fit",
            "select_tab" => "tab\t" + (args["tab"]?.GetValue<string>() ?? ""),
            _ => throw new InvalidOperationException($"Unknown tool '{name}'.")
        };
        string response = await SendToScanner(command);
        if (name == "capture_screenshot")
        {
            string path = args["path"]?.GetValue<string>() ?? ExtractScreenshotPath(response);
            for (int attempt = 0; attempt < 50 && !File.Exists(path); attempt++) await Task.Delay(100);
            if (!File.Exists(path)) response = JsonSerializer.Serialize(new { accepted = false, error = "The app did not create the screenshot file.", path });
        }
        JsonNode? contentJson;
        try { contentJson = JsonNode.Parse(response); }
        catch { contentJson = JsonValue.Create(response); }
        bool isError = contentJson is JsonObject resultObject &&
            (resultObject.ContainsKey("error") || (resultObject["accepted"]?.GetValue<bool>() == false));
        return new JsonObject
        {
            ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = contentJson?.ToJsonString() ?? "null" }),
            ["structuredContent"] = contentJson?.DeepClone(),
            ["isError"] = isError
        };
    }

    private static string ExtractScreenshotPath(string response)
    {
        try { return JsonNode.Parse(response)?["path"]?.GetValue<string>() ?? ""; }
        catch { return ""; }
    }

    private static async Task<string> SendToScanner(string command)
    {
        using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await pipe.ConnectAsync(timeout.Token);
        using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true, NewLine = "\n" };
        await writer.WriteLineAsync(command);
        return await reader.ReadLineAsync(timeout.Token) ?? "{\"error\":\"Scanner closed the MCP bridge without a response.\"}";
    }
}
