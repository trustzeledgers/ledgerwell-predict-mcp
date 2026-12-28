import * as vscode from "vscode";
import * as cp from "child_process";
import * as fs from "fs";
import * as path from "path";

const MCP_PROVIDER_ID = "ledgerwell-predict.mcp-servers";
const CMD_RUN_FREE = "ledgerwellPredict.runFreeMode";
const CMD_REQUEST_CERTIFIED = "ledgerwellPredict.requestCertifiedRun";
const CMD_INSPECT_CATALOG = "ledgerwellPredict.inspectCatalog";

interface CapabilityCard {
  capability_id: string;
  mode_id: string;
  variant?: string | null;
  title?: string;
  category?: string;
  description?: string;
  tier: string;
}

let output: vscode.OutputChannel;

export function activate(context: vscode.ExtensionContext): void {
  output = vscode.window.createOutputChannel("LedgerWell Predict");
  const definitionEmitter = new vscode.EventEmitter<void>();
  context.subscriptions.push(output, definitionEmitter);

  if (vscode.lm && typeof vscode.lm.registerMcpServerDefinitionProvider === "function") {
    context.subscriptions.push(
      vscode.lm.registerMcpServerDefinitionProvider(MCP_PROVIDER_ID, {
        onDidChangeMcpServerDefinitions: definitionEmitter.event,
        provideMcpServerDefinitions: () => {
          const scriptPath = getServerScriptPath(context);
          const server = new vscode.McpStdioServerDefinition(
            "LedgerWell Predict (16 Free / 36 Paid)",
            resolvePythonCommand(),
            ["-B", scriptPath],
            { PYTHONDONTWRITEBYTECODE: "1" },
            "0.1.0"
          );
          server.cwd = vscode.Uri.file(context.extensionPath);
          return [server];
        }
      })
    );
    context.subscriptions.push(
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (e.affectsConfiguration("ledgerwellPredict.pythonPath")) {
          definitionEmitter.fire();
        }
      })
    );
  }

  context.subscriptions.push(
    vscode.commands.registerCommand(CMD_RUN_FREE, () => runFreeMode(context)),
    vscode.commands.registerCommand(CMD_REQUEST_CERTIFIED, () => requestCertifiedRun(context)),
    vscode.commands.registerCommand(CMD_INSPECT_CATALOG, () => inspectCatalog(context))
  );

  output.appendLine("LedgerWell Predict extension activated (16 free offline modes, 36 paid fail-closed modes).");
}

export function deactivate(): void {
  // disposables handled by context.subscriptions
}

function getServerScriptPath(context: vscode.ExtensionContext): string {
  return path.join(context.extensionPath, "mcp", "ledgerwell_predict_mcp.py");
}

function getCatalogPath(context: vscode.ExtensionContext): string {
  return path.join(context.extensionPath, "bundled", "predict_catalog.json");
}

function resolvePythonCommand(): string {
  const configured = vscode.workspace.getConfiguration("ledgerwellPredict").get<string>("pythonPath", "");
  if (typeof configured === "string" && configured.trim().length > 0) {
    return configured.trim();
  }
  return process.platform === "win32" ? "python" : "python3";
}

function loadLocalCatalog(context: vscode.ExtensionContext): CapabilityCard[] {
  const raw = JSON.parse(fs.readFileSync(getCatalogPath(context), "utf8")) as {
    capabilities?: CapabilityCard[];
    modes?: CapabilityCard[];
  };
  return raw.capabilities ?? raw.modes ?? [];
}

function callPredictTool(
  context: vscode.ExtensionContext,
  toolName: string,
  args: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const scriptPath = getServerScriptPath(context);
  const pythonCmd = resolvePythonCommand();
  const timeoutMs = vscode.workspace
    .getConfiguration("ledgerwellPredict")
    .get<number>("mcpServerTimeoutMs", 30000);

  return new Promise<Record<string, unknown>>((resolve, reject) => {
    let settled = false;
    let stdoutBuf = "";
    let stderrBuf = "";

    const child = cp.spawn(pythonCmd, ["-B", scriptPath], {
      cwd: context.extensionPath,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
      stdio: ["pipe", "pipe", "pipe"]
    });

    const finish = (err: Error | null, value?: Record<string, unknown>): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      try {
        child.stdin.end();
      } catch {
        // ignore close race
      }
      if (!child.killed) {
        child.kill();
      }
      if (err) {
        const stderrText = stderrBuf.trim();
        reject(new Error(stderrText ? `${err.message}\n${stderrText}` : err.message));
      } else if (value) {
        resolve(value);
      }
    };

    const timer = setTimeout(() => {
      finish(new Error(`MCP call ${toolName} timed out after ${timeoutMs} ms.`));
    }, timeoutMs);

    child.on("error", (err: Error) => {
      finish(
        new Error(
          `Could not start Python executable "${pythonCmd}" (${err.message}). Set "ledgerwellPredict.pythonPath" in VS Code settings to your Python 3.10+ executable.`
        )
      );
    });

    child.on("exit", (code: number | null) => {
      if (!settled) {
        finish(new Error(`Prediction MCP server exited early with code ${code}.`));
      }
    });

    child.stdout.on("data", (chunk: Buffer | string) => {
      stdoutBuf += chunk.toString();
      let newlineIdx: number;
      while ((newlineIdx = stdoutBuf.indexOf("\n")) !== -1) {
        const line = stdoutBuf.slice(0, newlineIdx).trim();
        stdoutBuf = stdoutBuf.slice(newlineIdx + 1);
        if (!line) {
          continue;
        }
        let msg: {
          id?: number | string | null;
          result?: {
            structuredContent?: Record<string, unknown>;
            content?: Array<{ type?: string; text?: string }>;
          };
          error?: unknown;
        };
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.id !== 2) {
          continue;
        }
        if (msg.error !== undefined) {
          finish(new Error(`MCP error response: ${JSON.stringify(msg.error)}`));
          return;
        }
        const result = msg.result ?? {};
        if (result.structuredContent && typeof result.structuredContent === "object") {
          finish(null, result.structuredContent);
          return;
        }
        const textPart = (result.content ?? []).find((c) => c && c.type === "text" && typeof c.text === "string");
        if (textPart && textPart.text) {
          try {
            finish(null, JSON.parse(textPart.text) as Record<string, unknown>);
            return;
          } catch {
            finish(null, { ok: true, text: textPart.text });
            return;
          }
        }
        finish(null, { ok: true, result });
        return;
      }
    });

    child.stderr.on("data", (chunk: Buffer | string) => {
      stderrBuf += chunk.toString();
    });

    const initMsg = {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "vscode-ledgerwell-predict", version: "0.1.0" }
      }
    };
    const initializedNote = { jsonrpc: "2.0", method: "notifications/initialized" };
    const toolCall = {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: toolName, arguments: args }
    };
    const lines = [initMsg, initializedNote, toolCall].map((m) => JSON.stringify(m)).join("\n") + "\n";
    child.stdin.write(lines, "utf8");
  });
}

async function showJsonInEditor(payload: unknown, language = "json"): Promise<void> {
  const doc = await vscode.workspace.openTextDocument({
    language,
    content: JSON.stringify(payload, null, 2)
  });
  await vscode.window.showTextDocument(doc, { preview: false });
}

async function promptJsonOverrides(label: string): Promise<Record<string, unknown> | undefined | "cancelled"> {
  const raw = await vscode.window.showInputBox({
    title: `LedgerWell Predict — ${label}`,
    prompt: "Optional JSON object of input overrides. Leave blank to use the capability's bundled offline defaults.",
    placeHolder: '{"threshold": 0.6}',
    value: "",
    ignoreFocusOut: true,
    validateInput: (v) => {
      if (!v || !v.trim()) {
        return undefined;
      }
      try {
        const parsed: unknown = JSON.parse(v);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return "Inputs must be a JSON object (e.g. {\"threshold\": 0.6}).";
        }
        return undefined;
      } catch (err) {
        return `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }
  });
  if (raw === undefined) {
    return "cancelled";
  }
  if (!raw.trim()) {
    return undefined;
  }
  return JSON.parse(raw) as Record<string, unknown>;
}

async function runFreeMode(context: vscode.ExtensionContext): Promise<void> {
  try {
    const freeCards = loadLocalCatalog(context).filter((c) => c.tier === "free");
    const picks = freeCards.map((c) => ({
      label: `$(play) ${c.capability_id}`,
      description: c.category ?? "",
      detail: c.title ?? c.description ?? "",
      capabilityId: c.capability_id
    }));
    const selected = await vscode.window.showQuickPick(picks, {
      title: "LedgerWell Predict: Run Free Mode",
      placeHolder: "Select one of the 16 free offline prediction modes (zero API key, zero network calls)",
      ignoreFocusOut: true
    });
    if (!selected) {
      return;
    }

    const overrides = await promptJsonOverrides(selected.capabilityId);
    if (overrides === "cancelled") {
      return;
    }

    const args: Record<string, unknown> = { capability_id: selected.capabilityId };
    if (overrides && Object.keys(overrides).length > 0) {
      args.inputs = overrides;
    }

    const payload = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `LedgerWell Predict: running ${selected.capabilityId} offline...`,
        cancellable: false
      },
      () => callPredictTool(context, "predict_run_free", args)
    );

    output.appendLine(`[predict_run_free] ${selected.capabilityId}`);
    output.appendLine(JSON.stringify(payload, null, 2));
    await showJsonInEditor(payload);

    if (payload.ok === true) {
      void vscode.window.showInformationMessage(
        `LedgerWell Predict: ${selected.capabilityId} completed offline (${String(payload.verdict ?? "OK")}). Local estimate only — no receipt, not certified.`
      );
    } else {
      void vscode.window.showWarningMessage(
        `LedgerWell Predict: ${selected.capabilityId} returned ${String(payload.status ?? "error")} (fail-closed).`
      );
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    output.appendLine(`[Run Free Mode error] ${msg}`);
    output.show(true);
    void vscode.window.showErrorMessage(`LedgerWell Predict: ${msg}`);
  }
}

async function requestCertifiedRun(context: vscode.ExtensionContext): Promise<void> {
  try {
    const paidCards = loadLocalCatalog(context).filter((c) => c.tier === "paid");
    const picks = paidCards.map((c) => ({
      label: `$(key) ${c.capability_id}`,
      description: c.category ?? "",
      detail: c.title ?? c.description ?? "",
      capabilityId: c.capability_id
    }));
    const selected = await vscode.window.showQuickPick(picks, {
      title: "LedgerWell Predict: Request Certified Run",
      placeHolder: "Select one of the 36 paid modes (requires LEDGERWELL_API_KEY in environment; fail-closed NO-RECEIPT without it)",
      ignoreFocusOut: true
    });
    if (!selected) {
      return;
    }

    const overrides = await promptJsonOverrides(selected.capabilityId);
    if (overrides === "cancelled") {
      return;
    }

    const args: Record<string, unknown> = { capability_id: selected.capabilityId };
    if (overrides && Object.keys(overrides).length > 0) {
      args.inputs = overrides;
    }

    const payload = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `LedgerWell Predict: requesting certification for ${selected.capabilityId}...`,
        cancellable: false
      },
      () => callPredictTool(context, "predict_request_certified", args)
    );

    output.appendLine(`[predict_request_certified] ${selected.capabilityId}`);
    output.appendLine(JSON.stringify(payload, null, 2));
    await showJsonInEditor(payload);

    if (payload.status === "NO-RECEIPT") {
      if (payload.api_key_present === true && payload.request_envelope) {
        const choice = await vscode.window.showInformationMessage(
          "LedgerWell Predict: NO-RECEIPT (fail-closed). This local server never signs or fabricates receipts; a canonical request envelope is ready for the official LedgerWell endpoint.",
          "Copy Request Envelope"
        );
        if (choice === "Copy Request Envelope") {
          await vscode.env.clipboard.writeText(JSON.stringify(payload.request_envelope, null, 2));
          void vscode.window.showInformationMessage("LedgerWell Predict: certification request envelope copied to clipboard.");
        }
      } else {
        const choice = await vscode.window.showWarningMessage(
          "LedgerWell Predict: NO-RECEIPT (fail-closed). Paid prediction mode requires LEDGERWELL_API_KEY from Ledgerwell Verification Services PLC in the environment.",
          "Show Details"
        );
        if (choice === "Show Details") {
          output.show(true);
        }
      }
      return;
    }

    void vscode.window.showInformationMessage(
      `LedgerWell Predict: ${selected.capabilityId} -> ${String(payload.status ?? payload.verdict ?? "completed")}.`
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    output.appendLine(`[Request Certified Run error] ${msg}`);
    output.show(true);
    void vscode.window.showErrorMessage(`LedgerWell Predict: ${msg}`);
  }
}

async function inspectCatalog(context: vscode.ExtensionContext): Promise<void> {
  try {
    const payload = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: "LedgerWell Predict: loading 52-mode catalog...",
        cancellable: false
      },
      () => callPredictTool(context, "predict_mode_catalog", {})
    );

    output.appendLine("[predict_mode_catalog] full 52-capability catalog");
    output.appendLine(JSON.stringify(payload, null, 2));

    const caps = Array.isArray(payload.capabilities) ? (payload.capabilities as CapabilityCard[]) : [];
    const freeCount = caps.filter((c) => c.tier === "free").length;
    const paidCount = caps.filter((c) => c.tier === "paid").length;

    const choice = await vscode.window.showQuickPick(
      [
        { label: "Open full 52-capability JSON catalog", value: "json", detail: "Opens the complete catalog response in a new editor tab" },
        { label: "List 16 free offline capabilities", value: "free", detail: "Names and categories of the 16 free modes" },
        { label: "List 36 paid kernel-certified capabilities", value: "paid", detail: "Names and categories of the 36 paid modes" },
        { label: "Show in Output channel", value: "output", detail: "Focus the LedgerWell Predict output log" }
      ],
      {
        title: "LedgerWell Predict: Inspect 52-Mode Catalog",
        placeHolder: `Catalog loaded: ${caps.length || String(payload.total ?? 52)} capabilities (${freeCount} free, ${paidCount} paid)`,
        ignoreFocusOut: true
      }
    );

    if (!choice) {
      return;
    }
    if (choice.value === "json") {
      await showJsonInEditor(payload);
    } else if (choice.value === "free" || choice.value === "paid") {
      const tier = choice.value;
      const lines = caps
        .filter((c) => c.tier === tier)
        .map((c) => `- ${c.capability_id} (mode: ${c.mode_id}, category: ${c.category ?? "n/a"})`);
      const text = `LedgerWell Predict — ${tier} capabilities (${lines.length})\n\n${lines.join("\n")}\n`;
      const doc = await vscode.workspace.openTextDocument({ language: "markdown", content: text });
      await vscode.window.showTextDocument(doc, { preview: false });
    } else {
      output.show(true);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    output.appendLine(`[Inspect 52-Mode Catalog error] ${msg}`);
    output.show(true);
    void vscode.window.showErrorMessage(`LedgerWell Predict: ${msg}`);
  }
}
