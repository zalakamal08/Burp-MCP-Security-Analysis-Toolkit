# OpenCode CLI Integration Guide

> **Audience:** Security researchers who want to use this toolkit with [OpenCode CLI](https://opencode.ai) instead of Claude Code.  
> This guide covers every step end-to-end: what to do inside Burp Suite, how to wire up the MCP connection, and how to run analysis sessions with OpenCode.

---

## Table of Contents

1. [How the Architecture Works](#1-how-the-architecture-works)
2. [Step 1 — Set Up Burp Suite MCP Server](#2-step-1--set-up-burp-suite-mcp-server)
3. [Step 2 — Install OpenCode CLI](#3-step-2--install-opencode-cli)
4. [Step 3 — Choose a Connection Method](#4-step-3--choose-a-connection-method)
   - [Method A: Remote SSE (Recommended — No Caddy, No JAR)](#method-a-remote-sse-recommended)
   - [Method B: STDIO via mcp-proxy.jar (Caddy Required)](#method-b-stdio-via-mcp-proxyjar-caddy-required)
5. [Step 4 — Configure OpenCode](#5-step-4--configure-opencode)
6. [Step 5 — Launch and Verify](#6-step-5--launch-and-verify)
7. [Step 6 — Running the Toolkit with OpenCode](#7-step-6--running-the-toolkit-with-opencode)
8. [Differences from Claude Code](#8-differences-from-claude-code)
9. [Troubleshooting](#9-troubleshooting)

---

## 1. How the Architecture Works

```
┌─────────────────────────────────────────────────────────────┐
│                    YOUR MACHINE                              │
│                                                             │
│  ┌─────────────┐    MCP/SSE     ┌──────────────────────┐   │
│  │   OpenCode  │◄──────────────►│  Burp Suite          │   │
│  │     CLI     │  port 9876     │  (MCP Server ext.)   │   │
│  └─────┬───────┘                └──────────────────────┘   │
│        │                                                     │
│        │  reads skill files from disk                       │
│        ▼                                                     │
│  ┌─────────────┐                                            │
│  │  skills/    │  scope.yaml   output/                      │
│  │  SKILL-*.md │                                            │
│  └─────────────┘                                            │
└─────────────────────────────────────────────────────────────┘
```

**Key insight:** OpenCode supports **remote MCP** (connects directly to a URL) so you can skip the Caddy reverse proxy and `mcp-proxy.jar` entirely. This is the simplest setup.

If you prefer the original STDIO proxy approach (for compatibility reasons), Method B below covers that too.

---

## 2. Step 1 — Set Up Burp Suite MCP Server

This must be done before anything else. The following steps apply to **both Windows and macOS/Linux**.

### 2.1 Install the MCP Server Extension

1. Open **Burp Suite** (Community or Professional)
2. Go to **Extensions** tab → **BApp Store**
3. Search for **`MCP Server`**
4. Click **Install**

After installation, a new **MCP** tab appears in the top navigation bar.

### 2.2 Enable and Configure the Server

1. Click the **MCP** tab in Burp's navigation bar
2. In the **Server Configuration** section:
   - Check **Enabled** ✓
   - Verify port is **`9876`** (default — leave unchanged)
   - Keep host as **`127.0.0.1`** (localhost only, for security)
3. *(Optional)* Check **"Enable tools that can edit your config"** only if you want OpenCode to be able to modify Burp's scope/settings

> **Security note:** Keeping the server on `127.0.0.1:9876` ensures it is only accessible from your local machine. Never bind it to `0.0.0.0`.

### 2.3 Verify the MCP Server is Running

The MCP tab should show status as **Running**. You can also confirm using PowerShell:

```powershell
# Windows
Test-NetConnection -ComputerName 127.0.0.1 -Port 9876
# Should show TcpTestSucceeded : True
```

```bash
# macOS / Linux
curl -s http://127.0.0.1:9876 | head -5
# Should return some HTTP response (not "connection refused")
```

### 2.4 Export mcp-proxy.jar (Method B only)

> Skip this if you are using **Method A (SSE)** below.

1. In the **MCP** tab, look for the **"Export mcp-proxy.jar"** or **"Install"** button
2. Save the JAR file to:
   - **Windows:** `%USERPROFILE%\.burp-mcp-extension\mcp-proxy.jar`
   - **macOS/Linux:** `~/.burp-mcp-extension/mcp-proxy.jar`

### 2.5 Capture Traffic First

Before running any analysis, you need HTTP traffic in Burp:

1. Set your browser proxy to `127.0.0.1:8080` (Burp's default)
2. Browse the target application — log in, navigate around, perform key actions
3. Confirm requests appear in **Proxy → HTTP history**

---

## 3. Step 2 — Install OpenCode CLI

### Windows

```powershell
# Option 1: npm (requires Node.js)
npm install -g opencode-ai

# Option 2: Scoop
scoop install opencode

# Option 3: Chocolatey
choco install opencode
```

### macOS / Linux

```bash
# npm
npm install -g opencode-ai

# Or via Homebrew (macOS)
brew install opencode
```

### Verify Installation

```bash
opencode --version
```

### Connect an AI Model

OpenCode supports many providers. Run once to set up your preferred model:

```bash
opencode
# Then inside the TUI type:
/connect
# Follow prompts to authenticate (Anthropic, OpenAI, Google, etc.)
```

> **Tip:** You can use any supported model — Claude, GPT-4, Gemini, etc. The toolkit methodology is model-agnostic; it lives in the skill `.md` files that OpenCode reads.

---

## 4. Step 3 — Choose a Connection Method

OpenCode supports **two connection modes** for MCP servers. Choose one:

| | Method A: Remote SSE | Method B: STDIO via mcp-proxy.jar |
|---|---|---|
| **Simplicity** | ✅ Easiest | Moderate |
| **Caddy required** | ❌ No | ✅ Yes |
| **mcp-proxy.jar required** | ❌ No | ✅ Yes |
| **Works on Windows** | ✅ Yes | ✅ Yes |
| **Origin header issue** | ⚠️ May need Caddy if Burp blocks direct access (see note) | ✅ Handled by Caddy |

> **Origin header note:** Depending on your Burp MCP extension version, direct SSE connections may be blocked if Burp validates the `Origin` header. If Method A fails with a `403` or connection refused, fall back to Method B.

---

## 5. Step 4 — Configure OpenCode

OpenCode reads its configuration from `opencode.json`. This file can be:

- **Global:** `~/.config/opencode/opencode.json` (Windows: `%USERPROFILE%\.config\opencode\opencode.json`)
- **Project-local:** `opencode.json` in this repository root ← **recommended for per-project config**

---

### Method A: Remote SSE (Recommended)

Create or edit `opencode.json` in the repository root:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "burp": {
      "type": "remote",
      "url": "http://127.0.0.1:9876/sse",
      "enabled": true
    }
  }
}
```

> **Note:** Some Burp MCP versions expose `/sse` and some expose `/mcp`. Try `http://127.0.0.1:9876/sse` first. If that fails, try `http://127.0.0.1:9876/mcp`.

No Caddy, no JAR — that's it for the MCP config.

---

### Method B: STDIO via mcp-proxy.jar (Caddy Required)

This method mirrors the original Claude Code setup exactly.

#### Step B-1: Start Caddy

**Windows** — Open a separate terminal and run:

```powershell
# Start Caddy (keep this terminal open)
caddy start --config "$env:APPDATA\caddy\Caddyfile"
```

**macOS/Linux:**

```bash
caddy start --config ~/.config/caddy/Caddyfile
```

> The `Caddyfile` listening on port 9877 was created by `install.ps1` / `install.sh`. It proxies `9877 → 9876` and strips the `Origin` header.

#### Step B-2: Configure opencode.json

**Windows — create `opencode.json` in the repo root:**

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "burp": {
      "type": "local",
      "command": [
        "java",
        "-jar",
        "C:/Users/YOUR_USERNAME/.burp-mcp-extension/mcp-proxy.jar",
        "--",
        "http://localhost:9877/mcp"
      ],
      "enabled": true
    }
  }
}
```

**macOS/Linux — create `opencode.json` in the repo root:**

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "burp": {
      "type": "local",
      "command": [
        "java",
        "-jar",
        "/Users/YOUR_USERNAME/.burp-mcp-extension/mcp-proxy.jar",
        "--",
        "http://localhost:9877/mcp"
      ],
      "enabled": true
    }
  }
}
```

> **Replace `YOUR_USERNAME`** with your actual username.  
> **Find your Java path:**  
> - Windows: `where.exe java` in PowerShell  
> - macOS/Linux: `which java`  
> If Java is not found, run `install.ps1` (Windows) or `install.sh` (macOS) — they will install JDK 17.

---

## 6. Step 5 — Launch and Verify

### If using Method A (SSE)

Just launch OpenCode from the repo root:

```powershell
# Windows
cd "C:\path\to\Burp-MCP-Security-Analysis-Toolkit"
opencode

# macOS/Linux
cd ~/path/to/Burp-MCP-Security-Analysis-Toolkit
opencode
```

### If using Method B (STDIO + Caddy)

1. **Start Caddy** in a separate terminal (see Step B-1 above) — keep it running
2. **Launch OpenCode** in the repo root:
   ```powershell
   opencode
   ```

### Verify MCP Connection

Inside the OpenCode TUI, type:

```
/mcp
```

You should see `burp` listed as a connected server with status `connected`. If it shows an error, see the [Troubleshooting](#9-troubleshooting) section.

---

## 7. Step 6 — Running the Toolkit with OpenCode

Once connected, you use the **same commands** as described in `CLAUDE.md`. OpenCode reads the same skill files from the `skills/` directory.

### First-time setup

```bash
# Copy the scope template and edit it for your engagement
# Windows:
Copy-Item templates\scope-template.yaml scope.yaml
notepad scope.yaml

# macOS/Linux:
cp templates/scope-template.yaml scope.yaml
nano scope.yaml
```

### Workflow Commands

Type these inside the OpenCode TUI chat:

```
load scope
```
→ Validates `scope.yaml`, displays target summary

```
triage
```
→ Queries Burp traffic, classifies endpoints by risk/interest

```
analyze idor
```
→ Runs IDOR indicator scan using `skills/SKILL-idor-testing.md`

```
analyze all
```
→ Runs all enabled indicators from `scope.yaml`

```
report
```
→ Generates `output/report.md` — the consolidated findings report

```
full scan
```
→ Runs all phases (triage → analyze all → report) in sequence

### Auto-loaded Instructions (AGENTS.md)

This repo includes `AGENTS.md` — the OpenCode equivalent of `CLAUDE.md`. OpenCode automatically reads `AGENTS.md` from the project root when you start it, so the full security testing methodology, command definitions, and skill loading protocol are pre-loaded into every session **without any manual steps**.

You do not need to use `/context` or paste any instructions. Just run `opencode` from the repo root and the agent is already briefed.

### Manual skill loading (if needed)

If you want to force-reload a specific skill mid-session, use OpenCode's `/context` command:

```
/context skills/SKILL-burp-mcp.md
/context skills/SKILL-endpoint-triage.md
triage
```

---

## 8. Differences from Claude Code

| Aspect | Claude Code | OpenCode CLI |
|--------|-------------|-------------|
| **Persistent instructions** | `CLAUDE.md` (auto-loaded) | `AGENTS.md` (auto-loaded) |
| **Config file** | `~/.claude.json` | `opencode.json` (project root or `~/.config/opencode/`) |
| **MCP config format** | `{ "mcpServers": { "burp": { "command": ..., "args": [...] } } }` | `{ "mcp": { "burp": { "type": "local"/"remote", "command": [...] } } }` |
| **Remote MCP support** | No (needs mcp-proxy.jar for SSE->STDIO bridge) | Yes -- connect directly to `http://127.0.0.1:9876/sse` |
| **STDIO proxy needed** | Always | Only if SSE direct fails |
| **Model locked to** | Claude (Anthropic only) | Any -- Claude, GPT-4, Gemini, local models |
| **Auto-loads instructions** | CLAUDE.md | AGENTS.md |
| **Launcher** | `./launch.sh` or `.\launch.ps1` | Run `opencode` directly (optionally after starting Caddy) |
| **Load skill files** | Defined in CLAUDE.md protocol | Same protocol, defined in AGENTS.md |

---

## 9. Troubleshooting

### MCP server shows as disconnected / "burp" not in /mcp list

1. Confirm Burp Suite is **open** and the MCP extension is **enabled** (MCP tab → Enabled checkbox)
2. Test the port is open:
   ```powershell
   # Windows
   Test-NetConnection -ComputerName 127.0.0.1 -Port 9876
   ```
3. If using Method A, try the alternate URL: change `/sse` to `/mcp`
4. If Burp shows the server as running but OpenCode can't connect, fall back to Method B (STDIO + Caddy)

---

### `java` not found when using Method B

```powershell
# Windows — find Java
where.exe java

# If not found, install JDK 17 with winget:
winget install EclipseAdoptium.Temurin.17.JDK

# Then use the full path in opencode.json, e.g.:
# "C:/Program Files/Eclipse Adoptium/jdk-17.0.x/bin/java.exe"
```

---

### Caddy fails to start (Method B)

```powershell
# Check if port 9877 is already in use
netstat -ano | findstr :9877

# Kill the blocking process (replace PID with the number from above)
taskkill /PID <PID> /F

# Try starting Caddy again
caddy start --config "$env:APPDATA\caddy\Caddyfile"
```

---

### OpenCode returns "No tools available from MCP server"

- Burp's MCP server is running but no traffic has been captured yet
- Browse the target with Burp's proxy enabled, then retry

---

### `opencode` command not found after npm install

```powershell
# Windows — ensure npm global bin is in PATH
$npmGlobal = npm config get prefix
$env:PATH += ";$npmGlobal"

# Or add permanently:
[System.Environment]::SetEnvironmentVariable(
  "PATH",
  "$env:PATH;$npmGlobal",
  "User"
)
```

---

### 403 Forbidden when using Method A (direct SSE)

Burp MCP validates the `Origin` header and rejects requests from non-browser sources. Use **Method B** with Caddy, which strips the `Origin` header before forwarding to Burp.

---

## Quick Reference Card

```
BURP SETUP (one-time):
  1. Extensions → BApp Store → Install "MCP Server"
  2. MCP tab → Enabled ✓ → Port: 9876
  3. Route browser traffic through 127.0.0.1:8080

OPENCODE CONFIG (opencode.json in repo root):
  Method A — Direct SSE:
    { "mcp": { "burp": { "type": "remote", "url": "http://127.0.0.1:9876/sse", "enabled": true } } }

  Method B — STDIO via JAR + Caddy:
    { "mcp": { "burp": { "type": "local", "command": ["java","-jar","<path>/mcp-proxy.jar","--","http://localhost:9877/mcp"], "enabled": true } } }

LAUNCH:
  opencode               (Method A — just this)
  caddy start ...        (Method B — run first, then opencode)

COMMANDS INSIDE OPENCODE:
  /mcp                   → verify burp is connected
  /context skills/SKILL-burp-mcp.md   → load skill
  load scope             → validate scope.yaml
  triage                 → classify endpoints
  analyze all            → run all indicators
  report                 → generate report.md
```
