# MCP Client Configurations

Every JSON block below is strict RFC 8259 JSON validated automatically by `tests/docs_parity_suite.rs`. Adjust binary and sample directory paths to match your local installation.

Windows examples use `C:\Tools\Void-Reverse-MCP\void-reverse-mcp.exe` and `C:\Samples`. Linux/macOS examples can substitute `/usr/local/bin/void-reverse-mcp` and `/srv/samples`.

For Streamable HTTP configs, start the server first:

```bash
export VOID_MCP_AUTH_TOKEN="replace-with-64-char-hex-token"
void-reverse-mcp --http 127.0.0.1:8765 --read-only --allow-dir /srv/samples --no-gui-bridge
```

## 1. Claude Desktop

Config file location:

- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`

### Standard (`stdio`, read-write + live GUI bridge)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

### Hardened (`stdio`, `--read-only` + `--allow-dir` + no GUI bridge)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples",
        "--no-gui-bridge",
        "--log-level",
        "warn"
      ]
    }
  }
}
```

## 2. Claude Code

### CLI registration (`stdio`)

```bash
claude mcp add void-reverse -- /usr/local/bin/void-reverse-mcp --stdio
```

### CLI registration (hardened `stdio`)

```bash
claude mcp add void-reverse -- /usr/local/bin/void-reverse-mcp --stdio --read-only --allow-dir /srv/samples --no-gui-bridge
```

### CLI registration (Streamable HTTP)

```bash
claude mcp add --transport http void-reverse http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer ${VOID_MCP_AUTH_TOKEN}"
```

### Project `.mcp.json` (`stdio`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "/usr/local/bin/void-reverse-mcp",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

### Project `.mcp.json` (hardened `stdio`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "/usr/local/bin/void-reverse-mcp",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "/srv/samples",
        "--no-gui-bridge"
      ]
    }
  }
}
```

### Project `.mcp.json` (Streamable HTTP)

```json
{
  "mcpServers": {
    "void-reverse": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer ${VOID_MCP_AUTH_TOKEN}"
      }
    }
  }
}
```

## 3. Antigravity

Config file location: `~/.gemini/antigravity/mcp_config.json` (or Windows `%USERPROFILE%\.gemini\antigravity\mcp_config.json`).

### Standard (`stdio`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

### Hardened (`stdio`, `--read-only` + `--allow-dir`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples",
        "--no-gui-bridge"
      ],
      "env": {
        "VOID_MCP_NO_GUI_BRIDGE": "1"
      }
    }
  }
}
```

### Streamable HTTP

```json
{
  "mcpServers": {
    "void-reverse": {
      "serverUrl": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-64-char-hex-token"
      }
    }
  }
}
```

## 4. Cursor

Config file location: `.cursor/mcp.json` (workspace) or `~/.cursor/mcp.json` (global).

### Standard (`stdio`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

### Hardened (`stdio`, `--read-only` + `--allow-dir`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples",
        "--no-gui-bridge"
      ]
    }
  }
}
```

### Streamable HTTP

```json
{
  "mcpServers": {
    "void-reverse": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-64-char-hex-token"
      }
    }
  }
}
```

## 5. Windsurf

Config file location: `~/.codeium/windsurf/mcp_config.json`.

### Standard (`stdio`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

### Hardened (`stdio`, `--read-only` + `--allow-dir`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples",
        "--no-gui-bridge"
      ]
    }
  }
}
```

### Streamable HTTP

```json
{
  "mcpServers": {
    "void-reverse": {
      "serverUrl": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-64-char-hex-token"
      }
    }
  }
}
```

## 6. VS Code

Config file location: `.vscode/mcp.json` (workspace). Note that VS Code uses top-level `"servers"`, not `"mcpServers"`.

### Standard (`stdio`)

```json
{
  "servers": {
    "void-reverse": {
      "type": "stdio",
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

### Hardened (`stdio`, `--read-only` + `--allow-dir`)

```json
{
  "servers": {
    "void-reverse": {
      "type": "stdio",
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples",
        "--no-gui-bridge"
      ]
    }
  }
}
```

### Streamable HTTP (with secret input prompt)

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "void_mcp_token",
      "description": "Bearer token passed to void-reverse-mcp --auth-token",
      "password": true
    }
  ],
  "servers": {
    "void-reverse": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer ${input:void_mcp_token}"
      }
    }
  }
}
```

## 7. Zed

Config file location:

- Linux: `~/.config/zed/settings.json`
- macOS: `~/.config/zed/settings.json`
- Windows: `%APPDATA%\Zed\settings.json`

### Standard (`stdio`)

```json
{
  "context_servers": {
    "void-reverse": {
      "source": "custom",
      "command": "/usr/local/bin/void-reverse-mcp",
      "args": [
        "--stdio"
      ],
      "env": {}
    }
  }
}
```

### Hardened (`stdio`, `--read-only` + `--allow-dir`)

```json
{
  "context_servers": {
    "void-reverse": {
      "source": "custom",
      "command": "/usr/local/bin/void-reverse-mcp",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "/srv/samples",
        "--no-gui-bridge"
      ],
      "env": {
        "VOID_MCP_NO_GUI_BRIDGE": "1"
      }
    }
  }
}
```

## Preloading a Binary and Project on Startup

Any `stdio` client config can preload one or more binaries (and an optional `.vrev` / `.voidproj` project into the first session) so the agent starts with an active session immediately:

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--open",
        "C:\\Samples\\target.exe",
        "--project",
        "C:\\Samples\\target.vrev",
        "--allow-dir",
        "C:\\Samples"
      ]
    }
  }
}
```
