The tree `gemini extensions install <dir> --consent` (Gemini CLI 0.71.1) left
under `~/.gemini/extensions/` for an extension that declares one MCP server
and one BeforeTool hook. The four files keep the layout, keys and formatting
the CLI wrote (the enablement file and the install record are its own output,
the manifest and hooks file are copied from the extension's source as they
were); the machine's paths, the extension's name and its description were
replaced by neutral ones (`/home/alice`, `/opt/demo`, `demo-ext`). Tests copy
the tree into a fixture home.
