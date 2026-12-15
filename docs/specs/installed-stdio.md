# Installed stdio servers

Local executable is the default registration source. A generic registration
records an absolute executable, an argument vector, credential mode and
encrypted environment values. The optional HPE MSA preset supplies its own
command arguments, configuration adapter and curated tool list.

Enable approves the command independently of tool grants. Explicit administrator
discovery can then import names with empty role lists. Discovery preserves any
existing grants. Agent discovery intersects the upstream list with the caller's
grants and returns input schemas. Direct calls check the current grant and pass
arguments through to the approved child. Global mode uses the shared record.
Per-user mode requires the caller's record and adds shared values without
overrides. Discovery and calls use fresh processes in private working directories.

The management acceptance test TestInstalledStdioWithIndependentToolAndEnvironment
uses an unrelated Go server with a parameterized inventory tool. The initial
implementation refused Enable with HTTP 422. The regression exercises command
approval, discovery before and after approval, role grants, call arguments,
shared and personal values, and refusal for a missing owner or ungranted tool.
