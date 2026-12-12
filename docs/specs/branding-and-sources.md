# NODE804 branding, themes and registration sources

Authorized by Michael's request for node804.com branding, light/dark modes and
registration from Git repositories or common MCP package sources.

## Observable behavior

- Use the real logo from node804.com/images/node804-logo.png. Base the dark
  palette on the site's CSS: background #050b0a, panels #0b1714/#0e1e1a,
  orange #ff6a32, blue #77c8ff, text #e8f3ef. Provide a complementary light mode.
- Use the site's typefaces, bundled (Latin subset, WOFF2) rather than loaded
  remotely: Space Grotesk variable (@fontsource-variable/space-grotesk 5.3.1)
  and IBM Plex Mono 400/500/600 (@fontsource/ibm-plex-mono 5.3.2). Both are
  SIL OFL 1.1; licenses ship beside them in static/fonts.
- Light, dark and system theme choices work on login and management screens,
  persist in the browser and do not require a frontend build or remote assets.
- The registration flow offers a verified, bundled NODE804 catalog and uvx,
  PyPI/pip, npm/npx, hosted Git repositories, Docker and local executable sources.
- Persist source metadata, version/ref and structured launch/setup plans. Accept
  simple uvx/npx commands as package input; never interpret them through a shell.
- NODE804 presets use actual published package names, which differ from some
  repository names. Do not list the shared toolkit or unrelated apps as servers.
- Git sources accept HTTPS or SSH repository URLs and a ref. Reject credentialed
  HTTP URLs, password-bearing SSH URLs, local/file URLs and shell command strings.
- Saving registration never fetches user-provided URLs, installs packages,
  clones repositories or starts a process. The UI clearly distinguishes a saved
  source from an installed/running integration.
- Preserve old HPE MSA registrations and tests. Generic sources get generic
  configuration/tool-grant screens, not mislabeled HPE MSA forms or grants.
- Generic environment values are editable; secrets are write-only, masked on
  read and encrypted. Blank secret input preserves saved secrets. Fixed shared
  names cannot be overridden by personal configuration.

## Verification

Independent HTTP tests for source registration, validation, persistence, catalog
metadata, generic configuration and legacy compatibility. Browser checks for
both themes, preference persistence, catalog selection and responsive forms.
Run the existing full Go/Python integration check and scans after integration.

These are management capabilities. Runtime installation, OIDC and process
activation are still separate work. Stack decision ADR 0001 remains accepted.
