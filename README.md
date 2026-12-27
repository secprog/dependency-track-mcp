# Dependency-Track MCP Server

Use this [Model Context Protocol](https://modelcontextprotocol.io/) server to manage OWASP Dependency-Track projects, inspect dependencies, triage findings and exchange CycloneDX documents.

## Choose a version

| Dependency-Track server | MCP branch | GitHub release |
| --- | --- | --- |
| **v5** (targets 5.2.x) | [main](https://github.com/secprog/dependency-track-mcp/tree/main) | [v5.0.0](https://github.com/secprog/dependency-track-mcp/releases/tag/v5.0.0) |
| **v4** | [dependencytrack-v4-mcp](https://github.com/secprog/dependency-track-mcp/tree/dependencytrack-v4-mcp) | [v4.0.0](https://github.com/secprog/dependency-track-mcp/releases/tag/v4.0.0) |

Choose the branch that matches your API server. Release numbers identify the MCP package. Upgrading the MCP does not migrate a Dependency-Track database.

## Moving an MCP client to v5

This branch targets the [5.2.x server](https://github.com/DependencyTrack/dependency-track/tree/5.2.x). The server exposes both REST v1 and REST v2. Set `DEPENDENCY_TRACK_URL` to the API server's base URL, including any reverse-proxy path, **without** an `/api` suffix. The client selects the appropriate route and sends the configured API key in the `X-Api-Key` header for authenticated requests. Use `get_version` to check the backend, then refresh your MCP tool catalog.

For the backend cutover, follow the [upstream migration guide](https://github.com/DependencyTrack/dependency-track/blob/5.2.x/V5_MIGRATION.md), [v4 data migration procedure](https://dependencytrack.github.io/docs/next/guides/administration/migrating-from-v4/) and [API changes](https://dependencytrack.github.io/docs/next/reference/api/v5-breaking-changes/). Pin a specific v5 API server image. The bundled v4 image has no v5 equivalent. When [running both versions](https://dependencytrack.github.io/docs/next/guides/administration/running-v4-and-v5-in-parallel/), use separate MCP processes, URLs and keys.

### Tool changes

| Workflow | How to call it on v5 |
| --- | --- |
| List results | Pass `page` and `page_size` to numbered tools. Check `total` for more results, especially for teams, findings and affected projects. Unknown vulnerabilities return an empty affected-project page. |
| Search | `search` returns the first page per resource with separate pagination and errors. Continue with the individual search tools. Searches use server filters without Lucene fuzzy matching. `search_services` requires `project_uuid`. |
| Find components | `search_components`, `find_component_by_hash` and `find_component_by_purl` use REST v2. Pass the opaque `next_page_token` back as `page_token` until absent or null. `total_type=AT_LEAST` indicates a lower bound. PURL matching uses a prefix. A component UUID identifies one owning project. |
| Projects | Use `list_project_properties` and `get_project_children` for related records. `clone_project` returns the new `project.uuid` and accepts `version_is_latest`. Omit classifier instead of sending `NONE`. Project property updates change values only. |
| Findings and policies | Read `vulnerability.cwes` as objects containing `cweId` and `name`. Use `is_kev` or `get_vulnerability_kev_assertions` for known exploitation. Analysis requires `VULNERABILITY_ANALYSIS`. For CEL policy conditions provide `violation_type` and send the full condition on updates. |
| BOM and VEX | Provide raw CycloneDX text. The tools handle Base64 or multipart uploads. Poll `check_bom_processing` with the returned token and check `status` for failures. Additional vulnerability read permissions are required for `withVulnerabilities` and `vdr`. For VEX use `export_project_vex`. |
| Notifications | Discover `extension_name` using `list_notification_publisher_extensions`. Create rules with `publisher_uuid` and `scope`, then configure or enable them through `update_notification_rule`. Scheduled rules require `notify_on`. Use `filter_expression` for CEL and review v5 notification templates. `test_notification_publisher` takes a rule UUID. SMTP testing checks connectivity. |
| Credentials | Supply a managed `password_secret_name` when configuring authenticated repositories. The `ENCRYPTEDSTRING` property type and `VIEW_BADGES` permission were removed upstream. Badges must be enabled server-side. |

Removed tools: `reindex_search`, `search_vulnerable_software`, `list_osv_ecosystems`, `list_inactive_osv_ecosystems`, `restore_default_templates`, `validate_bom` and `get_current_user`. For mirror status use `get_latest_vuln_data_source_mirror_run`. For the configured team key use `get_current_team`. Validate CycloneDX input before uploading it.

## Installation

Use Python 3.10+ and an isolated virtual environment. Install from this branch or download the matching wheel from the releases above.

```bash
git clone --branch main https://github.com/secprog/dependency-track-mcp.git
cd dependency-track-mcp
python -m pip install .
```

## Configuration

### Security Warning ⚠️ - OAuth 2.1 Required

**This MCP server requires OAuth 2.1 bearer token authentication** as specified in the [MCP Authorization Specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).

All requests must include a valid OAuth 2.1 bearer token:
```
Authorization: Bearer <your_oauth2_token>
```

Follow these security best practices:

- **Configure OAuth 2.1 issuer** - Set `MCP_OAUTH_ISSUER` to your OAuth provider
- **Never commit API keys** - Use environment variables or an environment file based on [.env.example](.env.example) (already ignored by [.gitignore](.gitignore))
- **Use HTTPS only** - Always connect to Dependency Track over HTTPS with valid certificates
- **Minimal scopes** - Request only the scopes your use case needs
- **Rotate credentials** - Change API keys and tokens periodically
- **Secure client configs** - Restrict file permissions on MCP client configuration files

📖 See [KEYCLOAK_SETUP.md](KEYCLOAK_SETUP.md) and [.env.example](.env.example) for OAuth 2.1 setup and configuration examples.

### Environment Variables

Set the following environment variables:

```bash
# OAuth 2.1 Authorization (REQUIRED)
export MCP_OAUTH_ISSUER=https://auth.example.com
export MCP_OAUTH_JWKS_URL=https://auth.example.com/.well-known/jwks.json  # Optional (auto-derived if omitted)
export MCP_OAUTH_AUDIENCE=dependency-track-mcp  # Optional
export MCP_OAUTH_REQUIRED_SCOPES="read:projects read:vulnerabilities"  # Optional
export MCP_OAUTH_RESOURCE_URI=https://your-mcp-host.example.com/mcp  # Optional

# Dependency Track Backend (for server-to-API auth only)
export DEPENDENCY_TRACK_URL=https://dependency-track.example.com
export DEPENDENCY_TRACK_API_KEY=your-dtrack-api-key

# Optional
export DEPENDENCY_TRACK_TIMEOUT=30
export DEPENDENCY_TRACK_VERIFY_SSL=true
export DEPENDENCY_TRACK_MAX_RETRIES=3

# Server Settings (HTTPS by default)
export MCP_SERVER_HOST=0.0.0.0
export MCP_SERVER_PORT=9000
export MCP_SERVER_TLS_CERT="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
export MCP_SERVER_TLS_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
export MCP_SERVER_TLS_CA_CERTS="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"  # Optional
export MCP_SERVER_TLS_KEYFILE_PASSWORD=your_password  # Optional
```

Or create an environment file based on [.env.example](.env.example).

### OAuth 2.1 Setup

1. **Configure your OAuth provider** to support OpenID Connect with JWT tokens
2. **Publish JWKS endpoint** for token signature verification
3. **Set token claims** to include `sub`, `iat`, `exp`, and `scope` or `scopes`
4. **Use HTTPS** for all OAuth endpoints
5. **Set appropriate token lifetime** (e.g., 1 hour)

### Getting a Dependency Track API Key

The API key is used for **server-to-API authentication only** and is not exposed to MCP clients.

1. Log in to Dependency Track as an administrator
2. Navigate to Administration > Access Management > Teams
3. Select or create a team
4. Generate a new API key for the team
5. Copy the key (it won't be shown again)
6. Store it in `DEPENDENCY_TRACK_API_KEY` environment variable

## Usage

### Running the Server

```bash
# Using the installed entry point
dependency-track-mcp

# Or run directly
python -m dependency_track_mcp.main
```

This starts a FastAPI server with OAuth 2.1 JWT authentication and mounts the MCP endpoint at `/mcp`. If TLS certs are provided, it serves HTTPS. HTTP is only allowed when `MCP_DEV_ALLOW_HTTP=true`.

### HTTP Endpoints

- `/mcp` - MCP protocol endpoint (protected by OAuth 2.1 Bearer tokens)
- `/.well-known/oauth-protected-resource` - OAuth resource metadata (RFC 8707)
- `/health` - Health check

### Configuration for Production

Required environment variables (or an environment file based on [.env.example](.env.example)):

```bash
# OAuth 2.1 (required)
MCP_OAUTH_ISSUER=https://keycloak.example.com/realms/mcp
MCP_OAUTH_AUDIENCE=mcp-api

# TLS certificates (required for HTTPS)
MCP_SERVER_TLS_CERT="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
MCP_SERVER_TLS_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"

# Dependency Track backend
DEPENDENCY_TRACK_URL=https://dtrack.example.com
DEPENDENCY_TRACK_API_KEY=your-api-key
```

### Local Development

For local development with HTTP (never use in production):

```bash
# Enable HTTP for local testing
MCP_DEV_ALLOW_HTTP=true
MCP_OAUTH_ISSUER=http://localhost:8083/realms/mcp
DEPENDENCY_TRACK_URL=http://localhost:8081
```

See [KEYCLOAK_SETUP.md](KEYCLOAK_SETUP.md) for setting up local Keycloak.

### Quick Start Script

If you prefer a simple launcher with environment-file validation, use [start_services.py](start_services.py).

### Client Configuration (HTTP transport)

Point your MCP client at the HTTP endpoint and include a Bearer token:

- MCP endpoint: `https://<host>:<port>/mcp` (use `http://` only when `MCP_DEV_ALLOW_HTTP=true`)
- Authorization header: `Authorization: Bearer <oauth2_token>`

**Security Notes**:
- The Dependency Track API key is stored server-side only (not exposed to clients)
- OAuth tokens are transmitted at runtime (not stored in config)
- TLS certificates can be provided as PEM content (use `\n` for newlines)
- Restrict file permissions on any client config that includes secrets

## MCP Scopes

The following scope names describe tool groups. Use a least-privilege Dependency-Track API key and restrict access to the MCP endpoint. Tool tags alone do not enforce per-tool authorization.

### Core SCA Operations

| Scope | Description |
|-------|-------------|
| `read:projects` | List and view projects |
| `write:projects` | Create, update, and delete projects |
| `read:components` | List and view components |
| `write:components` | Create/update components |
| `read:vulnerabilities` | View vulnerabilities and findings |
| `write:vulnerabilities` | Create, update, delete vulnerabilities |
| `write:analysis` | Record analysis decisions (triage) |
| `read:metrics` | View security metrics |
| `read:policies` | View policy violations |
| `write:policies` | Create/update policies |
| `upload:bom` | Upload SBOM files |
| `upload:vex` | Upload VEX documents |
| `search` | Search functionality |

### Reference Data

| Scope | Description |
|-------|-------------|
| `read:licenses` | List and view licenses |
| `write:licenses` | Create/update license groups |
| `read:tags` | List and view tags |
| `write:tags` | Create/update tags |
| `read:services` | List and view services |
| `write:services` | Create/update services |
| `read:repositories` | List and view repositories |
| `write:repositories` | Create/update repositories |
| `read:cwe` | View CWE reference data |

### Administration (Fine-Grained)

| Scope | Description |
|-------|-------------|
| `read:teams` | List and view teams |
| `write:teams` | Create, update, delete teams |
| `manage:api-keys` | Generate, regenerate, delete API keys |
| `read:users` | List and view users |
| `write:users` | Create, update, delete users |
| `manage:user-teams` | Add/remove users from teams |
| `read:permissions` | List permissions |
| `write:permissions` | Grant/revoke permissions |
| `read:acl` | View access control mappings |
| `write:acl` | Manage access control mappings |
| `read:notifications` | List notification publishers and rules |
| `write:notification-publishers` | Create/update/delete notification publishers |
| `write:notification-rules` | Create/update/delete notification rules |
| `test:notifications` | Send test notifications |
| `read:ldap` | List LDAP groups |
| `write:ldap` | Manage LDAP team mappings |
| `read:oidc` | Check OIDC availability, list groups |
| `write:oidc` | Manage OIDC groups and mappings |
| `read:config` | List/view configuration properties |
| `write:config` | Update configuration properties |

### System & Integrations

| Scope | Description |
|-------|-------------|
| `system:version` | Version and system info |
| `system:badges` | Project badges |
| `system:calculator` | CVSS calculator |

**Token Scope Claims**: Your OAuth tokens should include scopes in one of these formats:

```
"scope": "read:projects read:vulnerabilities write:analysis"
"scopes": "read:projects read:vulnerabilities write:analysis"
```

## Available tools

Use MCP `tools/list` to inspect the registered tools and input schemas. Tool groups cover projects, components, vulnerabilities, findings, metrics, policies, SBOMs, VEX, search, reference data and administration. The [tool modules](src/dependency_track_mcp/tools) contain the implementations.

## Development

### Setup

```bash
git clone --branch main https://github.com/secprog/dependency-track-mcp.git
cd dependency-track-mcp
pip install -e ".[dev]"
```

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage report
pytest --cov=src/dependency_track_mcp --cov-report=html

# Run specific test categories
pytest -m unit              # Unit tests only
pytest -m integration       # Integration tests only

# Run specific test file
pytest tests/test_client.py

# Run with verbose output
pytest -v

# Run tests matching a pattern
pytest -k "test_oauth"
```

### Code Formatting

```bash
ruff check .
ruff format .
```

## Security

This MCP server implements OAuth 2.1 bearer token authorization as required by the [MCP Specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).

**Key Security Features**:
- 🔐 **OAuth 2.1 Bearer Tokens** - Required per MCP specification
- ✅ **JWT Validation** - Signature, expiration and issuer validation
- 🔒 **HTTPS/TLS** - Certificate verification enabled by default
- 🔑 **Secure API Key Management** - Backend keys via environment variables only
- 🛡️ **Input Validation** - MCP tool argument schemas
- 🚫 **No Token Passthrough** - OAuth tokens not sent to backend
- ⚡ **Retry/Backoff** - Resilient HTTP client with retries

**OAuth 2.1 Requirements**:
- All requests must include valid Bearer token in Authorization header
- Tokens must be valid JWTs with required claims (`sub`, `iat`, `exp`, `scope`/`scopes`)
- Server validates token expiration, issuer and configured audience
- MCP client is responsible for obtaining tokens from OAuth provider
- Token signature verification is performed using JWKS (auto-derived from issuer)

To validate your configuration locally, run [verify_security.py](verify_security.py).

## License

MIT License - see [LICENSE](LICENSE) for details.

## Related Projects

- [OWASP Dependency Track](https://dependencytrack.org/)
- [FastMCP](https://github.com/jlowin/fastmcp)
- [Model Context Protocol](https://modelcontextprotocol.io/)
