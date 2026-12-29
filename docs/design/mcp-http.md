# OAuth-protected Send MCP over HTTP

The HTTP adapter serves MCP revision `2026-07-28` and publishes OAuth Protected
Resource Metadata (RFC 9728). It accepts audience-bound access tokens via the
Authorization header and uses RFC 7662 introspection at the configured
authorization server. The adapter matches each validated subject and OAuth
client ID to a local Send agent profile. Send's Profile E delegation determines
which tools and operations are available to that profile.

Build with `npm run build`. Configure an existing OAuth authorization server
to issue an access token with the resource URL as its audience and scope
`send:mcp`. Configure its introspection endpoint to return `active`, `sub`,
`client_id`, `aud`, `exp`, and `scope` for the resource-server client.
Create the profile and its delegation using the Send CLI.

Example resource configuration

```json
{
  "resource": "https://agent.example/mcp",
  "authorizationServer": "https://auth.example",
  "introspectionEndpoint": "https://auth.example/oauth/introspect",
  "introspectionClientId": "send-resource",
  "baseDir": "/srv/send/profiles",
  "grants": [
    {
      "subject": "operations-agent",
      "clientId": "operations-client",
      "profile": "operations",
      "fileRoot": "/srv/send/exchange/operations"
    }
  ]
}
```

Create the profile and file directories with access restricted to the service
identity. Give each profile a dedicated exchange directory outside the profile
directory. Set `SEND_MCP_INTROSPECTION_SECRET` in the service environment and run
`node deploy/container/mcp-agent.mjs /path/to/config.json`. Expose the loopback
listener through an HTTPS reverse proxy at the configured resource URL. Route
both the resource path and `/.well-known/oauth-protected-resource/mcp` to that
listener. Forward the MCP version and method headers and keep the Authorization
header out of proxy logs.

The HTTP adapter uses single JSON responses. Local clients can use the packaged
stdio transport with either the modern request metadata or a 2025 handshake.

## Organization policy for document delivery

Set `SORANE_SEND_DELIVERY_AUTHZEN_ENDPOINT` to the PDP's HTTPS Access Evaluation
endpoint and supply its PEP credential as `SORANE_SEND_DELIVERY_AUTHZEN_TOKEN`
in the server environment. Both settings are required to enable the policy.
For monban, register a dedicated PEP client and use its configured PEP API key.
These settings apply to the HTTP and stdio transports.

After checking the delegation, recipient manifest and any required human
approval, `send_deliver_document` asks the PDP for a fresh decision before
sealing or submitting the draft. The evaluation contains:

| AuthZEN field | Value |
|---|---|
| Subject | `workload`, with the delegated agent DID and its verified `principal_did` |
| Action | `send_deliver_document` |
| Resource | `send-recipient`, with the pinned recipient DID |
| Context | The draft's `document_kind`, plus the verified OAuth caller's issuer, subject and client ID for HTTP calls |

The evaluation JSON excludes the message body, document contents, caller
credentials and human approval proof. The document kind describes the requested operation and is
subject to any payload constraints in the delegation. Denial or an unusable
PDP response blocks delivery and is recorded in the Send audit log. Retries
also obtain a fresh decision, including when the draft already has a prepared
envelope.
