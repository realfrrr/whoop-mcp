# Personal WHOOP Connector — Privacy Notice

Effective 19 December 2026

This is an independently operated, personal-use WHOOP connector, not an official WHOOP product. It is intended for the account owner's own fitness and recovery check-ins, not public enrollment.

## Information accessed and purpose

With the WHOOP member's authorization, the connector reads profile identifiers, body measurements, recovery, sleep, daily cycles/strain and workouts through the WHOOP API. The offline permission enables access-token refresh. The purpose is to answer the owner's requests for personal fitness and recovery analysis; the connector does not modify WHOOP fitness records.

## Processing and storage

The service runs in the owner's Cloudflare Workers account. Authorization tokens are held in the Worker’s per-user Durable Object, and MCP authorization clients, grants, token hashes and related metadata are managed using Cloudflare storage. The connector retrieves fitness records from WHOOP as needed and returns them to the authorized MCP client, such as ChatGPT. That client may process or retain responses under its own privacy settings and policies. The connector is not configured to forward WHOOP webhooks to other destinations, and its Worker telemetry is configured off. Infrastructure providers may nevertheless process operational metadata according to their own policies.

The public source repository contains code and configuration, not WHOOP credentials or fitness records. The WHOOP client credentials are configured as Worker secrets, separate from the repository.

## Disconnecting and retention

The member can revoke authorization through WHOOP's connected-app controls or request disconnection through the connector. The connector is designed to remove its stored WHOOP tokens and related MCP grants upon disconnection, and to revoke expired connections when no active MCP grants remain. Revoking access does not delete records held by WHOOP or previously retained by a separate authorized client.

The app's registered developer contact handles administrative or privacy questions. This notice describes the personal sandbox configuration and is not a claim of independent security certification.
