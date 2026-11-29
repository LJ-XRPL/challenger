# Self-Hosted Challenger Light Relay (`xrpl-light-relay`)

Run your own stateless, untrusted XRPL-to-WebSocket relay in 60 seconds so your phone, browser, and `xrpl.js` apps never depend on a third-party relay.

## 1-Command Setup (Docker)

```sh
curl -fsSL https://raw.githubusercontent.com/LJ-XRPL/challenger/main/deploy/relay/install-relay.sh | sh
```

Or from an existing checkout:

```sh
cd deploy/relay
docker compose up -d --build
```

Verify health:

```sh
curl -s http://127.0.0.1:8080/health
```

## Pairing With Your Own Validator (`challenger` or `rippled`)

Add `--peer <YOUR_NODE_IP>:51235` to `command:` in `docker-compose.yml` so your relay dials your own validator/hub directly over `XRPL/2.3` TLS instead of public hubs.

## Adding HTTPS / WSS (Required for Browser PWAs)

Choose any of:
- **Caddy (automatic Let's Encrypt)**: edit `Caddyfile` with your domain and run `caddy run --config Caddyfile`.
- **Tailscale Serve (private tailnet HTTPS)**: `tailscale serve --bg --https=8446 http://127.0.0.1:8080`.
- **Cloudflare Tunnel**: point a hostname to `http://127.0.0.1:8080` (`xrpl-light-relay` reads `CF-Connecting-IP` from loopback proxies for per-IP rate limiting).

## Using Multiple Relays (Failover & Anti-Censorship)

In the Challenger Light PWA (**Settings & RPC → Transport Relays**), paste comma-separated relay URLs:

```text
https://your-relay-1.example.com, https://your-relay-2.example.com
```

Or in `challenger-light.js` / `challenger-light-xrpl`:

```js
const light = new ChallengerLightClient({
  relays: ["https://your-relay-1.example.com", "https://your-relay-2.example.com"],
});
```
