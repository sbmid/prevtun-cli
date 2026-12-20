# Prevtun CLI

Expose your `localhost` web demos (HTTP & WebSocket/HMR) to `*.demopages.cv` or `*.demopages.loc.cc` in seconds.

## Requirements

- Node.js `>= 22.0.0`
- A tunnel token created at [https://prevtun.com](https://prevtun.com)

## Usage

```bash
npx prevtun 3000 --token <YOUR_TUNNEL_TOKEN>
```

### Options

- `--token, -t`: Tunnel token from the Prevtun dashboard (or `PREVTUN_TOKEN` env var)
- `--server, -s`: Control plane URL (default: `https://prevtun.com`)
- `--host, -H`: Local target host (default: `127.0.0.1`)
- `--help, -h`: Show help

## Features

- Forwards both HTTP/HTTPS requests and WebSocket connections (Vite/Next.js HMR, realtime apps)
- Stays connected while your local dev server restarts
- Automatic exponential-backoff reconnect on network drops
