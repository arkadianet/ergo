# Running a public API behind a reverse proxy

The node's API is made for local use. To let others use it, keep the API on
loopback and put a proxy in front of it. The proxy provides TLS, timeouts and
limits for each client.

[`deploy/nginx/ergo-node.conf`](../deploy/nginx/ergo-node.conf) is a complete
nginx example. `scripts/test-reverse-proxy.py` in the source repository runs
that file and checks the behavior described here.

## Setting it up

1. Keep the default loopback bind and declare the proxy in the node's configuration:

   ```toml
   [api]
   bind = "127.0.0.1:9099"
   local_reverse_proxy = true
   allowed_hosts = ["node.example.com"]
   ```

   Without `local_reverse_proxy`, the node treats every proxied request as a
   local one. Without the host name, it answers `421`.
2. Put your host name and certificate paths in the example. Then install it:

   ```sh
   sudo install -m 0644 deploy/nginx/ergo-node.conf /etc/nginx/conf.d/ergo-node.conf
   sudo nginx -t && sudo systemctl reload nginx
   ```

3. Restart the node. Check the result from another machine:

   ```sh
   curl -s https://node.example.com/info                              # 200
   curl -s -o /dev/null -w '%{http_code}\n' https://node.example.com/metrics   # 403
   ```

Block port 9099 in the firewall even though it listens only on loopback. Port
9030 stays open for peers and does not go through the proxy.

## After an upgrade to 0.19.0

An nginx file that you took from an older version needs the new rules of
[`deploy/nginx/ergo-node.conf`](../deploy/nginx/ergo-node.conf). Two of them
matter most:

- **`location ~ ^/api/v1/wallet-sync`** answers `403`. The addresses that only
  `ergo-walletd` needs moved there from `/api/v1/chain/…`. The rule of an older
  file does not match them, so the public can reach them.
- **`location ~ ^/api/v1/(script|transactions/(build|check))`** has the limit for
  script runs. `transactions/check` replaced `transactions/simulate` and costs as
  much. With an older file it falls under the looser limit for reading
  transactions, and one client can use up the budget that all of them share.

Take over the whole file, put your host name and certificate paths in, and test
it with `sudo nginx -t` before you reload nginx.

## What the example limits

| Limit | Value |
|---|---|
| Ordinary requests per client | 10 per second, bursts of 40 |
| Heavy Scala-compatible requests per client: header ranges, `/blockchain/*`, `/nipopow/*`, `/script/*` | 1 per second, bursts of 10 |
| `/api/v1` blocks, transactions, boxes, tokens, addresses, statistics and mempool lists, per client | 1 per second, bursts of 5 |
| `/api/v1` script runs, and building and checking transactions, per client | 1 per second, bursts of 2 |
| Parallel requests per client | 20 |
| Parallel requests in total | 400 |
| WebSockets per client, and in total | 2, and 12 |
| Request body | 2 MiB |
| Time to send headers or a body | 10 seconds |
| Idle connection | 30 seconds |
| Time to wait for the node | 60 seconds |

All heavy requests of a client count toward one limit of 1 per second. A client
over a limit gets `429`. A client is one IPv4 address or one IPv6 /64
network. Exchanges and other large users often share one address, so raise the
limits for addresses you trust.

The example answers `403` to:

- every route that needs the API key, such as `/wallet`, `/scan`, `/node`,
  `/mining`, `/peers/connect`, webhooks, node configuration and peer control.
  The test compares this with the node's own list. It also removes the
  `api_key` header, so no privileged route works through the public name;
- `/metrics`, `/api/v1/node/host`, `/api/v1/diagnostics` and all of
  `/api/v1/mining`, which describe your machine and your mining;
- `/api/v1/wallet-sync`, which only `ergo-walletd` needs.

Use SSH or a VPN for operator access. These stay public:

- chain, mempool, index and transaction routes, including sending a transaction;
- `/api/v1/node/info`, `/api/v1/node/sync` and the votes. `node/sync` shows memory
  use, disk space and database sizes, and `node/info` whether the node mines;
- the addresses of your peers, in `/peers/all`, `/peers/connected`,
  `/api/v1/network/peers`;
- script tools under `/api/v1/script` and `/api/v1/transactions/check`, unless you set `require_api_key` for them;
- the dashboard at `/`, without the figures that come from refused routes.

To hide one of them, add a `location` that returns `403`.

## What it does not solve

- **One shared budget for `/api/v1`.** The node cannot see who is behind the
  proxy, so all proxied clients share its own limit: 20 ordinary requests per
  second, bursts of 40. A block list costs as much as 4 ordinary requests and a
  script run as much as 10. The example's limits are set so that one client
  repeating heavy requests leaves room for others. One client that uses every
  limit at once, or two busy clients, can still use up the budget; everyone then
  gets `429` from the node for a moment. For more clients, raise `refill_per_sec`
  and `burst` under [`[api.limits]`](operator-controls.md), as far as your
  machine allows.
- **No shared budget for the Scala-compatible routes.** Behind a local proxy the
  node does not limit them by itself, so the example's limits are the only ones.
  `local_reverse_proxy_compat_budget = true` under `[api]` adds one budget for all
  proxied clients together: 200 tokens per second, bursts of 1000.
- **16 WebSockets in total.** The node counts sockets by address and sees only
  the proxy. The example stops at 12 so that local tools can still connect.
- **512 connections to the node.** The node closes connections above
  [`max_connections`](configuration.md#apihttp). The example stops at 400
  parallel requests, which leaves room for kept-alive connections and local
  tools. Raise both together.
- **Many clients at once.** Per-client limits do not stop a large distributed
  flood. Use a firewall or a protection service for that.
- **Idle connections.** nginx closes them, but it does not count connections
  that never send a request. Set `worker_connections` in `nginx.conf` high
  enough, and limit new connections per address in the firewall if needed.
- **Reads by web pages.** The node sends no CORS headers. The example has a
  commented line that allows other sites to read the API.
- **Submitted transactions.** They use the mempool's public budget, as
  [configuration](configuration.md#security-notes-for-the-api) explains.

If other sites run on the same nginx, note that the example's `default_server`
drops requests for unknown host names on port 443.
