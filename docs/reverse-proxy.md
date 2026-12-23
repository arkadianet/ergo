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

## What the example limits

| Limit | Value |
|---|---|
| Ordinary requests per client | 10 per second, bursts of 40 |
| Heavy requests per client: header ranges, `/blockchain/*`, `/nipopow/*`, scripts, batches | 1 per second, bursts of 10 |
| Parallel requests per client | 20 |
| Parallel requests in total | 500 |
| WebSockets per client, and in total | 2, and 12 |
| Request body | 2 MiB |
| Time to send headers or a body | 10 seconds |
| Idle connection | 30 seconds |
| Time to wait for the node | 60 seconds |

A client over a limit gets `429`. A client is one IPv4 address or one IPv6 /64
network. Exchanges and other large users often share one address, so raise the
limits for addresses you trust.

The example refuses `/metrics`, `/mining`, `/node`, `/wallet`, `/scan` and the
operator routes. It also removes the `api_key` header, so no privileged route
works through the public name. Use SSH or a VPN for operator access.

## What it does not solve

- **One shared budget for `/api/v1`.** The node cannot see who is behind the
  proxy, so all proxied clients share its own limit: 20 ordinary requests per
  second, bursts of 40. Heavier routes use more of it. Clients that stay within
  the proxy's limits can still get `429` from the node when many are active.
- **16 WebSockets in total.** The node counts sockets by address and sees only
  the proxy. The example stops at 12 so that local tools can still connect.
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
