# Wallet setup

The wallet runs in its own daemon, `ergo-walletd`, beside the node. The node
validates the chain and builds mining candidates; the daemon holds keys,
tracks balances and signs. Mining needs no wallet at all: the node pays block
rewards to the reward key in its own configuration.

This page covers a new installation and an upgrade from a node that hosted
its wallet itself. The [daemon configuration reference](configuration.md#ergo-walletdtoml-the-standalone-wallet-daemon)
describes every option.

## New installation

### Mining with an existing wallet

Any Ergo wallet's receiving address works as the reward address (Nautilus,
Satergo, a hardware wallet, or an `ergo-walletd` wallet):

```sh
ergo-node init --preset mining-full --sync genesis --network mainnet \
  --reward address --miner-reward-address 9f...
```

or, in an existing `ergo-node.toml`:

```toml
[mining]
enabled = true
miner_reward_address = "9f..."
```

The node decodes the address, checks it belongs to the configured network
and pays rewards to its public key. No daemon is required.

### Three secrets

The daemon involves three different secrets; mixing them up is the usual
cause of a rejected request:

| Secret | Where it lives | What it is for |
|---|---|---|
| Node `api_key` | the node's own credential (hash in `ergo-node.toml`) | the node dashboard and node API; the daemon's page rejects it |
| `wallet-api-key` | file beside `walletd.toml`, written by `ergo-walletd init` | the daemon's page (**Authorize**) and its local API (`api_key` header) |
| Wallet password | chosen when the wallet was created | unlocks the wallet; an adopted wallet keeps its old password |

`init` also writes `node-api-key`, which the daemon uses to call the node;
the node only needs its hash, which `init` prints.

### A wallet in the daemon

1. Create the daemon's configuration and credentials:

   ```sh
   ergo-walletd init --config ~/ergo-walletd/walletd.toml \
     --data-dir ~/ergo-walletd/data --tcp 127.0.0.1:3033
   ```

   `--node-url` is the node's API address. It defaults to
   `http://127.0.0.1:9099`, where `ergo-node` listens unless `[api] bind` says
   otherwise. `--tcp` gives the daemon a
   loopback port for its browser page; `127.0.0.1:3033` is the address the
   node reports by default, and `init` prints the `[wallet] daemon_address`
   line when you choose another. Without `--tcp` the daemon listens only on a
   Unix socket beside the config.

   `init` writes the config and the two owner-only credential files, then
   prints the remaining steps: a `[[api.security.keys]]` entry for the node
   (add `--mining-jobs` for the scopes private mining jobs need), where the
   page is and which file authorizes it. Add the entry to `ergo-node.toml` and
   restart the node.

2. Start the daemon (`ergo-walletd --config ~/ergo-walletd/walletd.toml`),
   open its page, authorize with the contents of `wallet-api-key`, and create
   or restore the wallet. The API equivalents are `POST /api/v1/wallet/init`
   and `/api/v1/wallet/restore`. A new wallet starts at the node's current
   tip, since a fresh mnemonic has no history. A restored wallet needs its
   history: when the node runs its extra index (`[indexer] enabled = true`) the
   daemon finds the wallet's used addresses and reads only the blocks that
   touched them, in seconds; otherwise it scans every block from the start,
   which takes hours on mainnet and leaves balances unavailable until it
   finishes. To get that fast path the wallet's node key must be able to read `/api/v1/indexer/status` (the daemon checks the index is complete before trusting it); without access it scans blocks. Keys added later (`deriveKey`, `deriveNextKey`) are checked against
   the same index and need no rescan when it is available. Without an index,
   pass `"fresh": true` (`?fresh=true` on `deriveNextKey`) only when you know
   the new address has never been used.

3. To mine to this wallet, print its reward address and add the printed line
   to `ergo-node.toml`:

   ```sh
   ergo-walletd reward-key --config ~/ergo-walletd/walletd.toml
   ```

   The command reads the wallet password from standard input.

The daemon encrypts its database at rest. After every restart it is
**sealed**: its page shows the wallet as locked and nothing syncs until the
wallet password unlocks it. See
[sealed start](configuration.md#sealed-start-and-database-encryption) for
unattended operation with a TPM-bound credential. To run the daemon as a
service, start from the hardened unit in
[`deploy/ergo-walletd.service`](../deploy/ergo-walletd.service).

## Upgrading a node that hosted its wallet

The node no longer hosts a wallet. It leaves the old wallet's rows and keystore
untouched and hands a copy to the daemon. The node dashboard's **Wallet** page
summarizes these steps and links to the daemon once it runs.

1. **Upgrade the node.** It keeps syncing and mining. A miner without a
   configured reward key keeps the old wallet's first-address key, and the log
   shows the `miner_reward_address` line to pin it with.

2. **Find the handoff.** On start the node publishes a verified copy of the
   wallet at `<data_dir>/wallet-handoff/`, in the background, and logs the
   commands for the next two steps. The copy holds the wallet's tables and its
   encrypted keystore byte for byte; nothing is decrypted.

3. **Adopt it** into a new daemon data directory:

   ```sh
   ergo-walletd adopt --handoff <node data_dir>/wallet-handoff \
     --data-dir ~/ergo-walletd/data
   ```

   Adoption verifies the copy, moves it (or copies and verifies it across file
   systems), and records `wallet-handoff.adopted` in the node's data directory.
   The node can keep running.

4. **Create the daemon's config** for the adopted directory, as in
   [a wallet in the daemon](#a-wallet-in-the-daemon), step 1:

   ```sh
   ergo-walletd init --config ~/ergo-walletd/walletd.toml \
     --data-dir ~/ergo-walletd/data --node-url <node API URL> \
     --tcp 127.0.0.1:3033
   ```

   Add the printed `[[api.security.keys]]` entry to `ergo-node.toml` and
   restart the node. An existing seed-mode config pointed at the adopted
   directory works too.

5. **Start and unlock.** Start the daemon, open its page, authorize with the
   contents of `wallet-api-key`, and unlock with the **old wallet password**.
   The first unlock seals a database key into the keystore, upgrades the
   keystore to the version-2 Argon2id format and encrypts the database; it
   can take a little longer than later unlocks.

6. **Point wallet clients at the daemon.** The node answers its former wallet
   routes with `410 wallet_moved` and the daemon's address (`[wallet]
   daemon_address`); the daemon serves the same `/wallet/*` and `/scan/*`
   routes. The node does not forward wallet requests.

7. **Purge the old rows** from the node once the daemon works:

   ```sh
   ergo-node wallet-legacy-purge <node data_dir>
   ```

   The node must be stopped. The command refuses unless the wallet was
   adopted, then drops the old wallet tables from `state.redb` and compacts it.
   `--remove-keystore` also deletes the old keystore file; keep your mnemonic.

Wallet mining jobs move with the wallet. Between the upgrade and the adoption
nothing follows jobs through reorganizations; transactions already in the
node's private queue still mine. A downgrade after the daemon has upgraded the
keystore, or after a purge, is not supported.
