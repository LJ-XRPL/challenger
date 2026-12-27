# Security

`challenger` is in **public beta** and has not yet undergone a formal external security audit. It is continuously tested via live XRPL Mainnet shadowing (154k+ consecutive validated ledgers), the 5-region Mainnet Light Mesh, and the 5-city mixed Rust+C++ Alphanet, but should not yet hold high-value production Mainnet validator keys or real funds.

Do not use it with real funds. Do not put mainnet keys, mainnet validator tokens, or production seeds on a process running this code. On a public network, run it as a non-validating node: no `[validation_seed]` or `[validator_token]`. [Challenger Alphanet](docs/ALPHANET.md) is a public test network you can follow this way. To test validation, use a local cluster. What has been verified, and how, is in [docs/STATUS.md](docs/STATUS.md).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub security advisories on this repository:

[https://github.com/LJ-XRPL/challenger/security/advisories](https://github.com/LJ-XRPL/challenger/security/advisories)

Use GitHub private vulnerability reporting. Do not open a public GitHub issue for a security report. Do not post exploit details in a pull request, commit message, or public comment until a fix is released.

Include, if you can:

- the commit you tested
- the crate and file
- what an attacker can do, and whether it requires a local process, a peer connection, or the HTTP port
- a minimal reproduction that does not use real keys or a public network

There is no security contact email for this project. Use the GitHub advisory form only.

## In scope

Defects in this repository, including:

- consensus or ledger bugs that fork a cluster or accept an invalid transaction
- signature, multisign, or key-derivation bugs
- overlay handshake or framing bugs that bypass peer authentication
- JSON-RPC or dashboard bugs that allow unintended submission or disclosure, beyond the missing authentication already documented in [docs/STATUS.md](docs/STATUS.md)
- secret material left in logs, config written by `challenger init`, or crash output

The HTTP server does not authenticate clients and does not apply the `admin` allow-list. That is a known gap, not a new finding, as long as the report does not show a worse consequence than "anyone who can reach the port can call `submit`". A report that shows a further issue (for example, memory corruption or key disclosure) is in scope.

## Out of scope

- `xrpld` itself, XRPL mainnet, or testnet operations
- Third-party crates, except where this repository uses them incorrectly
- Denial of service against a deployment that ignored the warning above and joined a public network
- Social engineering, and reports that require a secret or a mainnet key to demonstrate
- Scanner output with no demonstrated defect in this tree

Missing features listed in [docs/STATUS.md](docs/STATUS.md) (no WebSocket server, no NuDB compatibility, no UNL publisher fetch, TLS cookie not derived from Finished messages) are known limits. A report that only restates those limits will be closed. A report that shows one of them causing a concrete vulnerability in code that does run is in scope.
