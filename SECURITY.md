# Security Policy

`node-opcua-pki` follows the security policy of node-opcua: [node-opcua/SECURITY.md](https://github.com/node-opcua/node-opcua/blob/master/SECURITY.md). That policy gives our response targets, the disclosure timeline, the credit rules, and how members of the [NodeOPCUA Support Program](https://support.sterfive.com) receive updates.

We fix security weaknesses in the latest release series of `node-opcua-pki`.

## How to report a security weakness

Do not open a public issue, and do not publish the details.

- **Preferred:** use GitHub Private Vulnerability Reporting in this repository: [Report a vulnerability](https://github.com/node-opcua/node-opcua-pki/security/advisories/new).
- **Alternative:** send an email to `security@sterfive.com`.

Report a weakness in the repository that holds the code. A weakness in `node-opcua-pki` goes here. A weakness in `node-opcua` goes to [node-opcua](https://github.com/node-opcua/node-opcua/security/advisories/new).

## Private key protection

How this library protects private keys on disk, the opt-in
passphrase-encrypted key support, and the threat model (what is and is not
covered) are documented in
[packages/node-opcua-pki/docs/private-key-protection.md](packages/node-opcua-pki/docs/private-key-protection.md).
