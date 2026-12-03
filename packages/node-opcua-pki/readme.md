# node-opcua-pki

[![NPM download](https://img.shields.io/npm/dm/node-opcua-pki.svg)](https://www.npmtrends.com/node-opcua-pki)
[![NPM version](https://img.shields.io/npm/v/node-opcua-pki)](https://www.npmjs.com/package/node-opcua-pki?activeTab=versions)
[![install size](https://packagephobia.com/badge?p=node-opcua-pki)](https://packagephobia.com/result?p=node-opcua-pki)

**Production-grade PKI management for [OPC UA](https://node-opcua.github.io/)** — secure your industrial devices with proper certificates in minutes, not days.

## Why node-opcua-pki?

- 🔒 **OPC UA compliant** — PKI directory structure per Part 6 §6.2.6, out of the box
- 🏗️ **Full CA lifecycle** — create, sign, revoke, renew certificates and CRLs
- 🖥️ **Cross-platform** — Windows, Linux, macOS, Alpine, with automatic OpenSSL detection
- 🧩 **CLI + API** — use from the command line or embed in your Node.js application
- 🛡️ **Battle-tested** — 12 years of continuous development, powering production OPC UA deployments worldwide

## Quick Start

```bash
# Use directly with npx (no install needed)
npx node-opcua-pki --help
npx node-opcua-pki createPKI
npx node-opcua-pki certificate --selfSigned -o my_cert.pem

# Or install globally
npm install -g node-opcua-pki
pki --help
```

## Prerequisites

This module requires **OpenSSL** or **LibreSSL**:

| Platform          | Installation                                           |
| ----------------- | ------------------------------------------------------ |
| **Windows**       | Auto-detected from system PATH, or downloaded on first run |
| **Ubuntu/Debian** | `apt install openssl`                                  |
| **Alpine**        | `apk add openssl`                                      |
| **macOS**         | Pre-installed (LibreSSL)                               |

## 🏢 Professional Support

node-opcua-pki is developed and maintained by [Sterfive](https://www.sterfive.com), the company behind the [node-opcua](https://github.com/node-opcua/node-opcua) ecosystem.

|  | Community | Professional |
|---|:---:|:---:|
| Full documentation & CLI | ✅ | ✅ |
| Bug fixes & security patches | Best effort | **Priority SLA** |
| Security advisories | Public | **Early access** |
| Custom certificate workflows | — | ✅ |
| Dedicated consulting | — | ✅ |
| PKI architecture review | — | ✅ |

[![Professional Support](https://img.shields.io/static/v1?style=for-the-badge&label=Professional&message=Support&labelColor=blue&color=green&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHhtbG5zOnhsaW5rPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hsaW5rIiB2ZXJzaW9uPSIxLjEiIGlkPSJMYXllcl8xIiB4PSIwcHgiIHk9IjBweCIgdmlld0JveD0iMCAwIDQ5MS41MiA0OTEuNTIiIHN0eWxlPSJlbmFibGUtYmFja2dyb3VuZDpuZXcgMCAwIDQ5MS41MiA0OTEuNTI7IiB4bWw6c3BhY2U9InByZXNlcnZlIj4NCjxnPg0KCTxnPg0KCQk8cGF0aCBkPSJNNDg3Ljk4OSwzODkuNzU1bC05My4xMDktOTIuOTc2Yy00LjgxMy00LjgwNi0xMi42NDItNC42NzQtMTcuMjczLDAuMzA3Yy03LjE0OCw3LjY4OS0xNC42NCwxNS41NTQtMjEuNzMsMjIuNjM0ICAgIGMtMC4yNzEsMC4yNy0wLjUwMSwwLjQ5My0wLjc2MywwLjc1NUw0NjcuMyw0MzIuNTA0YzguOTEtMTAuNjE0LDE2LjY1Ny0yMC40MSwyMS43My0yNi45NyAgICBDNDkyLjcyLDQwMC43NjIsNDkyLjI1NywzOTQuMDE5LDQ4Ny45ODksMzg5Ljc1NXoiLz4NCgk8L2c+DQo8L2c+DQo8Zz4NCgk8Zz4NCgkJPHBhdGggZD0iTTMzNC4zLDMzNy42NjFjLTM0LjMwNCwxMS4zNzktNzcuNTYsMC40MTMtMTE0LjU1NC0yOS41NDJjLTQ5LjAyMS0zOS42OTMtNzUuOTcyLTEwMi42NDItNjUuODM4LTE1MC41OTNMMzcuNjM0LDQxLjQxOCAgICBDMTcuNjUzLDU5LjQyNCwwLDc4LjU0NSwwLDkwYzAsMTQxLjc1MSwyNjAuMzQ0LDQxNS44OTYsNDAxLjUwMyw0MDAuOTMxYzExLjI5Ni0xLjE5OCwzMC4xNzYtMTguNjUxLDQ4LjA2Mi0zOC4xNjdMMzM0LjMsMzM3LjY2MSAgICB6Ii8+DQoJPC9nPg0KPC9nPg0KPGc+DQoJPGc+DQoJCTxwYXRoIGQ9Ik0xOTMuODU0LDk2LjA0MUwxMDEuMjEzLDMuNTNjLTQuMjI1LTQuMjItMTAuODgyLTQuNzI0LTE1LjY2NC0xLjE0NWMtNi42NTQsNC45ODMtMTYuNjQ4LDEyLjY1MS0yNy40NTMsMjEuNDk4ICAgIGwxMTEuOTQ1LDExMS43ODVjMC4wNjEtMC4wNiwwLjExMS0wLjExMywwLjE3Mi0wLjE3NGM3LjIzOC03LjIyOCwxNS4zNTUtMTQuODg1LDIzLjI5MS0yMi4xNjcgICAgQzE5OC41MzQsMTA4LjcxMywxOTguNjg0LDEwMC44NjMsMTkzLjg1NCw5Ni4wNDF6Ii8+DQoJPC9nPg0KPC9nPg0KPGc+DQo8L2c+DQo8Zz4NCjwvZz4NCjxnPg0KPC9nPg0KPGc+DQo8L2c+DQo8Zz4NCjwvZz4NCjxnPg0KPC9nPg0KPGc+DQo8L2c+DQo8Zz4NCjwvZz4NCjxnPg0KPC9nPg0KPGc+DQo8L2c+DQo8Zz4NCjwvZz4NCjxnPg0KPC9nPg0KPGc+DQo8L2c+DQo8Zz4NCjwvZz4NCjxnPg0KPC9nPg0KPC9zdmc+)](https://support.sterfive.com)

Or [contact Sterfive](mailto:contact@sterfive.com) for dedicated consulting and enterprise needs.

---

## CLI Commands

| Command              | Description                                      |
| -------------------- | ------------------------------------------------ |
| `demo`               | Create default certificates for node-opcua demos |
| `createCA`           | Create a Certificate Authority                   |
| `createPKI`          | Create a Public Key Infrastructure               |
| `certificate`        | Create a new certificate                         |
| `revoke <file>`      | Revoke an existing certificate                   |
| `csr`                | Create a certificate signing request (CSR)       |
| `sign`               | Sign a CSR and generate a certificate            |
| `dump <file>`        | Display a certificate                            |
| `toder <file>`       | Convert a certificate to DER format              |
| `fingerprint <file>` | Print the certificate fingerprint                |
| `version`            | Display the version number                       |

See also: [OPC Foundation GDS spec](https://reference.opcfoundation.org/GDS/docs/F.1/)

---

### createPKI

Create a Public Key Infrastructure directory structure.

```bash
pki createPKI [options]
```

| Option          | Description                                       | Default              |
| --------------- | ------------------------------------------------- | -------------------- |
| `-r, --root`    | Certificate folder location                       | `{CWD}/certificates` |
| `--PKIFolder`   | PKI folder location                               | `{root}/PKI`         |
| `-k, --keySize` | Private key size in bits (1024\|2048\|3072\|4096) | `2048`               |
| `-s, --silent`  | Minimize output                                   | `false`              |

**Generated structure:**

```
📂 certificates/PKI
├── 📂 issuers
│   ├── 📂 certs       CA certificates
│   └── 📂 crl         Certificate Revocation Lists
├── 📂 own
│   ├── 📂 certs       Generated public certificates
│   └── 📂 private
│       └── 🔐 private_key.pem
├── 📂 rejected        Rejected certificates
└── 📂 trusted
    ├── 📂 certs       Trusted X.509 v3 certificates
    └── 📂 crl         CRLs for trusted certificates
```

---

### createCA

Create a Certificate Authority.

```bash
pki createCA [options]
```

| Option           | Description                 | Default                                                                         |
| ---------------- | --------------------------- | ------------------------------------------------------------------------------- |
| `--subject`      | CA certificate subject      | `/C=FR/ST=IDF/L=Paris/O=Local NODE-OPCUA Certificate Authority/CN=NodeOPCUA-CA` |
| `-r, --root`     | Certificate folder location | `{CWD}/certificates`                                                            |
| `-c, --CAFolder` | CA folder location          | `{root}/CA`                                                                     |
| `-k, --keySize`  | Private key size in bits    | `2048`                                                                          |

---

### certificate

Create a new certificate (CA-signed or self-signed).

```bash
pki certificate [options]
```

| Option                 | Description                          | Default                            |
| ---------------------- | ------------------------------------ | ---------------------------------- |
| `-a, --applicationUri` | Application URI                      | `urn:{hostname}:Node-OPCUA-Server` |
| `-o, --output`         | Output certificate filename          | `my_certificate.pem`               |
| `--selfSigned`         | Create self-signed certificate       | `false`                            |
| `-v, --validity`       | Validity in days                     | `365`                              |
| `--dns`                | Valid domain names (comma separated) | `{hostname}`                       |
| `--ip`                 | Valid IPs (comma separated)          |                                    |
| `--subject`            | Certificate subject                  |                                    |
| `-r, --root`           | Certificate folder location          | `{CWD}/certificates`               |
| `-c, --CAFolder`       | CA folder location                   | `{root}/CA`                        |
| `--PKIFolder`          | PKI folder location                  | `{root}/PKI`                       |
| `-p, --privateKey`     | Private key to use                   | `{PKIFolder}/own/private_key.pem`  |

**Example — self-signed certificate with SANs:**

```bash
pki certificate \
  --selfSigned \
  --dns=machine1.com,machine2.com \
  --ip="192.1.2.3;192.3.4.5" \
  -a "urn:{hostname}:My-OPCUA-Server" \
  -o my_self_signed_certificate.pem
```

---

### csr

Create a certificate signing request.

```bash
pki csr [options]
```

| Option                 | Description                          | Default                              |
| ---------------------- | ------------------------------------ | ------------------------------------ |
| `-a, --applicationUri` | Application URI                      | `urn:{hostname}:Node-OPCUA-Server`   |
| `-o, --output`         | Output CSR filename                  | `my_certificate_signing_request.csr` |
| `--dns`                | Valid domain names (comma separated) | `{hostname}`                         |
| `--ip`                 | Valid IPs (comma separated)          |                                      |
| `--subject`            | Certificate subject                  | `/CN=Certificate`                    |

---

### sign

Sign a CSR and generate a certificate (requires a CA).

```bash
pki sign [options]
```

| Option           | Description                 | Default                              |
| ---------------- | --------------------------- | ------------------------------------ |
| `-i, --csr`      | CSR file to sign            | `my_certificate_signing_request.csr` |
| `-o, --output`   | Output certificate filename | `my_certificate.pem`                 |
| `-v, --validity` | Validity in days            | `365`                                |
| `-r, --root`     | Certificate folder location | `{CWD}/certificates`                 |
| `-c, --CAFolder` | CA folder location          | `{root}/CA`                          |

---

### demo

Create a set of demo certificates for testing.

```bash
pki demo [--dev] [--silent] [--clean]
```

| Option    | Description                                               |
| --------- | --------------------------------------------------------- |
| `--dev`   | Create additional certificates for dev testing            |
| `--clean` | Purge existing certificate directory (**use with care!**) |

---

## Programmatic Usage

```typescript
import { CertificateManager, CertificateAuthority } from "node-opcua-pki";
```

### [CertificateManager](./docs/certificate-manager.md)

Manages an OPC UA–compliant PKI directory with trust stores, issuer
stores, file watching, and certificate lifecycle.

```typescript
const cm = new CertificateManager({ location: "./my_pki" });
await cm.initialize();
```

The private key is RSA 2048 by default. `keyAlgorithm` asks for another one:

```typescript
// an RSA key of another size
new CertificateManager({ location: "./my_pki", keyAlgorithm: { type: "rsa", modulusLength: 4096 } });

// an elliptic curve key
const cm = new CertificateManager({
    location: "./my_pki",
    keyAlgorithm: { type: "ec", namedCurve: "prime256v1" },
});
await cm.initialize();

await cm.getPrivateKeyDescription(); // { type: "ec", namedCurve: "prime256v1" }
```

The curves are `prime256v1`, `secp384r1`, `secp521r1`, `brainpoolP256r1`,
`brainpoolP384r1` and `brainpoolP512r1`. The option says which key to
generate: a private key that is already in the store is kept as it is, and
`getPrivateKeyDescription()` tells what that key is. `keySize` is the earlier
form of the RSA case. The `pki` command-line tool has no flag for an elliptic
curve key yet.

#### One certificate for each certificate type (experimental)

An OPC UA application can have more than one certificate: one with an RSA
key for the RSA security policies, and one with a key on an elliptic curve
for the ECC ones. A store has a **slot** for each certificate type. A slot is
one private key and the certificate that goes with it. The trust list of the
store is for all its slots.

```typescript
const cm = new CertificateManager({
    location: "./my_pki",
    slots: [{ certificateType: "EccNistP256" }], // one more slot, next to the key of always
});
await cm.initialize(); // makes the key of each slot that has none

cm.slots.map((slot) => slot.certificateType); // ["RsaSha256", "EccNistP256"]

const slot = cm.getSlot("EccNistP256"); // typed by its certificate type
if (slot) {
    await slot.getStatus(); // "empty": a key, and no certificate yet

    await slot.createSelfSignedCertificate({
        applicationUri: "urn:my-application",
        subject: "CN=MyApplication",
        dns: ["localhost"],
        startDate: new Date(),
        validity: 365,
    });
    await slot.getStatus(); // "selfSigned"
    await slot.getExpirationDate(); // the end date of its certificate
    await slot.getCertificateChain(); // the certificate, in DER form

    const csrFile = await slot.createCertificateRequest({ applicationUri: "urn:my-application", subject: "CN=MyApplication" });

    // the key, as an object that can use it and cannot give it
    const operations = slot.getKeyOperations(); // IEcKeyOperations: the compiler knows it
}
```

The certificate types are `RsaMin`, `RsaSha256`, `EccNistP256`,
`EccNistP384`, `EccBrainpoolP256r1` and `EccBrainpoolP384r1`: the names
of OPC 10000-12, less the ending `ApplicationCertificateType`. The type says
which key the slot generates, so there is no `keyAlgorithm` to give. An RSA
type takes a `modulusLength` of its sizes.

- `cm.getSlot(type)` gives a slot whose key operations are those of an RSA
  key or of a key on a curve, as the type says. In a loop over `cm.slots`,
  test `slot.keyType` (`"rsa"` or `"ec"`).
- `await cm.ensureSlot(type)` gives the slot, and adds it when it is not
  there.
- The key that a store always had is its first slot. Its type is read from
  its key, and the methods of `CertificateManager` itself (`getPrivateKey`,
  `createCertificateRequest`, ...) are for that slot, as before.
- Each added slot has a folder under `own/`, for example
  `own/ecc-nistP256/private/private_key.pem`.
- A slot takes `privateKeyPassphrase`, `privateKeyProvider` or
  `keyOperations` (a key in an HSM), as the store does for its first key.
- A slot keeps the private key that it has read. When a program replaces the key file of a slot,
  for example to renew a certificate with a new key, it calls `slot.forgetPrivateKey()`. The next use
  reads the file again. The objects from `slot.getKeyOperations()` stay valid and use the new key at
  their next call. A slot whose key is outside the store (`keyOperations`) is not changed by this call.
- A value that comes from a file is checked with
  `isApplicationCertificateType(value)`.

See also [Private Key Protection](./docs/private-key-protection.md) for the
opt-in `privateKeyPassphrase` / `privateKeyProvider` options and the threat
model.

### [CertificateAuthority](./docs/certificate-authority.md)

OpenSSL-based CA for issuing, revoking, and tracking certificates.
Supports root CAs, intermediate CAs with manual 3-step workflow,
proactive certificate renewal, and full chain output per OPC UA
Part 6 §6.2.6.

```typescript
// Root CA
const rootCA = new CertificateAuthority({
    keySize: 2048,
    location: "./my_root_ca",
    subject: "/CN=My Root CA",
});
await rootCA.initialize();

// Intermediate CA (3-step workflow)
const intCA = new CertificateAuthority({
    keySize: 2048,
    location: "./my_intermediate_ca",
    subject: "/CN=My Intermediate CA",
});
const result = await intCA.initializeCSR();       // Step 1
await rootCA.signCACertificateRequest(             // Step 2
    certFile, result.csrPath, { validity: 3650 }
);
await intCA.installCACertificate(certFile);        // Step 3
```

## References

- [OPC Foundation GDS File Store](https://reference.opcfoundation.org/GDS/docs/F.1/)
- [RFC 5280 — X.509 PKI Certificate and CRL Profile](https://tools.ietf.org/html/rfc5280)
- [Certification Path Validation](https://en.wikipedia.org/wiki/Certification_path_validation_algorithm)

## License

MIT — Copyright (c) 2014-2026 Etienne Rossignon / [Sterfive](https://www.sterfive.com)
