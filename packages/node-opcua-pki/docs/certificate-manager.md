# CertificateManager API

The `CertificateManager` manages an OPC UA–compliant PKI directory
structure with trust stores, issuer stores, and certificate lifecycle
management.

## Table of Contents

- [Quick Start](#quick-start)
- [Constructor Options](#constructor-options)
- [Certificate Trust](#certificate-trust)
- [Issuer (CA) Certificates](#issuer-ca-certificates)
- [Certificate Revocation Lists](#certificate-revocation-lists)
- [File Watching](#file-watching)
- [Process Lifetime & Shutdown](#process-lifetime--shutdown)
- [Events](#events)
- [Folder Accessors](#folder-accessors)

---

## Quick Start

```typescript
import { CertificateManager } from "node-opcua-pki";

const cm = new CertificateManager({
    location: "./my_pki",
    keySize: 2048,
});

await cm.initialize();

// Create a self-signed certificate
await cm.createSelfSignedCertificate({
    applicationUri: "urn:my-server:application",
    subject: "/CN=My Server/O=My Organization",
    dns: ["localhost"],
    startDate: new Date(),
    validity: 365,
});
```

---

## Constructor Options

| Option                 | Type                                     | Description                                                                                                                                                  |
| ---------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `location`             | `string`                                 | PKI directory path                                                                                                                                           |
| `keyAlgorithm`         | `{ type: "rsa", modulusLength }` or `{ type: "ec", namedCurve }` | Which private key to generate when the store has none (default: `{ type: "rsa", modulusLength: 2048 }`). The sizes are 1024, 2048, 3072 and 4096; the curves are `prime256v1`, `secp384r1`, `secp521r1`, `brainpoolP256r1`, `brainpoolP384r1` and `brainpoolP512r1`. A private key that is already in the store is kept as it is; `initialize()` writes a warning when it is not the one asked for. |
| `keySize`              | `1024\|2048\|3072\|4096`                 | Deprecated: the earlier form of `keyAlgorithm: { type: "rsa", modulusLength }`. Cannot be given with `keyAlgorithm`.                                          |
| `privateKeyPassphrase` | `string \| () => Promise<string>`        | Opt-in: encrypt the private key at rest; an existing plaintext key is encrypted in place, a wrong/missing passphrase fails `initialize()` closed. See [Private Key Protection](./private-key-protection.md). |
| `privateKeyProvider`   | `{ getPrivateKey(): Promise<PrivateKey> }` | Opt-in: source the key from an HSM/KMS; no key file is written or read. See [Private Key Protection](./private-key-protection.md).                           |
| `keyOperations`        | `IKeyOperations` or `IEcKeyOperations`   | Opt-in: an opaque HSM/KMS-held key, RSA or on an elliptic curve, the manager can use but never read; `getPrivateKey()` throws, self-signed certificates and CSRs are signed inside the provider. See [Private Key Protection](./private-key-protection.md). |
| `disableFileWatchers`  | `boolean`                                | Skip chokidar watchers (initial scan still runs); see [File Watching](#file-watching)                                                                          |

Two things are kept apart. The property `keyAlgorithm` is what the store
generates when it has no key; `keyGenerationAlgorithm` is the same value in
the form `generatePrivateKeyFile` takes. The method
`getPrivateKeyDescription()` reads the key in use and tells what it is:
`{ type: "rsa", modulusLength }` or `{ type: "ec", namedCurve }`. The
deprecated property `keySize` throws on a store that generates an elliptic
curve key, which has no RSA key size.

Private-key related methods: `getPrivateKey()` returns the in-memory
`PrivateKey` (throws `PrivateKeyUnavailableError` when `keyOperations` is
configured); `getKeyOperations()` returns the key as an opaque sign/decrypt
object regardless of where it lives; `isPrivateKeyOpaque()` tells the two
configurations apart; `reencryptPrivateKey(old?, new?)` enables, rotates, or
removes the passphrase on the on-disk key. All are described in
[Private Key Protection](./private-key-protection.md).

---

## Certificate Trust

| Method                                          | Description                                                    |
| ----------------------------------------------- | -------------------------------------------------------------- |
| `trustCertificate(cert)`                        | Add a certificate to the trusted store                         |
| `rejectCertificate(cert)`                       | Move a certificate to the rejected store                       |
| `verifyCertificate(cert, options?)`             | Full certificate chain validation                              |
| `removeTrustedCertificate(thumbprint)`          | Remove by SHA-1 thumbprint; returns the cert buffer or `null`  |
| `addTrustedCertificateFromChain(certChain)`     | Validate and trust the leaf certificate from a DER chain       |
| `isIssuerInUseByTrustedCertificate(issuerCert)` | Check if any trusted cert was signed by this issuer            |
| `reloadCertificates()`                          | Force a full re-scan of all PKI folders                        |

---

## Issuer (CA) Certificates

| Method                                        | Description                                                  |
| --------------------------------------------- | ------------------------------------------------------------ |
| `addIssuer(cert, validate?, addInTrustList?)` | Add a CA certificate to the issuers store                    |
| `hasIssuer(thumbprint)`                       | Check if an issuer exists by SHA-1 thumbprint                |
| `removeIssuer(thumbprint)`                    | Remove by thumbprint; returns the cert buffer or `null`      |
| `findIssuerCertificate(cert)`                 | Find the issuer certificate for a given certificate          |

---

## Certificate Revocation Lists

| Method                                          | Description                                                           |
| ----------------------------------------------- | --------------------------------------------------------------------- |
| `addRevocationList(crl, target?)`               | Add a CRL. `target`: `"issuers"` (default) or `"trusted"`            |
| `clearRevocationLists(target)`                  | Remove all CRLs from `"issuers"`, `"trusted"`, or `"all"`            |
| `removeRevocationListsForIssuer(cert, target?)` | Remove CRLs issued by a specific CA. `target`: `"all"` (default)     |
| `isCertificateRevoked(cert, issuerCert?)`       | Check if a certificate has been revoked                               |

---

## File Watching

`CertificateManager` uses [chokidar](https://github.com/paulmillr/chokidar)
to watch the PKI folders for changes. Native OS events are used by default.

### Environment Variables

| Variable                     | Description                                       | Default |
| ---------------------------- | ------------------------------------------------- | ------- |
| `OPCUA_PKI_USE_POLLING`      | `"true"` to use polling (NFS, Docker volumes)     | `false` |
| `OPCUA_PKI_POLLING_INTERVAL` | Polling interval in ms (clamped to [100, 600000]) | `5000`  |
| `OPCUA_PKI_DISABLE_FILE_WATCHERS` | `"true"` to skip watchers entirely (same as the `disableFileWatchers` option) | `false` |

```bash
# Example: enable polling with a 2-second interval
OPCUA_PKI_USE_POLLING=true OPCUA_PKI_POLLING_INTERVAL=2000 node my_server.js
```

> **Note:** If external processes modify the PKI folders directly
> (CLI tools, OPC UA `WriteTrustList`), call `reloadCertificates()`
> to force an immediate re-scan.

---

## Process Lifetime & Shutdown

**`node-opcua-pki` never terminates your process.** It installs no
`SIGINT` / `SIGTERM` handler and never calls `process.exit()`.
Deciding how — and whether — to shut down on a signal belongs to the
host application.

**No teardown call is required.** The native `fs.watch` handles behind
the folder watchers are `unref()`'d, so a `CertificateManager` never
keeps the Node.js event loop alive: a process that has finished its
work exits normally even if you never disposed anything.

`dispose()` and `disposeAll()` are therefore optional. Use them to:

- release watchers and drop the cached private key from memory before
  the process ends;
- tear down cleanly between tests (pair with `checkAllDisposed()`).

Graceful shutdown stays entirely yours to write:

```typescript
process.on("SIGINT", async () => {
    await server.shutdown();
    await CertificateManager.disposeAll(); // optional
    process.exit(130);
});
```

> **Note:** versions up to and including 6.20.0 installed their own
> `SIGINT`/`SIGTERM` handlers that called `process.exit()`
> immediately, cutting short any asynchronous shutdown the
> application had started. If you added a workaround for that, it is
> no longer needed.

---

## Events

After `initialize()`, the `CertificateManager` emits events when
its file-system watchers detect live changes. Events are **not**
emitted during `initialize()` or `reloadCertificates()`.

| Event                | Payload                                           | Description                      |
| -------------------- | ------------------------------------------------- | -------------------------------- |
| `certificateAdded`   | `{ store, certificate, fingerprint, filename }`   | Certificate added to a store     |
| `certificateRemoved` | `{ store, fingerprint, filename }`                | Certificate removed from a store |
| `certificateChange`  | `{ store, certificate, fingerprint, filename }`   | Certificate modified in a store  |
| `crlAdded`           | `{ store, filename }`                             | CRL file added                   |
| `crlRemoved`         | `{ store, filename }`                             | CRL file removed                 |

`store` values: `"trusted"`, `"rejected"`, `"issuersCerts"`,
`"crl"`, `"issuersCrl"`

```typescript
cm.on("certificateAdded", ({ store, fingerprint }) => {
    console.log(`New certificate in ${store}: ${fingerprint}`);
});
```

---

## Folder Accessors

| Getter              | Path                       |
| ------------------- | -------------------------- |
| `trustedFolder`     | `{location}/trusted/certs` |
| `rejectedFolder`    | `{location}/rejected`      |
| `crlFolder`         | `{location}/trusted/crl`   |
| `issuersCertFolder` | `{location}/issuers/certs` |
| `issuersCrlFolder`  | `{location}/issuers/crl`   |
| `rootDir`           | `{location}`               |

---

## Directory Layout

```text
<location>/
  ├── issuers/
  │   ├── certs/       CA certificates (chain building ONLY — not trusted)
  │   └── crl/         CRLs for CAs in issuers/certs
  ├── own/
  │   ├── certs/       Application's own certificates
  │   ├── private/
  │   │   └── private_key.pem
  │   └── ecc-nistP256/    One folder for each added slot (option `slots`, experimental)
  │       ├── certs/       The certificates of that certificate type
  │       └── private/
  │           └── private_key.pem
  ├── rejected/        Rejected certificates
  └── trusted/
      ├── certs/       Explicitly trusted certificates (leaf AND CA)
      └── crl/         CRLs for CAs in trusted/certs
```

---

## OPC UA Part 12 Trust Semantics

> [!IMPORTANT]
> A CA certificate in `issuers/certs` is **only** used for chain building.
> It does **not** grant trust. To trust certificates signed by a CA,
> the CA certificate must **also** be in `trusted/certs`.

### Folder Roles

| Folder           | Role               | Used for                                         |
| ---------------- | ------------------ | ------------------------------------------------ |
| `trusted/certs`  | **Trust decision** | Explicitly trusted certs (leaf or CA)             |
| `trusted/crl`    | Revocation check   | CRLs for CAs in `trusted/certs`                  |
| `issuers/certs`  | **Chain building** | CA certs needed to complete chains (NOT trusted!) |
| `issuers/crl`    | Revocation check   | CRLs for CAs in `issuers/certs`                  |

### Certificate Verification Flow

When `verifyCertificate(cert, { acceptCertificateWithValidIssuerChain: true })` is called:

1. **Chain building** — `findIssuerCertificate()` searches `issuers/certs`
   and `trusted/certs` for the CA that signed the certificate.
2. **Issuer validation** — The issuer CA itself is recursively verified.
3. **CRL check** — A matching CRL must exist in `issuers/crl` or `trusted/crl`.
4. **Trust decision** — The issuer CA must be in `trusted/certs` for
   `hasTrustedIssuer` to be `true`.

If the CA is **only** in `issuers/certs`, the result is
`BadCertificateUntrusted` — even with `acceptCertificateWithValidIssuerChain`.

### Installing a CA Certificate (Correct Pattern)

```typescript
import { readCertificate, readCertificateRevocationList } from "node-opcua-crypto";

const caCert = readCertificateChain("path/to/ca_cert.der");
const caCrl = readCertificateRevocationList("path/to/ca_crl.crl");

// Step 1: Add to issuers store (chain building)
// Step 2: Add to trusted store (trust decision) — via addInTrustList=true
await cm.addIssuer(caCert, false, true);

// Step 3: Install the CRL
await cm.addRevocationList(caCrl, "issuers");
```

This is equivalent to the longer form:

```typescript
await cm.addIssuer(caCert);
await cm.trustCertificate(caCert);
await cm.addRevocationList(caCrl, "issuers");
```

After this setup, `checkCertificate(clientCert)` will return
`StatusCodes.Good` for any valid, non-revoked certificate signed by this CA.
