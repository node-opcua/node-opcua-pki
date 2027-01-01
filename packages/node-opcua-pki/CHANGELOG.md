# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

## [7.4.6](https://github.com/node-opcua/node-opcua-pki/compare/v7.4.5...v7.4.6) (2027-01-01)

### Bug Fixes

* **certificate-manager:** an automatic check never takes trust away ([1f800cd](https://github.com/node-opcua/node-opcua-pki/commit/1f800cdd93485a858cceee9be5cc224341e01e5c))


## [7.4.5](https://github.com/node-opcua/node-opcua-pki/compare/v7.4.4...v7.4.5) (2026-12-31)

### Bug Fixes

* update node-opcua-crypto to 6.9.1 ([b2f1390](https://github.com/node-opcua/node-opcua-pki/commit/b2f1390538e412d3e431f84051e92aba04cea361))


## [7.4.4](https://github.com/node-opcua/node-opcua-pki/compare/v7.4.3...v7.4.4) (2026-12-22)

**Note:** Version bump only for package node-opcua-pki





## [7.4.3](https://github.com/node-opcua/node-opcua-pki/compare/v7.4.2...v7.4.3) (2026-12-22)

**Note:** Version bump only for package node-opcua-pki





## [7.4.2](https://github.com/node-opcua/node-opcua-pki/compare/v7.4.1...v7.4.2) (2026-12-20)

**Note:** Version bump only for package node-opcua-pki





## [7.4.1](https://github.com/node-opcua/node-opcua-pki/compare/v7.4.0...v7.4.1) (2026-12-03)

### Bug Fixes

* update node-opcua-crypto to 6.8.0 ([3810d00](https://github.com/node-opcua/node-opcua-pki/commit/3810d006d3245ceed3bf76e518a316e3a881bb90))


# [7.4.0](https://github.com/node-opcua/node-opcua-pki/compare/v7.3.1...v7.4.0) (2026-12-03)

### Features

* a slot reads its private key file again with forgetPrivateKey ([18b1462](https://github.com/node-opcua/node-opcua-pki/commit/18b1462701f9e2da3df9277ad72a8626ae2da5e2))


## [7.3.1](https://github.com/node-opcua/node-opcua-pki/compare/v7.3.0...v7.3.1) (2026-12-02)

**Note:** Version bump only for package node-opcua-pki





# [7.3.0](https://github.com/node-opcua/node-opcua-pki/compare/v7.2.1...v7.3.0) (2026-12-01)

### Features

* a certificate store has one slot for each certificate type ([4181da9](https://github.com/node-opcua/node-opcua-pki/commit/4181da9c444dea644204c1dad6b8d36a8cdf1c95))


## [7.2.1](https://github.com/node-opcua/node-opcua-pki/compare/v7.2.0...v7.2.1) (2026-11-30)

**Note:** Version bump only for package node-opcua-pki





# [7.2.0](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.6...v7.2.0) (2026-11-30)

### Bug Fixes

* **pki:** initialize() waits for a running call (thanks Mehdi Cherif) ([a0f1bd8](https://github.com/node-opcua/node-opcua-pki/commit/a0f1bd832f29c2fe5aea9d7ff1865f7ac0b337c1)), closes [#64](https://github.com/node-opcua/node-opcua-pki/issues/64) [#65](https://github.com/node-opcua/node-opcua-pki/issues/65)
* **pki:** treat a well-formed certificate with any key as unknown ([20022c3](https://github.com/node-opcua/node-opcua-pki/commit/20022c35d8720b320600ada0bf56333b4e87b4d8))

### Features

* **ca:** a certificate authority with an elliptic curve private key ([6275d52](https://github.com/node-opcua/node-opcua-pki/commit/6275d52517dc6d779c43c1335da6985c310fdceb))
* **pki:** a CertificateManager with an elliptic curve private key ([8e92ede](https://github.com/node-opcua/node-opcua-pki/commit/8e92ede2b532bb4513ce92636e446605adc53707))
* **pki:** an opaque elliptic curve key in the CertificateManager ([d774740](https://github.com/node-opcua/node-opcua-pki/commit/d774740ef64b5a01178ecf2816a59b0bf23a04fb))


## [7.1.6](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.5...v7.1.6) (2026-11-10)

**Note:** Version bump only for package node-opcua-pki





## [7.1.5](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.4...v7.1.5) (2026-11-10)

### Bug Fixes

* **crl:** store CRLs as .crl and never replace one with an older edition ([4a9346a](https://github.com/node-opcua/node-opcua-pki/commit/4a9346af746373a58bb2d360425716f5e4a97e89))


## [7.1.4](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.3...v7.1.4) (2026-10-24)

### Bug Fixes

* **watcher:** stop watching a deleted store folder ([#52](https://github.com/node-opcua/node-opcua-pki/issues/52)) ([3547b31](https://github.com/node-opcua/node-opcua-pki/commit/3547b3152b227c61b15c1e30e3823ec67e2fe3c8)), closes [paulmillr/chokidar#1467](https://github.com/paulmillr/chokidar/issues/1467)


## [7.1.3](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.2...v7.1.3) (2026-10-24)

### Bug Fixes

* **ca:** random 128-bit certificate serial numbers ([990c914](https://github.com/node-opcua/node-opcua-pki/commit/990c914a68e95e6760db84490a6c8f66a3a9f968))


## [7.1.2](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.1...v7.1.2) (2026-10-14)

**Note:** Version bump only for package node-opcua-pki





## [7.1.1](https://github.com/node-opcua/node-opcua-pki/compare/v7.1.0...v7.1.1) (2026-10-13)

**Note:** Version bump only for package node-opcua-pki





# [7.1.0](https://github.com/node-opcua/node-opcua-pki/compare/v7.0.4...v7.1.0) (2026-10-08)

**Note:** Version bump only for package node-opcua-pki





## [7.0.4](https://github.com/node-opcua/node-opcua-pki/compare/v7.0.3...v7.0.4) (2026-10-05)

### Bug Fixes

* **certificate-manager:** a trusted CA above a known issuer makes the chain trusted ([5b097e7](https://github.com/node-opcua/node-opcua-pki/commit/5b097e7e5a73202268ec40026a95704b933b327a))
* **certificate-manager:** revocation is read in the issuer's own CRLs; an accepted outdated issuer passes ([4057962](https://github.com/node-opcua/node-opcua-pki/commit/405796201121108f89deb2c72e699ee122baebda))


## [7.0.3](https://github.com/node-opcua/node-opcua-pki/compare/v7.0.2...v7.0.3) (2026-10-01)

### Bug Fixes

* **certificate-manager:** a late watcher unlink no longer drops a file written back ([8ebb172](https://github.com/node-opcua/node-opcua-pki/commit/8ebb172ffbeff4c6b5b4dd19f33d5e29c618c15d))
* treat a certificate with an empty authorityKeyIdentifier as self-signed ([c0e4011](https://github.com/node-opcua/node-opcua-pki/commit/c0e4011f52f7838056e3f8f244b312a0cfee51ab))


## [7.0.2](https://github.com/node-opcua/node-opcua-pki/compare/v7.0.1...v7.0.2) (2026-10-01)

**Note:** Version bump only for package node-opcua-pki





## [7.0.1](https://github.com/node-opcua/node-opcua-pki/compare/v7.0.0...v7.0.1) (2026-09-27)

**Note:** Version bump only for package node-opcua-pki





# [7.0.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.22.0...v7.0.0) (2026-09-18)

* feat!: ESM-only, unbundled tsc build matching the node-opcua scheme ([4477b5b](https://github.com/node-opcua/node-opcua-pki/commit/4477b5bfe96213d24c1c3332ebfaccef0838845b))

### Bug Fixes

* **security:** contain certificate store writes to prevent CN path traversal ([f892108](https://github.com/node-opcua/node-opcua-pki/commit/f892108162e4d016d01490a9a537fc759eb9056d))
* **security:** reject best-fit-unsafe characters in openssl arguments ([a871ca4](https://github.com/node-opcua/node-opcua-pki/commit/a871ca494af8871ef42dad3de7a38b7c1de0508c))

### BREAKING CHANGES

* node-opcua-pki no longer ships a CommonJS build.
  require("node-opcua-pki") stops resolving on Node < 22.12; consumers on older
  Node must use dynamic import(). node-opcua consumes it via ESM import only.


# [6.22.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.21.0...v6.22.0) (2026-08-29)

### Features

* **certificate-manager:** CSR over an opaque key ([4177bfa](https://github.com/node-opcua/node-opcua-pki/commit/4177bfad7b399ddb44999690b7c59d8300f2cd24))
* **certificate-manager:** opaque private key via keyOperations ([e92b784](https://github.com/node-opcua/node-opcua-pki/commit/e92b784e9c132e4fe51311eb678c021b393c6341))
* **certificate-manager:** self-signed certificate over an opaque key ([41f7c5f](https://github.com/node-opcua/node-opcua-pki/commit/41f7c5fbaad421975a0370bc4f959fed56f4de9a))


# [6.21.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.20.0...v6.21.0) (2026-08-22)

### Bug Fixes

* **certificate-manager:** never terminate the host process ([6bd887f](https://github.com/node-opcua/node-opcua-pki/commit/6bd887f86f12c9b3ebf8405bd3a0e36fbb70058c))

### Features

* **ca:** openssl-free CertificateAuthority, HSM/KMS-held keys, native PKCS[#12](https://github.com/node-opcua/node-opcua-pki/issues/12) ([4036cec](https://github.com/node-opcua/node-opcua-pki/commit/4036cec632ef3eb9e6b6c1871bc533e5307fecb4))


# [6.20.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.19.1...v6.20.0) (2026-08-19)

### Bug Fixes

* **ca:** await demo revocation; quote the CA dir in caconfig.cnf ([5c43274](https://github.com/node-opcua/node-opcua-pki/commit/5c43274130e990ffb4072f1f482c24c396cc8e95))
* **security:** invoke openssl without a shell ([20e2e81](https://github.com/node-opcua/node-opcua-pki/commit/20e2e81a1473275a8294e6705e155b1d0a81c73a))

### Features

* **security:** passphrase-protected private key for CertificateAuthority ([fe09dfd](https://github.com/node-opcua/node-opcua-pki/commit/fe09dfdc8072df830c08e0ba1799353975209226))
* **security:** private-key hardening for CertificateManager and openssl calls ([c69febd](https://github.com/node-opcua/node-opcua-pki/commit/c69febdf34d1877fee5918c5b7348f41465086ea))


## [6.19.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.19.0...v6.19.1) (2026-08-16)

**Note:** Version bump only for package node-opcua-pki





# [6.19.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.18.0...v6.19.0) (2026-07-29)


### Bug Fixes

* **exports:** declare types per condition so ESM consumers compile ([8fd3d60](https://github.com/node-opcua/node-opcua-pki/commit/8fd3d606cf832c1620a7460ebc6344bfeffe14d6))





# [6.18.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.17.0...v6.18.0) (2026-06-24)


### Bug Fixes

* replace wget-improved-2 with native fetch, detect system OpenSSL ([0346b10](https://github.com/node-opcua/node-opcua-pki/commit/0346b106d509cf5f484c5d7148e6447b46fddde6))





# [6.17.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.16.0...v6.17.0) (2026-05-13)

**Note:** Version bump only for package node-opcua-pki





# [6.16.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.15.0...v6.16.0) (2026-05-12)


### Features

* **ca:** support sub-day validity via validityMs + getCapabilities() ([ebc4711](https://github.com/node-opcua/node-opcua-pki/commit/ebc4711c56b345807baa7103c62bcd93002ec61f))





# [6.15.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.14.0...v6.15.0) (2026-05-12)


### Features

* **ca:** opt-in CDP & AIA extensions in issued certificates ([0ed2da9](https://github.com/node-opcua/node-opcua-pki/commit/0ed2da923f8bfcc9e48c453e6fbb3318e9f92a8b))





# [6.14.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.13.0...v6.14.0) (2026-04-30)


### Bug Fixes

* **ca:** emit SubjectAltName on CA self-signed certificate ([c3e668d](https://github.com/node-opcua/node-opcua-pki/commit/c3e668dc973125357c636f28c3ce65f8bb2e1ab2))





# [6.13.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.12.2...v6.13.0) (2026-04-12)


### Features

* **CertificateManager:** add completeCertificateChain ([91f53b1](https://github.com/node-opcua/node-opcua-pki/commit/91f53b1c6ba1290cfc5b819704bc7a00faee818c))
* **pki:** add disableFileWatchers option to relax event loop ([1ad2c1b](https://github.com/node-opcua/node-opcua-pki/commit/1ad2c1beb1d69b3aebbfd36a84f7f4fb8e52a7f0))





## [6.12.2](https://github.com/node-opcua/node-opcua-pki/compare/v6.12.1...v6.12.2) (2026-04-10)


### Bug Fixes

* preserve certificate chains on disk in CertificateManager ([18426b4](https://github.com/node-opcua/node-opcua-pki/commit/18426b49a52fe6ff5970d201307fd2f7218bc7d0))





## [6.12.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.12.0...v6.12.1) (2026-04-04)

**Note:** Version bump only for package node-opcua-pki





# [6.12.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.11.1...v6.12.0) (2026-03-29)


### Bug Fixes

* **pki:** Handle Certificate[] natively in makeFingerprint ([bda68fb](https://github.com/node-opcua/node-opcua-pki/commit/bda68fb36f2d2773b207d4fc07094c4e311a629e))





## [6.11.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.11.0...v6.11.1) (2026-03-26)

**Note:** Version bump only for package node-opcua-pki





# [6.11.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.10.2...v6.11.0) (2026-03-25)


### Bug Fixes

* **pki:** CRL filenames no longer contain ([3d2a24d](https://github.com/node-opcua/node-opcua-pki/commit/3d2a24d6e5d98ec0a1a5b142dd26a129a3c9bbe7))


### Features

* **ca:** add generateKeyPairAndSignDER method ([ece765b](https://github.com/node-opcua/node-opcua-pki/commit/ece765bcdc30f7634eefe6086419741e65d56a87))
* **ca:** add subordinate CA support with manual ([8df521f](https://github.com/node-opcua/node-opcua-pki/commit/8df521f6f1915a0478667597114bf84013a20404))
* **ca:** issuer chain support and code cleanup ([587b1ba](https://github.com/node-opcua/node-opcua-pki/commit/587b1bac02cba3d4d9ce46ff598228e66c6c641c))





## [6.10.2](https://github.com/node-opcua/node-opcua-pki/compare/v6.10.1...v6.10.2) (2026-03-24)


### Bug Fixes

* **ca:** recover from partial CA initialization ([a59f971](https://github.com/node-opcua/node-opcua-pki/commit/a59f971f675d462297fbc92b8b820bc97861acfa))





## [6.10.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.10.0...v6.10.1) (2026-03-24)


### Bug Fixes

* **ca:** use separate v3_ca_req section for CSR generation ([dbadb7e](https://github.com/node-opcua/node-opcua-pki/commit/dbadb7eef18903c3df51802dc2f65a679d576817))





# [6.10.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.9.0...v6.10.0) (2026-03-24)


### Bug Fixes

* **ca:** use `keyid` instead of `keyid:always,issuer:always` ([72e6f8d](https://github.com/node-opcua/node-opcua-pki/commit/72e6f8dca5ea3a73602b0c36d3d9455223279a73))





# [6.9.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.8.2...v6.9.0) (2026-03-20)


### Bug Fixes

* **ca:** revokeCertificateDER now uses stored cert ([ecde299](https://github.com/node-opcua/node-opcua-pki/commit/ecde2991f8b3ad4c324980daafa9b0527c5d7ded))
* strip OpenSSL text dump from PEM accessors ([65f4474](https://github.com/node-opcua/node-opcua-pki/commit/65f447431b9f250a924d0b91cd2ea86dcb631f1f))


### Features

* **ca:** add buffer-based cert & CRL accessors ([641e482](https://github.com/node-opcua/node-opcua-pki/commit/641e482373831a5c7065f2df26bd2df91ab106e6))
* **ca:** add buffer-based sign & revoke methods ([aa1b0ac](https://github.com/node-opcua/node-opcua-pki/commit/aa1b0acf8564a78c51c27dd31982274f32ae238f))
* **ca:** add certificate database API (US-057) ([cc01917](https://github.com/node-opcua/node-opcua-pki/commit/cc01917efa90e2bbb6151c5fc2e30dcf7cd6860a))





## [6.8.2](https://github.com/node-opcua/node-opcua-pki/compare/v6.8.1...v6.8.2) (2026-03-08)


### Features

* **pki:** add isTrustListEmpty() and ([227a95d](https://github.com/node-opcua/node-opcua-pki/commit/227a95de56baccb9d5cdb64fe7fb32bc06fc7ac4))





## [6.8.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.8.0...v6.8.1) (2026-03-07)

**Note:** Version bump only for package node-opcua-pki





# [6.8.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.7.3...v6.8.0) (2026-03-03)

**Note:** Version bump only for package node-opcua-pki





## [6.7.3](https://github.com/node-opcua/node-opcua-pki/compare/v6.7.2...v6.7.3) (2026-03-02)


### Bug Fixes

* drain pending locks in CertificateManager.dispose() ([0b546dd](https://github.com/node-opcua/node-opcua-pki/commit/0b546dd499e2ea15296c3e0dba3704f4a1813fc4))





## [6.7.2](https://github.com/node-opcua/node-opcua-pki/compare/v6.7.1...v6.7.2) (2026-03-01)


### Bug Fixes

* prevent EPERM crash on Windows + Node < 22 ([9fef706](https://github.com/node-opcua/node-opcua-pki/commit/9fef706f5e78da7c4c99bd0d3f92c34bfd36e27e))





## [6.7.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.7.0...v6.7.1) (2026-02-27)


### Bug Fixes

* **certificate-manager:** avoid double .lock suffix ([f161ff2](https://github.com/node-opcua/node-opcua-pki/commit/f161ff23ef0d447dab388458db9222c144683294))


### Performance Improvements

* **certificate-manager:** add LRU cache for ([f0e9126](https://github.com/node-opcua/node-opcua-pki/commit/f0e9126ab362cad68210c1047da08e4bc73eec33))





# [6.7.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.6.0...v6.7.0) (2026-02-26)


### Bug Fixes

* emit certificateAdded for certs written before ([e229161](https://github.com/node-opcua/node-opcua-pki/commit/e2291618ef8d8701fb0053ccdfa480990d508150))
* macOS CI test failures for stale issuer index ([610e54f](https://github.com/node-opcua/node-opcua-pki/commit/610e54ff64f9a4f682349fb9050e5897af454b1a))





# [6.6.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.5.1...v6.6.0) (2026-02-26)


### Features

* deferred watcher init and event emission ([f813c6f](https://github.com/node-opcua/node-opcua-pki/commit/f813c6f26c2c6fca16e7e0bad6999dcd748d5664))





## [6.5.1](https://github.com/node-opcua/node-opcua-pki/compare/v6.5.0...v6.5.1) (2026-02-23)

**Note:** Version bump only for package node-opcua-pki





# [6.5.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.4.0...v6.5.0) (2026-02-22)


### Bug Fixes

* keep fs.watch interception until chokidar ready event and add before/after checkAllDisposed guards ([6fef633](https://github.com/node-opcua/node-opcua-pki/commit/6fef633a26168e6fd6478dde2cb0bd46906384ff))
* prevent undisposed CertificateManager from blocking ([0fbe111](https://github.com/node-opcua/node-opcua-pki/commit/0fbe111a2eb68b6e53fb5db9cbc711b09265d21c))


* refactor!: sanitize public API and add JSDoc documentation ([ff8903f](https://github.com/node-opcua/node-opcua-pki/commit/ff8903fa3929782c6dd732583b6965e353ad5057))


### Features

* **pki:** Enhance PFX toolbox and certificate verification ([a81b9c9](https://github.com/node-opcua/node-opcua-pki/commit/a81b9c9dbed9743218b21865e134a71183bcc4f0)), closes [PKCS#12](https://github.com/PKCS/issues/12)


### BREAKING CHANGES

* `pki_main` is no longer exported from the
public API. The CLI binary now imports it directly from the
internal module.

- remove `pki_main` from public API (index.ts); the CLI
  (`bin/pki.ts`) now imports directly from internal path
- remove internal helpers from public API: `g_config`,
  `mkdirRecursiveSync`, `warningLog`, `makePath`, `quote`
- move `Params` type import to internal path in tests
- update all test imports to use `node-opcua-pki-priv/...`
  paths for internal symbols
- fix `reloadCertificates` tests that incorrectly disabled
  `untrustUnknownCertificate` (causing false "Good" status)

- add comprehensive JSDoc to `CertificateAuthority` class,
  `CertificateAuthorityOptions`, and all public members
- add comprehensive JSDoc to `CertificateManager` class,
  all public/protected methods, getters, fields, and the
  `findIssuerCertificateInChain` standalone function
- add JSDoc to all exported types and interfaces in
  `common.ts`: `KeySize`, `Filename`, `CertificateStatus`,
  `ProcessAltNamesParam`, `Params`, `StartDateEndDateParam`,
  `CreateSelfSignCertificateParam`, etc.
- add JSDoc to `CertificateManagerOptions`,
  `CreateSelfSignCertificateParam1`,
  `VerifyCertificateOptions`, `VerificationStatus`,
  `CertificateManagerState`
- mark `KeyLength` as @deprecated in favor of `KeySize`
- clean up old-style `@method`/`@async` JSDoc tags





# [6.4.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.3.0...v6.4.0) (2026-02-20)


### Bug Fixes

* add mutex to _moveCertificate, fix dispose ([32b76b5](https://github.com/node-opcua/node-opcua-pki/commit/32b76b560848e9b94baa8ebccb0e5122aa32f919))
* **CertificateManager:** scan issuers folder from disk ([25a8c15](https://github.com/node-opcua/node-opcua-pki/commit/25a8c15c28c0215d8df072e68e42473734dff0b0))


### Features

* **CertificateManager:** add reloadCertificates and ([033204c](https://github.com/node-opcua/node-opcua-pki/commit/033204cb3ae77c1438143e3cd82467f779a928b8))


### Performance Improvements

* cache exploreCertificate results in Entry ([9956ecf](https://github.com/node-opcua/node-opcua-pki/commit/9956ecfbcd2cea2bed2c4d1ef16bdddc8c35802f))





# [6.3.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.2.0...v6.3.0) (2026-02-20)


### Bug Fixes

* **CertificateManager:** use lightweight chain validation ([ec3850f](https://github.com/node-opcua/node-opcua-pki/commit/ec3850f807a387d8932dfd92ced1be9ccabd17ee))





# [6.2.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.1.0...v6.2.0) (2026-02-20)


### Features

* **CertificateManager:** add certificate management and validation API ([d0c6ceb](https://github.com/node-opcua/node-opcua-pki/commit/d0c6cebb3897ae9e40f6aaeb8a619c2f7b783073))





# [6.1.0](https://github.com/node-opcua/node-opcua-pki/compare/v6.0.0...v6.1.0) (2026-02-20)

**Note:** Version bump only for package node-opcua-pki





# [6.0.0](https://github.com/node-opcua/node-opcua-pki/compare/v1.1.0...v6.0.0) (2026-02-20)


### Bug Fixes

* resolve test failures after monorepo restructuring ([747fc75](https://github.com/node-opcua/node-opcua-pki/commit/747fc75c8be09104fb43cc37fc3d9803dc8788e2))
* update test imports for monorepo structure ([5cc9ebe](https://github.com/node-opcua/node-opcua-pki/commit/5cc9ebe90ca39b0c45163597c2aed500f07d5431))
