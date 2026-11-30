import nodeCrypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
    certificateMatchesPrivateKey,
    convertPEMtoDER,
    exploreCertificate,
    generatePrivateKeyFile,
    identifyDERContent,
    readCertificate,
    readCertificateChain,
    verifyCrlIssuedByCertificate
} from "node-opcua-crypto";
import { CertificateAuthority, CertificateManager, type PrivateKeyAlgorithm } from "node-opcua-pki";
import type {
    PrivateKeyAlgorithm as PrivateKeyAlgorithmFromCore,
    PrivateKeyDescription as PrivateKeyDescriptionFromCore
} from "node-opcua-pki-priv/core";
import should from "should";
import { EC_P256_SHA256, RSA_SHA256, StubHsmSigner } from "./_ca_backends";
import { beforeTest } from "./helpers";

const curves = [
    { namedCurve: "prime256v1", signature: "ecdsaWithSHA256" },
    { namedCurve: "secp384r1", signature: "ecdsaWithSHA384" },
    { namedCurve: "secp521r1", signature: "ecdsaWithSHA512" },
    { namedCurve: "brainpoolP256r1", signature: "ecdsaWithSHA256" },
    { namedCurve: "brainpoolP384r1", signature: "ecdsaWithSHA384" },
    { namedCurve: "brainpoolP512r1", signature: "ecdsaWithSHA512" }
] as const;

/** A certificate as OpenSSL reads it (through node:crypto), not as the library that made it. */
const openSslView = (certificate: string | Buffer) =>
    new nodeCrypto.X509Certificate(typeof certificate === "string" ? readCertificateChain(certificate)[0] : certificate);

const caKeyOnDisk = (ca: CertificateAuthority, passphrase?: string) =>
    nodeCrypto.createPrivateKey({ key: fs.readFileSync(ca.privateKey, "utf-8"), format: "pem", passphrase });

describe("CertificateAuthority with an elliptic curve private key", function () {
    const testData = beforeTest(this);

    let folder: string;
    const at = (name: string) => path.join(folder, name);
    before(async () => {
        folder = path.join(testData.tmpFolder, "ECC_CERTIFICATE_AUTHORITY");
        await fs.promises.rm(folder, { recursive: true, force: true });
        await fs.promises.mkdir(folder, { recursive: true });
    });

    /** A request from an application store whose key is of the kind `keyAlgorithm` asks for. */
    async function requestFrom(
        name: string,
        keyAlgorithm: PrivateKeyAlgorithm
    ): Promise<{ csrFile: string; cm: CertificateManager }> {
        const cm = new CertificateManager({ location: at(`store_${name}`), keyAlgorithm });
        await cm.initialize();
        const csrFile = await cm.createCertificateRequest({
            applicationUri: `urn:test:${name}`,
            subject: `CN=${name}`,
            dns: ["localhost"]
        });
        return { csrFile, cm };
    }

    async function sign(ca: CertificateAuthority, name: string, keyAlgorithm: PrivateKeyAlgorithm): Promise<string> {
        const { csrFile, cm } = await requestFrom(name, keyAlgorithm);
        try {
            const certificateFile = at(`${name}.pem`);
            await ca.signCertificateRequest(certificateFile, csrFile, {
                applicationUri: `urn:test:${name}`,
                startDate: new Date(),
                validity: 30
            });
            should(certificateMatchesPrivateKey(readCertificateChain(certificateFile)[0], await cm.getPrivateKey())).eql(true);
            return certificateFile;
        } finally {
            await cm.dispose();
        }
    }

    for (const { namedCurve, signature } of curves) {
        describe(`a root CA on ${namedCurve}`, () => {
            const keyAlgorithm: PrivateKeyAlgorithm = { type: "ec", namedCurve };
            let ca: CertificateAuthority;

            before(async () => {
                ca = new CertificateAuthority({
                    keyAlgorithm,
                    location: at(`root_${namedCurve}`),
                    subject: `/CN=Root on ${namedCurve}`,
                    backend: "native"
                });
                await ca.initialize();
            });

            it("generates its key on that curve and a self-signed CA certificate that OpenSSL verifies", () => {
                should(caKeyOnDisk(ca).asymmetricKeyType).eql("ec");
                should(caKeyOnDisk(ca).asymmetricKeyDetails?.namedCurve).eql(namedCurve);

                const certificate = openSslView(ca.caCertificate);
                should(certificate.verify(certificate.publicKey)).eql(true);
                should(certificate.publicKey.equals(nodeCrypto.createPublicKey(caKeyOnDisk(ca)))).eql(true);
                should(certificate.ca).eql(true);

                const info = exploreCertificate(readCertificate(ca.caCertificate));
                should(info.signatureAlgorithm.identifier).eql(signature);
                should(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).eql(namedCurve);
                should(info.tbsCertificate.extensions?.keyUsage?.keyCertSign).eql(true);
                should(info.tbsCertificate.extensions?.keyUsage?.cRLSign).eql(true);
            });

            it("signs the request of an RSA application and of an elliptic curve application", async () => {
                const caKey = openSslView(ca.caCertificate).publicKey;
                for (const [name, leafAlgorithm] of [
                    [`rsa_under_${namedCurve}`, { type: "rsa", modulusLength: 2048 }],
                    [`ec_under_${namedCurve}`, { type: "ec", namedCurve: "prime256v1" }],
                    [`same_curve_under_${namedCurve}`, keyAlgorithm]
                ] as [string, PrivateKeyAlgorithm][]) {
                    const certificateFile = await sign(ca, name, leafAlgorithm);
                    should(openSslView(certificateFile).verify(caKey)).eql(true);
                    should(exploreCertificate(readCertificateChain(certificateFile)[0]).signatureAlgorithm.identifier).eql(
                        signature
                    );
                }
            });

            it("revokes a certificate with a CRL that verifies against the CA certificate", async () => {
                const certificateFile = await sign(ca, `revoked_under_${namedCurve}`, { type: "ec", namedCurve: "prime256v1" });
                await ca.revokeCertificate(certificateFile, { reason: "keyCompromise" });

                const crl = convertPEMtoDER(fs.readFileSync(ca.revocationList, "utf-8"));
                should(verifyCrlIssuedByCertificate(crl, readCertificate(ca.caCertificate))).eql(true);
            });
        });
    }

    it("signs again after a restart, with the key that is there", async () => {
        const location = at("root_restart");
        const first = new CertificateAuthority({
            keyAlgorithm: { type: "ec", namedCurve: "secp384r1" },
            location,
            subject: "/CN=Restarted Root",
            backend: "native"
        });
        await first.initialize();
        const key = fs.readFileSync(first.privateKey, "utf-8");

        // opened again with no key option: the default asks for an RSA key
        const second = new CertificateAuthority({ location, subject: "/CN=Restarted Root", backend: "native" });
        await second.initialize();
        should(fs.readFileSync(second.privateKey, "utf-8")).eql(key);
        const certificateFile = await sign(second, "after_restart", { type: "ec", namedCurve: "brainpoolP256r1" });
        should(openSslView(certificateFile).verify(openSslView(second.caCertificate).publicKey)).eql(true);
        should(exploreCertificate(readCertificateChain(certificateFile)[0]).signatureAlgorithm.identifier).eql("ecdsaWithSHA384");
    });

    it("warns when the key that is there is not the one keyAlgorithm asks for, and keeps it", async () => {
        const location = at("root_mismatch");
        const first = new CertificateAuthority({ location, subject: "/CN=Mismatch Root", backend: "native" });
        await first.initialize();
        const key = fs.readFileSync(first.privateKey, "utf-8");

        const lines: string[] = [];
        const original = console.log;
        console.log = (...args: unknown[]) => {
            lines.push(args.join(" "));
        };
        try {
            const second = new CertificateAuthority({
                keyAlgorithm: { type: "ec", namedCurve: "prime256v1" },
                location,
                subject: "/CN=Mismatch Root",
                backend: "native"
            });
            await second.initialize();
        } finally {
            console.log = original;
        }
        const warnings = lines.filter((line) => line.includes("'keyAlgorithm' asks for"));
        should(warnings.length).eql(1);
        should(warnings[0]).match(/is an RSA key of 2048 bits, and 'keyAlgorithm' asks for an elliptic curve key on prime256v1/);
        should(fs.readFileSync(first.privateKey, "utf-8")).eql(key);
    });

    it("encrypts its elliptic curve key when a passphrase is configured, and signs with it", async () => {
        const privateKeyPassphrase = "correct horse battery staple";
        const ca = new CertificateAuthority({
            keyAlgorithm: { type: "ec", namedCurve: "brainpoolP384r1" },
            location: at("root_passphrase"),
            subject: "/CN=Protected Root",
            backend: "native",
            privateKeyPassphrase
        });
        await ca.initialize();
        should(fs.readFileSync(ca.privateKey, "utf-8")).match(/ENCRYPTED PRIVATE KEY/);
        should(caKeyOnDisk(ca, privateKeyPassphrase).asymmetricKeyDetails?.namedCurve).eql("brainpoolP384r1");

        const certificateFile = await sign(ca, "under_protected_root", { type: "rsa", modulusLength: 2048 });
        should(openSslView(certificateFile).verify(openSslView(ca.caCertificate).publicKey)).eql(true);
    });

    describe("an intermediate CA on a curve", () => {
        for (const [rootName, rootAlgorithm] of [
            ["an RSA root", { type: "rsa", modulusLength: 2048 }],
            ["a root on a curve", { type: "ec", namedCurve: "secp521r1" }]
        ] as [string, PrivateKeyAlgorithm][]) {
            it(`is signed by ${rootName}, signs a certificate, and renews its own certificate`, async () => {
                const tag = rootAlgorithm.type;
                const root = new CertificateAuthority({
                    keyAlgorithm: rootAlgorithm,
                    location: at(`chain_root_${tag}`),
                    subject: `/CN=Chain Root ${tag}`,
                    backend: "native"
                });
                await root.initialize();

                const intermediate = new CertificateAuthority({
                    keyAlgorithm: { type: "ec", namedCurve: "brainpoolP256r1" },
                    location: at(`chain_intermediate_${tag}`),
                    subject: `/CN=Chain Intermediate ${tag}`,
                    backend: "native"
                });
                const created = await intermediate.initializeCSR();
                should(created.status).eql("created");
                const signedFile = at(`chain_intermediate_${tag}_signed.pem`);
                await root.signCACertificateRequest(signedFile, (created as { csrPath: string }).csrPath, { validity: 3650 });
                await intermediate.installCACertificate(signedFile);

                const rootKey = openSslView(root.caCertificate).publicKey;
                const intermediateCertificate = openSslView(intermediate.caCertificate);
                should(intermediateCertificate.verify(rootKey)).eql(true);
                should(intermediateCertificate.ca).eql(true);

                const leafFile = await sign(intermediate, `chain_leaf_${tag}`, { type: "ec", namedCurve: "prime256v1" });
                should(openSslView(leafFile).verify(intermediateCertificate.publicKey)).eql(true);

                // renewal: the same key, a new certificate from the root
                const renewal = await intermediate.renewCSR(999999);
                should(renewal.status).eql("expired");
                const renewedFile = at(`chain_intermediate_${tag}_renewed.pem`);
                await root.signCACertificateRequest(renewedFile, (renewal as { csrPath: string }).csrPath, { validity: 3650 });
                should((await intermediate.installCACertificate(renewedFile)).status).eql("success");

                const renewed = openSslView(intermediate.caCertificate);
                should(renewed.verify(rootKey)).eql(true);
                should(renewed.publicKey.equals(intermediateCertificate.publicKey)).eql(true);
                const afterRenewal = await sign(intermediate, `chain_leaf_after_renewal_${tag}`, {
                    type: "rsa",
                    modulusLength: 2048
                });
                should(openSslView(afterRenewal).verify(renewed.publicKey)).eql(true);
            });
        }
    });

    describe("a key pair that the CA generates for a device", () => {
        let rsaCa: CertificateAuthority;
        let ecCa: CertificateAuthority;
        before(async () => {
            rsaCa = new CertificateAuthority({ location: at("keygen_rsa_ca"), subject: "/CN=Keygen RSA CA", backend: "native" });
            await rsaCa.initialize();
            ecCa = new CertificateAuthority({
                keyAlgorithm: { type: "ec", namedCurve: "secp384r1" },
                location: at("keygen_ec_ca"),
                subject: "/CN=Keygen EC CA",
                backend: "native"
            });
            await ecCa.initialize();
        });

        it("is on the curve that keyAlgorithm asks for, from an RSA CA and from a CA on a curve", async () => {
            for (const ca of [rsaCa, ecCa]) {
                const { certificateDer, privateKey } = await ca.generateKeyPairAndSignDER({
                    applicationUri: "urn:test:generated",
                    subject: "CN=Generated",
                    dns: ["localhost"],
                    validity: 30,
                    keyAlgorithm: { type: "ec", namedCurve: "brainpoolP512r1" }
                });
                const certificate = openSslView(certificateDer);
                should(certificate.verify(openSslView(ca.caCertificate).publicKey)).eql(true);
                should(exploreCertificate(certificateDer).tbsCertificate.subjectPublicKeyInfo.namedCurve).eql("brainpoolP512r1");
                should(certificateMatchesPrivateKey(certificateDer, privateKey)).eql(true);
            }
        });

        it("is an RSA key of 2048 bits when nothing is asked, as before", async () => {
            const { certificateDer } = await ecCa.generateKeyPairAndSignDER({
                applicationUri: "urn:test:generated:rsa",
                validity: 30
            });
            const key = exploreCertificate(certificateDer).tbsCertificate.subjectPublicKeyInfo;
            should(key.keyType).eql("rsa");
            should(key.keyLength).eql(256);
        });

        it("is on a curve also from a CA that drives the openssl program", async () => {
            const opensslCa = new CertificateAuthority({ location: at("keygen_openssl_ca"), subject: "/CN=Keygen OpenSSL CA" });
            await opensslCa.initialize();
            const { certificateDer, privateKey } = await opensslCa.generateKeyPairAndSignDER({
                applicationUri: "urn:test:generated:openssl",
                validity: 30,
                keyAlgorithm: { type: "ec", namedCurve: "brainpoolP256r1" }
            });
            should(openSslView(certificateDer).verify(openSslView(opensslCa.caCertificate).publicKey)).eql(true);
            should(exploreCertificate(certificateDer).tbsCertificate.subjectPublicKeyInfo.namedCurve).eql("brainpoolP256r1");
            should(certificateMatchesPrivateKey(certificateDer, privateKey)).eql(true);
        });

        it("goes in a PFX bundle", async () => {
            const pfx = await ecCa.generateKeyPairAndSignPFX({
                applicationUri: "urn:test:generated:pfx",
                validity: 30,
                passphrase: "Secret123!",
                keyAlgorithm: { type: "ec", namedCurve: "prime256v1" }
            });
            should(identifyDERContent(pfx)).eql("PKCS12");
        });

        it("refuses keySize together with keyAlgorithm", async () => {
            await should(
                rsaCa.generateKeyPairAndSignDER({
                    applicationUri: "urn:test:generated:both",
                    keySize: 2048,
                    keyAlgorithm: { type: "ec", namedCurve: "prime256v1" }
                })
            ).be.rejectedWith(/mutually exclusive/);
        });
    });

    it("self-signs a certificate for a key file on a curve, with the algorithm and the key usage of that key", async () => {
        const ca = new CertificateAuthority({ location: at("self_sign_ca"), subject: "/CN=Self Sign CA", backend: "native" });
        await ca.initialize();
        const keyFile = at("self_sign_key.pem");
        await generatePrivateKeyFile(keyFile, { type: "ec", namedCurve: "secp384r1" });

        const certificateFile = at("self_signed_by_ca.pem");
        await ca.createSelfSignedCertificate(certificateFile, keyFile, {
            applicationUri: "urn:test:self-signed",
            subject: "/CN=Self Signed",
            dns: ["localhost"],
            validity: 30
        } as never);

        const certificate = openSslView(certificateFile);
        should(certificate.verify(certificate.publicKey)).eql(true);
        should(certificate.publicKey.equals(nodeCrypto.createPublicKey(fs.readFileSync(keyFile, "utf-8")))).eql(true);
        const info = exploreCertificate(readCertificateChain(certificateFile)[0]);
        // the key is on secp384r1, so ECDSA with SHA-384: not the RSA algorithm of the CA
        should(info.signatureAlgorithm.identifier).eql("ecdsaWithSHA384");
        should(info.tbsCertificate.extensions?.keyUsage?.keyAgreement).eql(true);
        should(info.tbsCertificate.extensions?.keyUsage?.keyEncipherment).eql(false);
    });

    describe("getPrivateKeyDescription", () => {
        it("tells the key on disk, whatever keyAlgorithm asks for", async () => {
            const ec = new CertificateAuthority({
                keyAlgorithm: { type: "ec", namedCurve: "brainpoolP512r1" },
                location: at("described_ec"),
                subject: "/CN=Described EC",
                backend: "native"
            });
            await ec.initialize();
            should(await ec.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "brainpoolP512r1" });

            // the same folder, opened as if it were to hold an RSA key
            const reopened = new CertificateAuthority({
                location: at("described_ec"),
                subject: "/CN=Described EC",
                backend: "native"
            });
            should(reopened.keyAlgorithm).eql({ type: "rsa", modulusLength: 2048 });
            should(await reopened.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "brainpoolP512r1" });

            const rsa = new CertificateAuthority({
                location: at("described_rsa"),
                subject: "/CN=Described RSA",
                backend: "native"
            });
            await rsa.initialize();
            should(await rsa.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 2048 });
        });

        it("tells the key of an external signer from its public key", async () => {
            const onCurve = new CertificateAuthority({
                location: at("described_signer_ec"),
                subject: "/CN=Described Signer EC",
                signer: await StubHsmSigner.create(EC_P256_SHA256)
            });
            // the curve under its OpenSSL name, as for a key on disk
            should(await onCurve.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "prime256v1" });

            const rsa = new CertificateAuthority({
                location: at("described_signer_rsa"),
                subject: "/CN=Described Signer RSA",
                signer: await StubHsmSigner.create(RSA_SHA256)
            });
            should(await rsa.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 2048 });
        });

        it("has its types in the core entry point too", () => {
            const asked: PrivateKeyAlgorithmFromCore = { type: "ec", namedCurve: "prime256v1" };
            const described: PrivateKeyDescriptionFromCore = { type: "ec", namedCurve: "prime256v1" };
            should(asked).eql(described);
        });
    });

    describe("the key option of the CA", () => {
        it("defaults to an RSA key of 2048 bits, and keeps the earlier keySize", () => {
            const byDefault = new CertificateAuthority({ location: at("option_default"), backend: "native" });
            should(byDefault.keyAlgorithm).eql({ type: "rsa", modulusLength: 2048 });
            should(byDefault.keySize).eql(2048);
            should(byDefault.keyGenerationAlgorithm).eql(2048);

            const byKeySize = new CertificateAuthority({ keySize: 4096, location: at("option_key_size"), backend: "native" });
            should(byKeySize.keyAlgorithm).eql({ type: "rsa", modulusLength: 4096 });
            should(byKeySize.keySize).eql(4096);

            // the earlier option was never checked, and still is not
            const unusual = new CertificateAuthority({
                keySize: 8192 as unknown as 4096,
                location: at("option_unusual"),
                backend: "native"
            });
            should(unusual.keySize).eql(8192);
        });

        it("has no RSA key size to give when it generates an elliptic curve key", () => {
            const keyAlgorithm: PrivateKeyAlgorithm = { type: "ec", namedCurve: "secp384r1" };
            const ca = new CertificateAuthority({ keyAlgorithm, location: at("option_ec"), backend: "native" });
            should(ca.keyAlgorithm).eql(keyAlgorithm);
            should(ca.keyGenerationAlgorithm).eql(keyAlgorithm);
            should(() => ca.keySize).throw(/generates an elliptic curve key on secp384r1, which has no RSA key size/);
        });

        it("refuses keySize together with keyAlgorithm, an unsupported curve and an unsupported size", () => {
            const make = (options: Record<string, unknown>) => () =>
                new CertificateAuthority({ location: at("option_refused"), backend: "native", ...options } as never);
            should(make({ keySize: 2048, keyAlgorithm: { type: "ec", namedCurve: "prime256v1" } })).throw(/mutually exclusive/);
            should(make({ keyAlgorithm: { type: "ec", namedCurve: "secp256k1" } })).throw(/Unsupported elliptic curve: secp256k1/);
            should(make({ keyAlgorithm: { type: "rsa", modulusLength: 512 } })).throw(/Unsupported RSA key size: 512/);
            should(make({ keyAlgorithm: { type: "dsa" } })).throw(/must be of the form/);
            should(fs.existsSync(at("option_refused"))).eql(false);
        });
    });

    describe("the backend that drives the openssl program", () => {
        it("refuses, at construction, to generate a CA key on a curve", () => {
            should(
                () =>
                    new CertificateAuthority({
                        keyAlgorithm: { type: "ec", namedCurve: "prime256v1" },
                        location: at("openssl_ec")
                    })
            ).throw(/signs with an RSA CA key only.*elliptic curve key on prime256v1.*NativeCaBackend/);
            should(fs.existsSync(at("openssl_ec"))).eql(false);
        });

        it("refuses, at initialize, a CA folder whose key is on a curve", async () => {
            const location = at("openssl_on_ec_folder");
            const native = new CertificateAuthority({
                keyAlgorithm: { type: "ec", namedCurve: "prime256v1" },
                location,
                subject: "/CN=Folder With EC Key",
                backend: "native"
            });
            await native.initialize();

            const openssl = new CertificateAuthority({ location, subject: "/CN=Folder With EC Key" });
            await should(openssl.initialize()).be.rejectedWith(
                /is an elliptic curve key on prime256v1, and this backend signs with an RSA CA key only/
            );
        });
    });
});
