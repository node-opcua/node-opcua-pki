import nodeCrypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
    type AnyCurvePrivateKeyAlgorithm,
    certificateMatchesPrivateKey,
    convertPEMtoDER,
    exploreCertificate,
    exploreCertificateSigningRequest,
    generatePrivateKeyFile,
    readCertificate,
    readCertificateChain,
    readPrivateKey,
    x509
} from "node-opcua-crypto";
import { CertificateAuthority, CertificateManager } from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

const curves = [
    { namedCurve: "prime256v1", signature: "ecdsaWithSHA256" },
    { namedCurve: "secp384r1", signature: "ecdsaWithSHA384" },
    { namedCurve: "secp521r1", signature: "ecdsaWithSHA512" },
    { namedCurve: "brainpoolP256r1", signature: "ecdsaWithSHA256" },
    { namedCurve: "brainpoolP384r1", signature: "ecdsaWithSHA384" },
    { namedCurve: "brainpoolP512r1", signature: "ecdsaWithSHA512" }
] as const;

const selfSignedParams = (name: string) => ({
    applicationUri: `urn:test:${name}`,
    subject: `CN=${name}`,
    dns: ["localhost"],
    startDate: new Date(),
    validity: 365
});

/** The certificate as OpenSSL reads it (through node:crypto), not as the library that made it. */
const openSslView = (certificateFile: string) => new nodeCrypto.X509Certificate(fs.readFileSync(certificateFile));

const keyOnDisk = (cm: CertificateManager, passphrase?: string) =>
    nodeCrypto.createPrivateKey({ key: fs.readFileSync(cm.privateKey, "utf-8"), format: "pem", passphrase });

describe("CertificateManager with an elliptic curve private key", function () {
    const testData = beforeTest(this);

    let folder: string;
    before(async () => {
        folder = path.join(testData.tmpFolder, "ECC_CERTIFICATE_MANAGER");
        await fs.promises.rm(folder, { recursive: true, force: true });
        await fs.promises.mkdir(folder, { recursive: true });
    });

    async function withManager<T>(
        name: string,
        options: Partial<ConstructorParameters<typeof CertificateManager>[0]>,
        action: (cm: CertificateManager) => Promise<T>
    ): Promise<T> {
        const cm = new CertificateManager({ location: path.join(folder, name), ...options });
        try {
            await cm.initialize();
            return await action(cm);
        } finally {
            await cm.dispose();
        }
    }

    for (const { namedCurve, signature } of curves) {
        describe(`keyAlgorithm ${namedCurve}`, () => {
            const keyAlgorithm: AnyCurvePrivateKeyAlgorithm = { type: "ec", namedCurve };

            it("generates the key on that curve and a self-signed certificate that OpenSSL verifies", async () => {
                await withManager(`self_${namedCurve}`, { keyAlgorithm }, async (cm) => {
                    should(keyOnDisk(cm).asymmetricKeyType).eql("ec");
                    should(keyOnDisk(cm).asymmetricKeyDetails?.namedCurve).eql(namedCurve);

                    await cm.createSelfSignedCertificate(selfSignedParams(`self_${namedCurve}`));
                    const certificateFile = path.join(cm.rootDir, "own/certs/self_signed_certificate.pem");

                    const certificate = openSslView(certificateFile);
                    should(certificate.verify(certificate.publicKey)).eql(true);
                    should(certificate.publicKey.equals(nodeCrypto.createPublicKey(keyOnDisk(cm)))).eql(true);

                    const info = exploreCertificate(readCertificate(certificateFile));
                    should(info.signatureAlgorithm.identifier).eql(signature);
                    should(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).eql(namedCurve);
                    should(info.tbsCertificate.extensions?.keyUsage?.keyAgreement).eql(true);
                    should(info.tbsCertificate.extensions?.keyUsage?.keyEncipherment).eql(false);
                    should(certificateMatchesPrivateKey(readCertificate(certificateFile), await cm.getPrivateKey())).eql(true);
                });
            });

            it("creates a certificate request that a CA signs", async () => {
                const ca = new CertificateAuthority({
                    keySize: 2048,
                    location: path.join(folder, `ca_for_${namedCurve}`),
                    subject: "/CN=RsaCaForEllipticCurveRequests",
                    backend: "native"
                });
                await ca.initialize();

                await withManager(`request_${namedCurve}`, { keyAlgorithm }, async (cm) => {
                    const params = selfSignedParams(`request_${namedCurve}`);
                    const csrFile = await cm.createCertificateRequest(params);

                    const request = exploreCertificateSigningRequest(convertPEMtoDER(fs.readFileSync(csrFile, "utf-8")));
                    should(request.subjectPublicKeyInfo.namedCurve).eql(namedCurve);
                    should(request.signatureAlgorithm?.identifier).eql(signature);
                    should(request.extensionRequest.subjectAltName.uniformResourceIdentifier).eql([params.applicationUri]);

                    const certificateFile = path.join(cm.rootDir, "own/certs/issued.pem");
                    await ca.signCertificateRequest(certificateFile, csrFile, {
                        applicationUri: params.applicationUri,
                        startDate: new Date(),
                        validity: 30
                    });

                    const certificate = openSslView(certificateFile);
                    should(certificate.verify(openSslView(ca.caCertificate).publicKey)).eql(true);
                    should(certificate.publicKey.equals(nodeCrypto.createPublicKey(keyOnDisk(cm)))).eql(true);
                    // the CA writes the certificate followed by its own: the first one is the certificate
                    const issued = readCertificateChain(certificateFile)[0];
                    should(certificateMatchesPrivateKey(issued, await cm.getPrivateKey())).eql(true);
                });
            });
        });
    }

    it("lets a CA that works through the openssl program sign an elliptic curve request", async () => {
        const ca = new CertificateAuthority({
            keySize: 2048,
            location: path.join(folder, "ca_openssl"),
            subject: "/CN=OpenSslCaForEllipticCurveRequests"
        });
        await ca.initialize();

        for (const namedCurve of ["prime256v1", "brainpoolP384r1"] as const) {
            await withManager(`openssl_${namedCurve}`, { keyAlgorithm: { type: "ec", namedCurve } }, async (cm) => {
                const params = selfSignedParams(`openssl_${namedCurve}`);
                const csrFile = await cm.createCertificateRequest(params);
                const certificateFile = path.join(cm.rootDir, "own/certs/issued.pem");
                await ca.signCertificateRequest(certificateFile, csrFile, {
                    applicationUri: params.applicationUri,
                    startDate: new Date(),
                    validity: 30
                });
                const certificate = openSslView(certificateFile);
                should(certificate.verify(openSslView(ca.caCertificate).publicKey)).eql(true);
                should(certificate.publicKey.equals(nodeCrypto.createPublicKey(keyOnDisk(cm)))).eql(true);
            });
        }
    });

    it("encrypts the elliptic curve key when a passphrase is configured", async () => {
        const privateKeyPassphrase = "correct horse battery staple";
        await withManager(
            "with_passphrase",
            { keyAlgorithm: { type: "ec", namedCurve: "brainpoolP256r1" }, privateKeyPassphrase },
            async (cm) => {
                should(fs.readFileSync(cm.privateKey, "utf-8")).match(/ENCRYPTED PRIVATE KEY/);
                should(keyOnDisk(cm, privateKeyPassphrase).asymmetricKeyDetails?.namedCurve).eql("brainpoolP256r1");

                await cm.createSelfSignedCertificate(selfSignedParams("with_passphrase"));
                const certificate = openSslView(path.join(cm.rootDir, "own/certs/self_signed_certificate.pem"));
                should(certificate.verify(certificate.publicKey)).eql(true);
            }
        );
    });

    it("keeps a private key that is already there, whatever the option says", async () => {
        const name = "existing_key";
        const first = await withManager(name, { keyAlgorithm: { type: "ec", namedCurve: "secp384r1" } }, async (cm) =>
            fs.readFileSync(cm.privateKey, "utf-8")
        );

        // opened again with the default, which asks for an RSA key
        await withManager(name, {}, async (cm) => {
            should(fs.readFileSync(cm.privateKey, "utf-8")).eql(first);
            await cm.createSelfSignedCertificate(selfSignedParams(name));
            const info = exploreCertificate(readCertificate(path.join(cm.rootDir, "own/certs/self_signed_certificate.pem")));
            should(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).eql("secp384r1");
            should(info.signatureAlgorithm.identifier).eql("ecdsaWithSHA384");
        });
    });

    it("signs with an elliptic curve key that a privateKeyProvider gives", async () => {
        const keyFile = path.join(folder, "provided_key.pem");
        await generatePrivateKeyFile(keyFile, { type: "ec", namedCurve: "brainpoolP512r1" });
        const provided = readPrivateKey(keyFile);

        await withManager("with_provider", { privateKeyProvider: { getPrivateKey: async () => provided } }, async (cm) => {
            await cm.createSelfSignedCertificate(selfSignedParams("with_provider"));
            const certificateFile = path.join(cm.rootDir, "own/certs/self_signed_certificate.pem");
            const certificate = openSslView(certificateFile);
            should(certificate.verify(certificate.publicKey)).eql(true);
            should(exploreCertificate(readCertificate(certificateFile)).tbsCertificate.subjectPublicKeyInfo.namedCurve).eql(
                "brainpoolP512r1"
            );
        });
    });

    it("still generates an RSA key when no keyAlgorithm is given", async () => {
        await withManager("rsa_default", {}, async (cm) => {
            should(keyOnDisk(cm).asymmetricKeyType).eql("rsa");
            should(keyOnDisk(cm).asymmetricKeyDetails?.modulusLength).eql(2048);
            should(cm.keyAlgorithm).eql({ type: "rsa", modulusLength: 2048 });
            should(cm.keySize).eql(2048);
            should(await cm.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 2048 });
        });
    });

    it("says in one property which key it generates, for every form of the option", async () => {
        const ec: AnyCurvePrivateKeyAlgorithm = { type: "ec", namedCurve: "brainpoolP384r1" };
        const at = (name: string) => path.join(folder, name);

        const asEc = new CertificateManager({ location: at("kga_ec"), keyAlgorithm: ec });
        should(asEc.keyAlgorithm).eql(ec);
        should(asEc.keyGenerationAlgorithm).eql(ec);

        const byDefault = new CertificateManager({ location: at("kga_default") });
        should(byDefault.keyAlgorithm).eql({ type: "rsa", modulusLength: 2048 });
        should(byDefault.keyGenerationAlgorithm).eql(2048);

        const byKeySize = new CertificateManager({ location: at("kga_key_size"), keySize: 4096 });
        should(byKeySize.keyAlgorithm).eql({ type: "rsa", modulusLength: 4096 });
        should(byKeySize.keyGenerationAlgorithm).eql(4096);
        should(byKeySize.keySize).eql(4096);

        const asRsa = new CertificateManager({ location: at("kga_rsa"), keyAlgorithm: { type: "rsa", modulusLength: 3072 } });
        should(asRsa.keyGenerationAlgorithm).eql(3072);
        should(asRsa.keySize).eql(3072);
    });

    it("keeps its own copy of the option", () => {
        const keyAlgorithm: AnyCurvePrivateKeyAlgorithm = { type: "ec", namedCurve: "prime256v1" };
        const cm = new CertificateManager({ location: path.join(folder, "own_copy"), keyAlgorithm });
        keyAlgorithm.namedCurve = "secp521r1";
        should(cm.keyAlgorithm).eql({ type: "ec", namedCurve: "prime256v1" });
    });

    it("generates an RSA key of the size the rsa form asks for", async () => {
        await withManager("rsa_3072", { keyAlgorithm: { type: "rsa", modulusLength: 3072 } }, async (cm) => {
            should(keyOnDisk(cm).asymmetricKeyType).eql("rsa");
            should(keyOnDisk(cm).asymmetricKeyDetails?.modulusLength).eql(3072);
            should(await cm.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 3072 });
        });
    });

    it("describes the key in use, which is not always the one the option asks for", async () => {
        await withManager("described", { keyAlgorithm: { type: "ec", namedCurve: "brainpoolP512r1" } }, async (cm) => {
            should(await cm.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "brainpoolP512r1" });
        });
        // the same store, opened as if it were to hold an RSA key
        const lines: unknown[] = [];
        const original = console.log;
        console.log = (...args: unknown[]) => lines.push(args.join(" "));
        try {
            await withManager("described", { keyAlgorithm: { type: "rsa", modulusLength: 2048 } }, async (cm) => {
                should(cm.keyAlgorithm).eql({ type: "rsa", modulusLength: 2048 });
                should(await cm.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "brainpoolP512r1" });
            });
        } finally {
            console.log = original;
        }
        should(lines.filter((line) => String(line).includes("'keyAlgorithm' asks for")).length).eql(1);
    });

    it("has no RSA key size to give when it generates an elliptic curve key", () => {
        const cm = new CertificateManager({
            location: path.join(folder, "no_key_size"),
            keyAlgorithm: { type: "ec", namedCurve: "secp384r1" }
        });
        // a throw, and not 2048: code that made a new key from this number
        // would replace the elliptic curve key by an RSA one
        should(() => cm.keySize).throw(/generates an elliptic curve key on secp384r1, which has no RSA key size/);
    });

    describe("a private key that is not the one keyAlgorithm asks for", () => {
        /** Runs `action` and returns what the manager wrote about the private key. */
        async function warningsOf(action: () => Promise<unknown>): Promise<string[]> {
            const lines: string[] = [];
            const original = console.log;
            console.log = (...args: unknown[]) => {
                lines.push(args.join(" "));
            };
            try {
                await action();
            } finally {
                console.log = original;
            }
            return lines.filter((line) => line.includes("'keyAlgorithm' asks for"));
        }
        const open = (name: string, options: Partial<ConstructorParameters<typeof CertificateManager>[0]>) =>
            warningsOf(() => withManager(name, options, async () => undefined));

        it("is kept, with a warning, when it is an RSA key", async () => {
            should(await open("mismatch_rsa", {})).eql([]);
            const key = fs.readFileSync(path.join(folder, "mismatch_rsa/own/private/private_key.pem"), "utf-8");

            const warnings = await open("mismatch_rsa", { keyAlgorithm: { type: "ec", namedCurve: "prime256v1" } });
            should(warnings.length).eql(1);
            should(warnings[0]).match(
                /is an RSA key of 2048 bits, and 'keyAlgorithm' asks for an elliptic curve key on prime256v1/
            );
            should(fs.readFileSync(path.join(folder, "mismatch_rsa/own/private/private_key.pem"), "utf-8")).eql(key);
        });

        it("is kept, with a warning, when it is on another curve", async () => {
            should(await open("mismatch_curve", { keyAlgorithm: { type: "ec", namedCurve: "secp384r1" } })).eql([]);
            const warnings = await open("mismatch_curve", { keyAlgorithm: { type: "ec", namedCurve: "brainpoolP384r1" } });
            should(warnings.length).eql(1);
            should(warnings[0]).match(
                /is an elliptic curve key on secp384r1, and 'keyAlgorithm' asks for an elliptic curve key on brainpoolP384r1/
            );
        });

        it("is kept, with a warning, when it is an RSA key of another size than the rsa form asks for", async () => {
            should(await open("mismatch_size", { keyAlgorithm: { type: "rsa", modulusLength: 2048 } })).eql([]);
            const warnings = await open("mismatch_size", { keyAlgorithm: { type: "rsa", modulusLength: 4096 } });
            should(warnings.length).eql(1);
            should(warnings[0]).match(/is an RSA key of 2048 bits, and 'keyAlgorithm' asks for an RSA key of 4096 bits/);
        });

        it("gives no warning for the earlier keySize option, so that an old store stays quiet", async () => {
            should(await open("old_store", { keySize: 2048 })).eql([]);
            should(await open("old_store", { keySize: 4096 })).eql([]);
        });

        it("gives no warning when the key is the one asked for, or when no keyAlgorithm is given", async () => {
            const keyAlgorithm: AnyCurvePrivateKeyAlgorithm = { type: "ec", namedCurve: "brainpoolP256r1" };
            should(await open("no_mismatch", { keyAlgorithm })).eql([]);
            should(await open("no_mismatch", { keyAlgorithm })).eql([]);
            should(await open("no_mismatch", {})).eql([]);
        });
    });

    describe("options it refuses", () => {
        it("keySize together with keyAlgorithm", () => {
            should(
                () =>
                    new CertificateManager({
                        location: path.join(folder, "refused_both"),
                        keySize: 2048,
                        keyAlgorithm: { type: "ec", namedCurve: "prime256v1" }
                    })
            ).throw(/mutually exclusive/);
        });

        it("an RSA key size outside the four", () => {
            should(
                () =>
                    new CertificateManager({
                        location: path.join(folder, "refused_size"),
                        keyAlgorithm: { type: "rsa", modulusLength: 512 } as unknown as AnyCurvePrivateKeyAlgorithm
                    })
            ).throw(/Unsupported RSA key size: 512/);
        });

        it("but not a size outside the four in the earlier keySize option, which was never checked", () => {
            const cm = new CertificateManager({
                location: path.join(folder, "earlier_key_size"),
                keySize: 8192 as unknown as 4096
            });
            should(cm.keySize).eql(8192);
            should(cm.keyAlgorithm).eql({ type: "rsa", modulusLength: 8192 });
            should(cm.keyGenerationAlgorithm).eql(8192);
        });

        it("a keyAlgorithm that is neither of the two forms", () => {
            should(
                () =>
                    new CertificateManager({
                        location: path.join(folder, "refused_shape"),
                        keyAlgorithm: { type: "dsa" } as unknown as AnyCurvePrivateKeyAlgorithm
                    })
            ).throw(/must be of the form/);
        });

        it("a curve outside the six, at construction, also when the store already has a key", async () => {
            const location = path.join(folder, "refused_curve");
            const keyAlgorithm = { type: "ec", namedCurve: "secp256k1" } as unknown as AnyCurvePrivateKeyAlgorithm;
            should(() => new CertificateManager({ location, keyAlgorithm })).throw(/Unsupported elliptic curve: secp256k1/);
            should(fs.existsSync(location)).eql(false);

            await withManager("refused_curve", {}, async () => undefined);
            should(() => new CertificateManager({ location, keyAlgorithm })).throw(/Unsupported elliptic curve: secp256k1/);
        });
    });

    it("a CA refuses, with a clear message, a request that asks for no extension", async () => {
        const ca = new CertificateAuthority({
            keySize: 2048,
            location: path.join(folder, "ca_no_extension"),
            subject: "/CN=CaForBareRequests",
            backend: "native"
        });
        await ca.initialize();

        const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as {
            privateKey: CryptoKey;
            publicKey: CryptoKey;
        };
        const bare = await x509.Pkcs10CertificateRequestGenerator.create({
            name: "CN=Bare",
            keys,
            signingAlgorithm: { name: "ECDSA", hash: "SHA-256" }
        });
        const csrFile = path.join(folder, "bare.csr");
        fs.writeFileSync(csrFile, `${bare.toString("pem")}\n`);

        await should(
            ca.signCertificateRequest(path.join(folder, "bare.pem"), csrFile, {
                applicationUri: "urn:test:bare",
                startDate: new Date(),
                validity: 30
            })
        ).be.rejectedWith(/Cannot find applicationUri in CSR/);
    });
});
