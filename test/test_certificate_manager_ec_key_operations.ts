import nodeCrypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
    caSignerFromPrivateKey,
    ecKeyOperationsFromPrivateKey,
    exploreCertificate,
    keyOperationsFromPrivateKey,
    readCertificate,
    readCertificateChain
} from "node-opcua-crypto";
import {
    CertificateAuthority,
    CertificateManager,
    type IEcKeyOperations,
    type IKeyOperations,
    PrivateKeyUnavailableError
} from "node-opcua-pki";
import { isOpaqueSigner } from "node-opcua-pki-priv/toolbox/common";
import { createCertificateSigningRequestAsync } from "node-opcua-pki-priv/toolbox/without_openssl";
import should from "should";
import { beforeTest } from "./helpers";

const params = (name: string) => ({
    applicationUri: `urn:test:${name}`,
    subject: `CN=${name}`,
    dns: ["localhost"],
    startDate: new Date(),
    validity: 365
});

/** The certificate as OpenSSL reads it (through node:crypto), not as the library that made it. */
const openSslView = (certificateFile: string) => new nodeCrypto.X509Certificate(fs.readFileSync(certificateFile));

/**
 * Stands in for a key in an HSM or a TPM: the private key is in a closure,
 * and the object offers the asynchronous operations and nothing else.
 */
function opaqueEcKey(namedCurve: string) {
    const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve });
    const local = ecKeyOperationsFromPrivateKey(privateKey);
    let signatures = 0;
    const ops: IEcKeyOperations = {
        sign: (data, signParams) => {
            signatures += 1;
            return local.sign(data, signParams);
        },
        getKeyMetadata: () => local.getKeyMetadata(),
        getPublicKey: () => local.getPublicKey()
    };
    return { ops, publicKey, signatures: () => signatures };
}

function opaqueRsaKey() {
    const { privateKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const local = keyOperationsFromPrivateKey({ hidden: privateKey.export({ type: "pkcs8", format: "pem" }).toString() });
    const ops: IKeyOperations = {
        sign: (data, signParams) => local.sign(data, signParams),
        decryptBlock: (block, decryptParams) => local.decryptBlock(block, decryptParams),
        getKeyMetadata: () => local.getKeyMetadata(),
        getPublicKey: () => local.getPublicKey()
    };
    return { ops };
}

describe("CertificateManager with elliptic curve key operations", function () {
    const testData = beforeTest(this);

    let folder: string;
    before(async () => {
        folder = path.join(testData.tmpFolder, "ECC_KEY_OPERATIONS");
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

    for (const namedCurve of ["prime256v1", "secp384r1", "brainpoolP256r1", "brainpoolP512r1"]) {
        describe(`an opaque key on ${namedCurve}`, () => {
            it("is described, used through getEcKeyOperations, and never written or read", async () => {
                const { ops } = opaqueEcKey(namedCurve);
                await withManager(`opaque_${namedCurve}`, { keyOperations: ops }, async (cm) => {
                    should(cm.isPrivateKeyOpaque()).eql(true);
                    should(fs.existsSync(cm.privateKey)).eql(false);
                    should(await cm.getPrivateKeyDescription()).eql({ type: "ec", namedCurve });

                    should(cm.getEcKeyOperations()).equal(ops);
                    should(() => cm.getKeyOperations()).throw(/on an elliptic curve.*call getEcKeyOperations\(\)/);
                    await should(cm.getPrivateKey()).be.rejectedWith(PrivateKeyUnavailableError);
                });
            });

            it("signs a self-signed certificate and a request that a CA signs", async () => {
                const { ops, publicKey, signatures } = opaqueEcKey(namedCurve);
                const ca = new CertificateAuthority({
                    keySize: 2048,
                    location: path.join(folder, `ca_for_${namedCurve}`),
                    subject: "/CN=CaForOpaqueKeys",
                    backend: "native"
                });
                await ca.initialize();

                await withManager(`opaque_sign_${namedCurve}`, { keyOperations: ops }, async (cm) => {
                    await cm.createSelfSignedCertificate(params(`opaque_${namedCurve}`));
                    const selfSignedFile = path.join(cm.rootDir, "own/certs/self_signed_certificate.pem");
                    const selfSigned = openSslView(selfSignedFile);
                    should(selfSigned.verify(publicKey)).eql(true);
                    should(selfSigned.publicKey.equals(publicKey)).eql(true);
                    should(exploreCertificate(readCertificate(selfSignedFile)).tbsCertificate.subjectPublicKeyInfo.namedCurve).eql(
                        namedCurve
                    );
                    should(signatures()).eql(1);

                    const csrFile = await cm.createCertificateRequest(params(`opaque_${namedCurve}`));
                    should(signatures()).eql(2);
                    const certificateFile = path.join(cm.rootDir, "own/certs/issued.pem");
                    await ca.signCertificateRequest(certificateFile, csrFile, {
                        applicationUri: params(`opaque_${namedCurve}`).applicationUri,
                        startDate: new Date(),
                        validity: 30
                    });
                    // the CA writes the certificate followed by its own: the first one is the certificate
                    const issued = new nodeCrypto.X509Certificate(readCertificateChain(certificateFile)[0]);
                    should(issued.verify(openSslView(ca.caCertificate).publicKey)).eql(true);
                    should(issued.publicKey.equals(publicKey)).eql(true);
                });
            });
        });
    }

    it("refuses to make a request with a provider that signs with another key than the one it shows", async () => {
        const shown = opaqueEcKey("prime256v1");
        const used = opaqueEcKey("prime256v1");
        const wrongKey: IEcKeyOperations = { ...shown.ops, sign: (data, signParams) => used.ops.sign(data, signParams) };

        await withManager("opaque_wrong_key", { keyOperations: wrongKey }, async (cm) => {
            await should(cm.createCertificateRequest(params("wrong_key"))).be.rejectedWith(
                /does not verify with its own public key/
            );
            await should(cm.createSelfSignedCertificate(params("wrong_key"))).be.rejectedWith(
                /does not verify with its own public key/
            );
            should(fs.existsSync(path.join(cm.rootDir, "own/certs/self_signed_certificate.pem"))).eql(false);
        });
    });

    it("keeps an RSA provider on getKeyOperations, and says so on getEcKeyOperations", async () => {
        const { ops } = opaqueRsaKey();
        await withManager("opaque_rsa", { keyOperations: ops }, async (cm) => {
            should(cm.getKeyOperations()).equal(ops);
            should(() => cm.getEcKeyOperations()).throw(/is an RSA key.*call getKeyOperations\(\)/);
            should(await cm.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 2048 });
        });
    });

    describe("a key on disk", () => {
        it("on a curve gives its elliptic curve operations, and not the RSA ones", async () => {
            await withManager("disk_ec", { keyAlgorithm: { type: "ec", namedCurve: "brainpoolP384r1" } }, async (cm) => {
                const ops = cm.getEcKeyOperations();
                should(cm.getEcKeyOperations()).equal(ops);
                should(await ops.getKeyMetadata()).eql({ keyType: "EC", namedCurve: "brainpoolP384r1", signatureLength: 96 });

                const data = Buffer.from("the bytes to sign");
                const signature = await ops.sign(data, { hash: "SHA-384" });
                const publicKey = nodeCrypto.createPublicKey(fs.readFileSync(cm.privateKey, "utf-8"));
                // verified by OpenSSL, told that the signature is in the r || s form
                should(nodeCrypto.verify("sha384", data, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature)).eql(true);

                await should(cm.getKeyOperations().getKeyMetadata()).be.rejectedWith(/supports RSA keys only/);
            });
        });

        it("of type RSA gives its RSA operations, and not the elliptic curve ones", async () => {
            await withManager("disk_rsa", {}, async (cm) => {
                should((await cm.getKeyOperations().getKeyMetadata()).keyType).eql("RSA");
                await should(cm.getEcKeyOperations().getKeyMetadata()).be.rejectedWith(
                    /supports elliptic curve keys only, got a "rsa" key/
                );
            });
        });
    });

    it("fails, and writes no request, when a key operations object is given where a signer is expected", async () => {
        const { ops, signatures } = opaqueEcKey("prime256v1");
        const csrFile = path.join(folder, "not_a_signer.csr");
        await should(
            createCertificateSigningRequestAsync(csrFile, {
                rootDir: folder,
                configFile: path.join(folder, "unused.cnf"),
                privateKey: ops as never,
                subject: "CN=NotASigner",
                applicationUri: "urn:test:not-a-signer",
                dns: ["localhost"]
            } as never)
        ).be.rejected();
        should(fs.existsSync(csrFile)).eql(false);
        // the object was not used to sign anything
        should(signatures()).eql(0);
    });

    it("does not take a key operations object for a signer", () => {
        const { ops: ec } = opaqueEcKey("prime256v1");
        const { ops: rsa } = opaqueRsaKey();
        // both have sign(), as a signer has; a signer also declares its algorithm
        should(isOpaqueSigner(ec as never)).eql(false);
        should(isOpaqueSigner(rsa as never)).eql(false);
        should(
            isOpaqueSigner(caSignerFromPrivateKey(nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey))
        ).eql(true);
        should(isOpaqueSigner("a/path/to/a/key.pem")).eql(false);
    });
});
