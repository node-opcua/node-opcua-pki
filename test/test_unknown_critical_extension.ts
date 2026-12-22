/**
 * verifyCertificate and critical extensions (RFC 5280, 4.2): a certificate
 * of the chain with a critical extension that the verifier does not process
 * is refused, also when the certificate is trusted directly.
 */
import { webcrypto } from "node:crypto";
import path from "node:path";
import { x509 } from "node-opcua-crypto";
import { CertificateManager, VerificationStatus } from "node-opcua-pki";
import should from "should";

import { beforeTest } from "./helpers";

const day = 24 * 3600 * 1000;
const alg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", publicExponent: new Uint8Array([1, 0, 1]), modulusLength: 2048 };
type KeyPair = { publicKey: CryptoKey; privateKey: CryptoKey };
const generateKeys = async () => (await webcrypto.subtle.generateKey(alg, true, ["sign", "verify"])) as KeyPair;

const UNKNOWN_OID = "1.3.6.1.4.1.55555.1.1";
const NAME_CONSTRAINTS_OID = "2.5.29.30";
const DER_NULL = new Uint8Array([0x05, 0x00]);
const DER_EMPTY_SEQUENCE = new Uint8Array([0x30, 0x00]);

interface Ca {
    keys: KeyPair;
    certificate: x509.X509Certificate;
    der: Buffer;
}

async function makeCa(name: string, extraExtensions: x509.Extension[] = []): Promise<Ca> {
    const keys = await generateKeys();
    const now = Date.now();
    const certificate = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "01",
        name: `CN=${name}`,
        notBefore: new Date(now - day),
        notAfter: new Date(now + 365 * day),
        keys,
        signingAlgorithm: alg,
        extensions: [
            new x509.BasicConstraintsExtension(true, undefined, true),
            new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
            await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
            ...extraExtensions
        ]
    });
    return { keys, certificate, der: Buffer.from(certificate.rawData) };
}

async function makeLeaf(ca: Ca, serialNumber: string, extraExtensions: x509.Extension[]): Promise<Buffer> {
    const now = Date.now();
    const leaf = await x509.X509CertificateGenerator.create({
        serialNumber,
        subject: `CN=leaf ${serialNumber}`,
        issuer: ca.certificate.subjectName,
        notBefore: new Date(now - day),
        notAfter: new Date(now + 300 * day),
        publicKey: (await generateKeys()).publicKey,
        signingKey: ca.keys.privateKey,
        signingAlgorithm: alg,
        extensions: [await x509.AuthorityKeyIdentifierExtension.create(ca.keys.publicKey), ...extraExtensions]
    });
    return Buffer.from(leaf.rawData);
}

describe("verifyCertificate: critical extensions (RFC 5280, 4.2)", function (this: Mocha.Suite) {
    const testData = beforeTest(this);
    const managers: CertificateManager[] = [];
    const relaxed = { acceptCertificateWithValidIssuerChain: true, ignoreMissingRevocationList: true };
    let counter = 0;

    async function newManager(trusted: Buffer[]): Promise<CertificateManager> {
        const cm = new CertificateManager({ keySize: 2048, location: path.join(testData.tmpFolder, `CRITICAL_EXT_${counter++}`) });
        await cm.initialize();
        managers.push(cm);
        for (const der of trusted) {
            await cm.trustCertificate(der);
        }
        return cm;
    }

    after(async () => {
        for (const cm of managers) await cm.dispose();
    });

    it("refuses a leaf with an unknown critical extension", async () => {
        const ca = await makeCa("CRITICAL_EXT_CA_1");
        const leaf = await makeLeaf(ca, "10", [new x509.Extension(UNKNOWN_OID, true, DER_NULL)]);
        const cm = await newManager([ca.der]);
        should(await cm.verifyCertificate(leaf, relaxed)).eql(VerificationStatus.BadCertificateInvalid);
    });

    it("accepts a leaf with the same extension when it is not critical", async () => {
        const ca = await makeCa("CRITICAL_EXT_CA_2");
        const leaf = await makeLeaf(ca, "11", [new x509.Extension(UNKNOWN_OID, false, DER_NULL)]);
        const cm = await newManager([ca.der]);
        should(await cm.verifyCertificate(leaf, relaxed)).eql(VerificationStatus.Good);
    });

    it("refuses a leaf with an unknown critical extension when the leaf itself is trusted", async () => {
        const ca = await makeCa("CRITICAL_EXT_CA_3");
        const leaf = await makeLeaf(ca, "12", [new x509.Extension(UNKNOWN_OID, true, DER_NULL)]);
        const cm = await newManager([ca.der, leaf]);
        should(await cm.verifyCertificate(leaf)).eql(VerificationStatus.BadCertificateInvalid);
    });

    it("accepts a leaf whose critical extensions are all known", async () => {
        const ca = await makeCa("CRITICAL_EXT_CA_4");
        const leaf = await makeLeaf(ca, "13", [
            new x509.BasicConstraintsExtension(false, undefined, true),
            new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment, true),
            new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth, x509.ExtendedKeyUsage.clientAuth], true)
        ]);
        const cm = await newManager([ca.der]);
        should(await cm.verifyCertificate(leaf, relaxed)).eql(VerificationStatus.Good);
    });

    it("does not give Good for a leaf of a trusted CA that has a critical nameConstraints extension", async () => {
        const ca = await makeCa("CRITICAL_EXT_CA_5", [new x509.Extension(NAME_CONSTRAINTS_OID, true, DER_EMPTY_SEQUENCE)]);
        const leaf = await makeLeaf(ca, "14", []);
        const cm = await newManager([ca.der]);
        should(await cm.verifyCertificate(leaf, relaxed)).not.eql(VerificationStatus.Good);
    });

    it("does not give Good for a leaf of a trusted CA that has an unknown critical extension", async () => {
        const ca = await makeCa("CRITICAL_EXT_CA_6", [new x509.Extension(UNKNOWN_OID, true, DER_NULL)]);
        const leaf = await makeLeaf(ca, "15", []);
        const cm = await newManager([ca.der]);
        should(await cm.verifyCertificate(leaf, relaxed)).not.eql(VerificationStatus.Good);
    });
});
