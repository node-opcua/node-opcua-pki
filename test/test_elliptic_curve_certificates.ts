import fs from "node:fs";
import path from "node:path";
import {
    type Certificate,
    CertificatePurpose,
    convertPEMtoDER,
    createSelfSignedCertificate,
    type EcNamedCurve,
    exploreCertificate,
    generatePrivateKey,
    identifyDERContent,
    privateKeyToPEM,
    readCertificate
} from "node-opcua-crypto";
import { CertificateManager, createPFX, dumpPFX, VerificationStatus } from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

const fixture = (name: string) => path.join(__dirname, "fixtures/ecc", name);

async function makeEcIdentity(folder: string, name: string, namedCurve: EcNamedCurve) {
    const privateKey = await generatePrivateKey({ type: "ec", namedCurve });
    const { cert } = await createSelfSignedCertificate({
        privateKey,
        subject: `CN=${name}`,
        dns: ["localhost"],
        applicationUri: `urn:test:${name}`,
        purpose: CertificatePurpose.ForApplication
    });
    const { privPem } = await privateKeyToPEM(privateKey);
    const certificateFile = path.join(folder, `${name}_cert.pem`);
    const privateKeyFile = path.join(folder, `${name}_key.pem`);
    await fs.promises.writeFile(certificateFile, cert);
    await fs.promises.writeFile(privateKeyFile, privPem);
    return { certificate: convertPEMtoDER(cert) as Certificate, certificateFile, privateKeyFile };
}

describe("elliptic curve certificates on the read side", function () {
    const testData = beforeTest(this);

    let folder: string;
    let cm: CertificateManager;

    before(async () => {
        folder = path.join(testData.tmpFolder, "ECC_READ_SIDE");
        // a fresh store for each run: the tests count the files of the
        // rejected folder, and a store kept from an earlier run (PKITEST=NOCLEAN)
        // already holds the fixture certificates
        await fs.promises.rm(folder, { recursive: true, force: true });
        await fs.promises.mkdir(folder, { recursive: true });
        cm = new CertificateManager({ location: path.join(folder, "PKI") });
        await cm.initialize();
    });
    after(async () => {
        await cm.dispose();
    });

    const rejectedFiles = () => fs.readdirSync(cm.rejectedFolder).filter((f) => f.endsWith(".pem"));

    describe("isCertificateTrusted", () => {
        for (const namedCurve of ["prime256v1", "secp384r1", "secp521r1"] as EcNamedCurve[]) {
            it(`parks an unknown ${namedCurve} certificate in the rejected folder`, async () => {
                const { certificate } = await makeEcIdentity(folder, `unknown_${namedCurve}`, namedCurve);
                const before = rejectedFiles().length;

                should(await cm.isCertificateTrusted(certificate)).eql("BadCertificateUntrusted");
                should(rejectedFiles().length).eql(before + 1);

                // a second look changes nothing
                should(await cm.isCertificateTrusted(certificate)).eql("BadCertificateUntrusted");
                should(rejectedFiles().length).eql(before + 1);
            });
        }

        it("answers Good once the certificate is trusted, and untrusted again once rejected", async () => {
            const { certificate } = await makeEcIdentity(folder, "trusted_then_rejected", "prime256v1");
            should(await cm.isCertificateTrusted(certificate)).eql("BadCertificateUntrusted");

            await cm.trustCertificate(certificate);
            should(await cm.isCertificateTrusted(certificate)).eql("Good");

            await cm.rejectCertificate(certificate);
            should(await cm.isCertificateTrusted(certificate)).eql("BadCertificateUntrusted");
        });

        for (const name of ["brainpoolP384r1_cert.pem", "ed25519_cert.pem", "prime192v1_cert.pem", "x25519_cert.pem"]) {
            it(`treats ${name} as unknown, not as invalid`, async () => {
                // whether the key is one this stack uses is not the question
                // here: the certificate is well formed, so it is parked where
                // an administrator can see it
                const certificate = readCertificate(fixture(name));
                const before = rejectedFiles().length;
                should(await cm.isCertificateTrusted(certificate)).eql("BadCertificateUntrusted");
                should(rejectedFiles().length).eql(before + 1);
            });
        }

        it("treats an RSA certificate with an unusual key length as unknown, not as invalid", async () => {
            // the same rule for every key type: 1536 bits is not a length
            // this stack uses, and the certificate is still a certificate
            const privateKey = await generatePrivateKey(1536 as 2048);
            const { cert } = await createSelfSignedCertificate({
                privateKey,
                subject: "CN=rsa_1536",
                applicationUri: "urn:test:rsa_1536",
                purpose: CertificatePurpose.ForApplication
            });
            const certificate = convertPEMtoDER(cert) as Certificate;
            should(exploreCertificate(certificate).tbsCertificate.subjectPublicKeyInfo.keyLength).eql(1536 / 8);

            const before = rejectedFiles().length;
            should(await cm.isCertificateTrusted(certificate)).eql("BadCertificateUntrusted");
            should(rejectedFiles().length).eql(before + 1);
        });

        it("still refuses bytes that are not a certificate, and writes nothing", async () => {
            const { certificate } = await makeEcIdentity(folder, "to_be_truncated", "prime256v1");
            const before = rejectedFiles().length;

            const truncated = certificate.subarray(0, Math.floor(certificate.length / 2));
            should(await cm.isCertificateTrusted(truncated)).eql("BadCertificateInvalid");
            should(await cm.isCertificateTrusted(Buffer.from("bad certificate"))).eql("BadCertificateInvalid");

            should(rejectedFiles().length).eql(before);
        });
    });

    describe("verifyCertificate", () => {
        it("reports an unknown elliptic curve certificate as untrusted, then Good once trusted", async () => {
            const { certificate } = await makeEcIdentity(folder, "verified", "secp384r1");
            should(await cm.verifyCertificate(certificate)).eql(VerificationStatus.BadCertificateUntrusted);

            await cm.trustCertificate(certificate);
            should(await cm.verifyCertificate(certificate)).eql(VerificationStatus.Good);
        });
    });

    describe("PFX export", () => {
        for (const namedCurve of ["prime256v1", "secp384r1", "secp521r1"] as EcNamedCurve[]) {
            it(`bundles a ${namedCurve} certificate with its private key`, async () => {
                const { certificateFile, privateKeyFile } = await makeEcIdentity(folder, `pfx_${namedCurve}`, namedCurve);
                const outputFile = path.join(folder, `pfx_${namedCurve}.pfx`);

                await createPFX({ certificateFile, privateKeyFile, outputFile, passphrase: "Secret123!" });

                should(identifyDERContent(fs.readFileSync(outputFile))).eql("PKCS12");
                const dump = await dumpPFX(outputFile, "Secret123!");
                should(dump).match(/private key\s+: matches this certificate/);
                should(dump).match(/public key\s+: ECDSA/);
            });
        }

        it("refuses a private key that is not the one of the certificate", async () => {
            const { certificateFile } = await makeEcIdentity(folder, "pfx_mine", "prime256v1");
            const { privateKeyFile: otherKeyFile } = await makeEcIdentity(folder, "pfx_other", "prime256v1");
            const outputFile = path.join(folder, "pfx_mismatch.pfx");

            await should(createPFX({ certificateFile, privateKeyFile: otherKeyFile, outputFile })).be.rejectedWith(
                /does not match the certificate/
            );
            should(fs.existsSync(outputFile)).eql(false);
        });

        it("refuses an RSA private key for an elliptic curve certificate, and does not throw another error", async () => {
            const { certificateFile } = await makeEcIdentity(folder, "pfx_ec_cert", "prime256v1");
            const outputFile = path.join(folder, "pfx_mixed.pfx");

            await should(createPFX({ certificateFile, privateKeyFile: cm.privateKey, outputFile })).be.rejectedWith(
                /does not match the certificate/
            );
            should(fs.existsSync(outputFile)).eql(false);
        });
    });
});
