import fs from "node:fs";
import path from "node:path";
import { type Certificate, readCertificateChain } from "node-opcua-crypto";
import { CertificateManager } from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

describe("recording an untrusted certificate never takes trust away", function (this: Mocha.Suite) {
    const testData = beforeTest(this);

    let location: string;
    let cm: CertificateManager;
    let certificate: Certificate;
    let n = 0;

    // no file watchers: the in-memory index is out of date as soon as another manager changes the folder
    const makeManager = async () => {
        const manager = new CertificateManager({ location, disableFileWatchers: true });
        await manager.initialize();
        return manager;
    };
    const shouldBe = (trusted: number, rejected: number) => {
        should(fs.readdirSync(path.join(location, "trusted/certs")).length).eql(trusted, "files in trusted/certs");
        should(fs.readdirSync(path.join(location, "rejected")).length).eql(rejected, "files in rejected");
    };

    beforeEach(async () => {
        location = path.join(testData.tmpFolder, `record_untrusted_${n++}`);
        cm = await makeManager();
        const outputFile = path.join(testData.tmpFolder, `record_untrusted_${n}.pem`);
        await cm.createSelfSignedCertificate({
            applicationUri: "MY:APPLICATION:URI",
            dns: [],
            subject: "/CN=MyCommonName",
            validity: 10,
            startDate: new Date(),
            outputFile
        });
        certificate = readCertificateChain(outputFile)[0];
    });
    afterEach(async () => {
        await cm.dispose();
    });

    it("writes an unknown certificate to the rejected folder", async () => {
        should(await cm.recordUntrustedCertificate(certificate)).eql("rejected");
        shouldBe(0, 1);
        should(await cm.recordUntrustedCertificate(certificate)).eql("rejected");
        shouldBe(0, 1);
    });

    it("leaves a certificate that is trusted while the call waits for the lock", async () => {
        await cm.rejectCertificate(certificate);
        const trust = cm.trustCertificate(certificate);
        const record = cm.recordUntrustedCertificate(certificate);
        await Promise.all([trust, record]);
        shouldBe(1, 0);
        should(await cm.recordUntrustedCertificate(certificate)).eql("trusted");
    });

    it("sees a certificate that another manager trusted", async () => {
        await cm.rejectCertificate(certificate);
        const other = await makeManager();
        await other.trustCertificate(certificate);
        await other.dispose();

        should(await cm.recordUntrustedCertificate(certificate)).eql("trusted");
        shouldBe(1, 0);
        should(await cm.verifyCertificate(certificate)).eql("Good");
    });

    it("sees a certificate that was moved by hand under another name", async () => {
        await cm.rejectCertificate(certificate);
        const [file] = fs.readdirSync(cm.rejectedFolder);
        fs.renameSync(path.join(cm.rejectedFolder, file), path.join(cm.trustedFolder, "renamed.pem"));

        should(await cm.recordUntrustedCertificate(certificate)).eql("trusted");
        shouldBe(1, 0);
    });

    it("isCertificateTrusted does not reject a certificate that another manager trusted", async () => {
        const other = await makeManager();
        await other.trustCertificate(certificate);
        await other.dispose();

        should(await cm.isCertificateTrusted(certificate)).eql("Good");
        shouldBe(1, 0);
    });

    it("rejectCertificate still takes trust away", async () => {
        await cm.trustCertificate(certificate);
        await cm.rejectCertificate(certificate);
        shouldBe(0, 1);
        should(await cm.recordUntrustedCertificate(certificate)).eql("rejected");
    });
});
