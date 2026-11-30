import fs from "node:fs";
import path from "node:path";
import { CertificateManager, CertificateManagerState } from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

describe("Concurrency", function (this: Mocha.Suite) {
    const testData = beforeTest(this);

    it("should not crash if multiple CertificateManager instances share the same folder", async () => {
        const location = path.join(testData.tmpFolder, "concurrency");

        const workWithCertificateManager = async (n: number) => {
            const cm1 = new CertificateManager({
                location
            });
            console.log("starting ", n);
            await cm1.initialize();
            const now = new Date();
            const _endDate = new Date(now.getFullYear() + 7, 10, 10);
            const duration = 10000;

            const params = {
                applicationUri: "MY:APPLICATION:URI",
                dns: ["some.other.domain.com", "my.domain.com"],
                ip: ["192.123.145.121"],
                subject: "/CN=MyCommonName",
                // can only be TODAY due to openssl limitation : startDate: new Date(2010,2,2),
                validity: duration,
                startDate: now
            };
            await cm1.createSelfSignedCertificate(params);

            console.log("ah!", n);
        };

        const promises = [
            workWithCertificateManager(1),
            workWithCertificateManager(2),
            workWithCertificateManager(3),
            workWithCertificateManager(4)
        ];
        await Promise.all(promises);
    });

    it("initialize() waits for a call that is still running on the same instance", async () => {
        const location = path.join(testData.tmpFolder, "concurrency_same_instance");
        const cm = new CertificateManager({ location });
        try {
            // two independent users of one shared manager, both awaiting their own call
            const firstCall = cm.initialize();
            await cm.initialize();

            should(cm.state).eql(CertificateManagerState.Initialized);
            should(fs.existsSync(cm.privateKey)).eql(true);
            await cm.createSelfSignedCertificate({
                applicationUri: "MY:APPLICATION:URI",
                dns: ["my.domain.com"],
                subject: "/CN=MyCommonName",
                validity: 10,
                startDate: new Date()
            });
            await firstCall;
        } finally {
            await cm.dispose();
        }
    });

    it("initialize() reports the failure of the running call to every caller", async () => {
        const location = path.join(testData.tmpFolder, "concurrency_failing_initialize");
        const cm = new CertificateManager({
            location,
            privateKeyPassphrase: async () => {
                throw new Error("the passphrase is not available");
            }
        });

        const outcomes = await Promise.allSettled([cm.initialize(), cm.initialize()]);

        should(outcomes.map((o) => o.status)).eql(["rejected", "rejected"]);
        should(cm.state).eql(CertificateManagerState.Uninitialized);
        await cm.dispose();
    });
});
