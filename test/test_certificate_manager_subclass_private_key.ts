import path from "node:path";
import { exploreCertificate, type PrivateKey, readCertificateChain, readPrivateKey } from "node-opcua-crypto";
import { CertificateManager } from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

describe("CertificateManager and a subclass that gives the private key", function (this: Mocha.Suite) {
    this.timeout(40000);

    const testData = beforeTest(this);

    it("uses the getPrivateKey of the subclass at the start, for the key operations, the description and a certificate", async () => {
        // Given a key on a curve that another store made
        const keySource = new CertificateManager({
            location: path.join(testData.tmpFolder, "PKI_subclass_key_source"),
            keyAlgorithm: { type: "ec", namedCurve: "prime256v1" }
        });
        await keySource.initialize();
        const keyOfSubclass: PrivateKey = readPrivateKey(keySource.privateKey);
        await keySource.dispose();

        // and a store whose subclass gives that key, while its own key on disk is an RSA key
        let calls = 0;
        class StoreWithItsOwnKey extends CertificateManager {
            public async getPrivateKey(): Promise<PrivateKey> {
                calls++;
                return keyOfSubclass;
            }
        }
        const location = path.join(testData.tmpFolder, "PKI_subclass_key");
        const store = new StoreWithItsOwnKey({ location });

        // When the store starts
        await store.initialize();
        try {
            // Then the check of the key at the start asked the subclass
            should(calls).be.greaterThan(0);

            // and the key of the store is the key of the subclass, for each use of it
            should(await store.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "prime256v1" });
            const metadata = await store.getEcKeyOperations().getKeyMetadata();
            should(metadata.keyType).eql("EC");

            await store.createSelfSignedCertificate({
                applicationUri: "urn:test:subclass-key",
                subject: "CN=SubclassKey",
                dns: ["localhost"],
                startDate: new Date(),
                validity: 365
            });
            const certificate = readCertificateChain(path.join(location, "own/certs/self_signed_certificate.pem"))[0];
            should(exploreCertificate(certificate).tbsCertificate.subjectPublicKeyInfo.keyType).eql("ec");
        } finally {
            await store.dispose();
        }
    });
});
