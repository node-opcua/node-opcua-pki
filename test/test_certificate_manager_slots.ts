import fs from "node:fs";
import path from "node:path";
import {
    ecKeyOperationsFromPrivateKey,
    exploreCertificate,
    type IEcKeyOperations,
    type IKeyOperations,
    PrivateKeyUnavailableError,
    readCertificateChain,
    readPrivateKey
} from "node-opcua-crypto";
import {
    type ApplicationCertificateType,
    applicationCertificateTypes,
    CertificateManager,
    type CertificateManagerOptions,
    type CertificateSlotOptions,
    isApplicationCertificateType,
    listApplicationCertificateTypes
} from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

const certificateParams = (name: string) => ({
    applicationUri: `urn:test:slots:${name}`,
    subject: `CN=Slots-${name}`,
    dns: ["localhost"],
    startDate: new Date(),
    validity: 365
});

describe("CertificateManager with a slot for each certificate type", function (this: Mocha.Suite) {
    this.timeout(120000);

    const testData = beforeTest(this);

    function locationOf(name: string): string {
        const location = path.join(testData.tmpFolder, `PKI_slots_${name}`);
        fs.rmSync(location, { recursive: true, force: true });
        return location;
    }
    async function withStore<T>(options: CertificateManagerOptions, action: (store: CertificateManager) => Promise<T>): Promise<T> {
        const store = new CertificateManager(options);
        await store.initialize();
        try {
            return await action(store);
        } finally {
            await store.dispose();
        }
    }

    it("SL-1 a store with a second slot has two keys, each in its folder, and one trust list", async () => {
        const location = locationOf("two");
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            // Then the key that a store always had is where it was, and it is an RSA key
            should(fs.existsSync(path.join(location, "own/private/private_key.pem"))).eql(true);
            should(await store.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 2048 });

            // and the slot has its key on the curve, in its own folder
            const slot = store.getSlot("EccNistP256");
            should(slot?.privateKey).eql(path.join(location, "own/ecc-nistP256/private/private_key.pem"));
            should(fs.existsSync(path.join(location, "own/ecc-nistP256/private/private_key.pem"))).eql(true);
            should(await slot?.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "prime256v1" });

            // and the store lists its two slots, the one it always had first
            should(store.slots.map((s) => s.certificateType)).eql(["RsaSha256", "EccNistP256"]);
            should(store.slots.map((s) => s.isDefault)).eql([true, false]);
            should(store.slots.map((s) => s.keyType)).eql(["rsa", "ec"]);

            // and there is one trust list, of the store
            should(fs.existsSync(path.join(location, "own/ecc-nistP256/trusted"))).eql(false);
            should(fs.existsSync(path.join(location, "trusted/certs"))).eql(true);
        });
    });

    it("SL-2 a store with no slot option is as it always was", async () => {
        const location = locationOf("none");
        await withStore({ location }, async (store) => {
            should(fs.readdirSync(path.join(location, "own")).sort()).eql(["certs", "openssl.cnf", "private"]);
            should(store.slots.map((s) => s.certificateType)).eql(["RsaSha256"]);
            should(store.getSlot("EccNistP256")).eql(undefined);
            // the slot of the type of its key is the key it always had
            should(store.getSlot("RsaSha256")?.privateKey).eql(store.privateKey);
        });
    });

    it("SL-3 the key operations of a slot are those of its certificate type", async () => {
        const location = locationOf("operations");
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            const curveSlot = store.getSlot("EccNistP256");
            const rsaSlot = store.getSlot("RsaSha256");
            if (!curveSlot || !rsaSlot) {
                throw new Error("expecting the two slots");
            }
            // the compiler knows each kind: no test is needed to call them
            const curveOperations: IEcKeyOperations = curveSlot.getKeyOperations();
            const rsaOperations: IKeyOperations = rsaSlot.getKeyOperations();
            // and it refuses what is wrong ("npm run typecheck" checks these lines)
            // @ts-expect-error a key on a curve cannot decrypt
            curveOperations.decryptBlock;
            // @ts-expect-error the operations of an RSA slot are not those of a key on a curve
            const wrongKind: IEcKeyOperations = rsaSlot.getKeyOperations();
            void wrongKind;
            // @ts-expect-error not a certificate type
            store.getSlot("ecc_nistp256");
            // @ts-expect-error a certificate type on a curve takes no key size
            const wrongOptions: CertificateSlotOptions = { certificateType: "EccNistP256", modulusLength: 2048 };
            void wrongOptions;
            // and a key size that an RSA type takes is accepted
            const rightOptions: CertificateSlotOptions = { certificateType: "RsaSha256", modulusLength: 4096 };
            void rightOptions;

            should(await curveOperations.getKeyMetadata()).containEql({ keyType: "EC", namedCurve: "prime256v1" });
            should((await rsaOperations.getKeyMetadata()).keyType).eql("RSA");
            should(typeof rsaOperations.decryptBlock).eql("function");

            // in a loop, a test on keyType tells which one it is
            for (const slot of store.slots) {
                const metadata = await slot.getKeyOperations().getKeyMetadata();
                should(metadata.keyType).eql(slot.keyType === "ec" ? "EC" : "RSA");
            }
        });
    });

    it("SL-4 a slot makes its certificate and its signing request with its own key, in its own folder", async () => {
        const location = locationOf("certificate");
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            const slot = await store.ensureSlot("EccNistP256");

            // Given an empty slot
            should(await slot.getStatus()).eql("empty");
            should(await slot.getCertificateChain()).eql([]);
            should(await slot.getExpirationDate()).eql(undefined);

            // When it makes its self-signed certificate
            await slot.createSelfSignedCertificate(certificateParams("curve"));

            // Then the certificate is in the file of the slot, with the key of the slot
            should(slot.certificateFile).eql(path.join(location, "own/ecc-nistP256/certs/certificate.pem"));
            const [certificate] = await slot.getCertificateChain();
            should(exploreCertificate(certificate).tbsCertificate.subjectPublicKeyInfo.keyType).eql("ec");
            should(await slot.getStatus()).eql("selfSigned");
            const expirationDate = await slot.getExpirationDate();
            should(expirationDate && expirationDate.getTime() > Date.now()).eql(true);

            // and its signing request is in its folder
            const requestFile = await slot.createCertificateRequest(certificateParams("curve"));
            should(path.dirname(requestFile)).eql(path.join(location, "own/ecc-nistP256/certs"));

            // and the certificate of the key that the store always had is not touched: it has none
            await store.createSelfSignedCertificate(certificateParams("rsa"));
            const rsaCertificate = readCertificateChain(path.join(location, "own/certs/self_signed_certificate.pem"))[0];
            should(exploreCertificate(rsaCertificate).tbsCertificate.subjectPublicKeyInfo.keyType).eql("rsa");
        });
    });

    it("SL-5 a slot keeps its key when the store is opened again", async () => {
        const location = locationOf("again");
        const publicKeyOf = async (store: CertificateManager) => {
            const publicKey = await store.getSlot("EccNistP384")?.getKeyOperations().getPublicKey?.();
            return publicKey ? Buffer.from(publicKey as ArrayBuffer).toString("hex") : undefined;
        };
        const first = await withStore({ location, slots: [{ certificateType: "EccNistP384" }] }, publicKeyOf);
        const second = await withStore({ location, slots: [{ certificateType: "EccNistP384" }] }, publicKeyOf);
        should(first).not.eql(undefined);
        should(second).eql(first);
    });

    it("SL-6 ensureSlot adds a slot to a store that is open, one time", async () => {
        const location = locationOf("ensure");
        await withStore({ location }, async (store) => {
            should(store.getSlot("EccBrainpoolP256r1")).eql(undefined);

            const slot = await store.ensureSlot("EccBrainpoolP256r1");
            should(fs.existsSync(slot.privateKey)).eql(true);
            should(await slot.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "brainpoolP256r1" });

            // a second call gives the same slot, and the type of the key it always had gives that key
            should(await store.ensureSlot("EccBrainpoolP256r1")).equal(slot);
            should((await store.ensureSlot("RsaSha256")).isDefault).eql(true);
            should(store.slots.map((s) => s.certificateType)).eql(["RsaSha256", "EccBrainpoolP256r1"]);
        });
    });

    it("SL-7 ensureSlot before initialize: initialize makes the key", async () => {
        const location = locationOf("ensure_before");
        const store = new CertificateManager({ location });
        const slot = await store.ensureSlot("EccNistP256");
        should(fs.existsSync(slot.privateKey)).eql(false);
        await store.initialize();
        try {
            should(fs.existsSync(slot.privateKey)).eql(true);
            should(slot.keyType).eql("ec");
        } finally {
            await store.dispose();
        }
    });

    it("SL-8 an RSA slot next to a key on a curve, with a key size of its type", async () => {
        const location = locationOf("rsa_slot");
        await withStore(
            {
                location,
                keyAlgorithm: { type: "ec", namedCurve: "prime256v1" },
                slots: [{ certificateType: "RsaSha256", modulusLength: 3072 }]
            },
            async (store) => {
                should(store.slots.map((s) => s.certificateType)).eql(["EccNistP256", "RsaSha256"]);
                should(await store.getSlot("RsaSha256")?.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 3072 });
                // the methods of always are for the key that the store always had: here the curve one
                should(await store.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "prime256v1" });
            }
        );
    });

    it("SL-9 a slot with a passphrase has an encrypted key file, and the other key is not changed", async () => {
        const location = locationOf("passphrase");
        await withStore(
            { location, slots: [{ certificateType: "EccNistP256", privateKeyPassphrase: "slot passphrase" }] },
            async (store) => {
                const slot = await store.ensureSlot("EccNistP256");
                should(fs.readFileSync(slot.privateKey, "utf-8")).match(/-----BEGIN ENCRYPTED PRIVATE KEY-----/);
                should(fs.readFileSync(store.privateKey, "utf-8")).not.match(/ENCRYPTED/);
                await slot.createSelfSignedCertificate(certificateParams("passphrase"));
                should(await slot.getStatus()).eql("selfSigned");
            }
        );
    });

    it("SL-10 a slot whose key is in an HSM writes no key file", async () => {
        // a key that the store cannot read: only its operations are given
        const keySource = locationOf("hsm_source");
        const hidden = await withStore(
            { location: keySource, keyAlgorithm: { type: "ec", namedCurve: "prime256v1" } },
            async (source) => ecKeyOperationsFromPrivateKey(readPrivateKey(source.privateKey))
        );
        const keyOperations: IEcKeyOperations = {
            sign: (data, params) => hidden.sign(data, params),
            getKeyMetadata: () => hidden.getKeyMetadata(),
            getPublicKey: () => hidden.getPublicKey()
        };

        const location = locationOf("hsm");
        await withStore({ location, slots: [{ certificateType: "EccNistP256", keyOperations }] }, async (store) => {
            const slot = await store.ensureSlot("EccNistP256");
            should(slot.isPrivateKeyOpaque()).eql(true);
            should(fs.existsSync(slot.privateKey)).eql(false);
            await should(slot.getPrivateKey()).be.rejectedWith(PrivateKeyUnavailableError);
            should(slot.getKeyOperations()).equal(keyOperations);

            await slot.createSelfSignedCertificate(certificateParams("hsm"));
            should(await slot.getStatus()).eql("selfSigned");
        });
    });

    it("SL-11 a certificate that has ended gives the status expired", async () => {
        const location = locationOf("expired");
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            const slot = await store.ensureSlot("EccNistP256");
            const twoYearsAgo = new Date(Date.now() - 2 * 365 * 24 * 3600 * 1000);
            await slot.createSelfSignedCertificate({ ...certificateParams("expired"), startDate: twoYearsAgo, validity: 10 });
            should(await slot.getStatus()).eql("expired");
        });
    });

    it("SL-12 two calls of ensureSlot at the same time give the same slot, with its key", async () => {
        const location = locationOf("ensure_twice");
        await withStore({ location }, async (store) => {
            const [first, second] = await Promise.all([store.ensureSlot("EccNistP256"), store.ensureSlot("EccNistP256")]);
            should(second).equal(first);
            // each caller gets a slot that it can use at once
            should(fs.existsSync(first.privateKey)).eql(true);
            await second.createSelfSignedCertificate(certificateParams("twice"));
            should(await first.getStatus()).eql("selfSigned");
        });
    });

    it("SL-13 the slot of the key that a store always had reads the certificate that it writes", async () => {
        const location = locationOf("default_slot");
        await withStore({ location }, async (store) => {
            const [slot] = store.slots;
            should(slot.isDefault).eql(true);
            // the file name is the one that the store always used
            should(slot.certificateFile).eql(path.join(location, "own/certs/self_signed_certificate.pem"));
            should(await slot.getStatus()).eql("empty");

            await slot.createSelfSignedCertificate(certificateParams("default"));
            should(await slot.getStatus()).eql("selfSigned");

            // and the method of the store itself writes the same file
            should(fs.existsSync(path.join(location, "own/certs/self_signed_certificate.pem"))).eql(true);

            // an application that keeps its certificate in another file says so
            slot.certificateFile = path.join(location, "own/certs/certificate.pem");
            should(await slot.getStatus()).eql("empty");
        });
    });

    it("SL-14 a certificate whose start date is in the future gives the status notYetValid", async () => {
        const location = locationOf("not_yet");
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            const slot = await store.ensureSlot("EccNistP256");
            const inOneYear = new Date(Date.now() + 365 * 24 * 3600 * 1000);
            await slot.createSelfSignedCertificate({ ...certificateParams("not-yet"), startDate: inOneYear, validity: 365 });
            should(await slot.getStatus()).eql("notYetValid");
        });
    });

    it("SL-15 a caller gets the public members of a slot, and not the ones that the store keeps for itself", async () => {
        const location = locationOf("public_members");
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            for (const slot of store.slots) {
                const members = slot as unknown as Record<string, unknown>;
                for (const kept of [
                    "prepareKeyUnderLock",
                    "forgetPrivateKey",
                    "readPrivateKey",
                    "restrictKeyFilePermissions",
                    "probePrivateKey"
                ]) {
                    should(members[kept]).eql(undefined);
                }
                should(Object.isFrozen(slot)).eql(true);
            }
            // the same object each time
            should(store.getSlot("EccNistP256")).equal(store.slots[1]);
        });
    });

    const isWin32 = process.platform === "win32";
    (isWin32 ? it.skip : it)("SL-16 the folder and the file of the key of a slot are for the owner only", async () => {
        const location = locationOf("permissions");
        const modeBits = (filename: string) => fs.statSync(filename).mode & 0o777;
        await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            const slot = await store.ensureSlot("EccNistP256");
            should(modeBits(path.dirname(slot.privateKey))).eql(0o700);
            should(modeBits(slot.privateKey)).eql(0o600);
            // and for a slot that is added to a store that is open
            const later = await store.ensureSlot("EccNistP384");
            should(modeBits(path.dirname(later.privateKey))).eql(0o700);
            should(modeBits(later.privateKey)).eql(0o600);
        });
    });

    describe("what a store refuses, and what it says", () => {
        it("SL-25 ensureSlot on a store that is disposed", async () => {
            const location = locationOf("refuse_disposed");
            const store = new CertificateManager({ location });
            await store.initialize();
            await store.dispose();
            await should(store.ensureSlot("EccNistP256")).be.rejectedWith(
                /is disposed: make a new CertificateManager to add the slot EccNistP256/
            );
            should(fs.existsSync(path.join(location, "own/ecc-nistP256"))).eql(false);
        });

        it("SL-26 ensureSlot with options that say another thing than the slot that is there", async () => {
            const location = locationOf("refuse_options");
            await withStore({ location, slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
                // the key that the store always had is an RSA key of 2048 bits
                await should(store.ensureSlot("RsaSha256", { modulusLength: 4096 })).be.rejectedWith(
                    /has an RSA key of 2048 bits, and 'modulusLength' asks for 4096: a key that exists is kept as it is/
                );
                await should(store.ensureSlot("RsaSha256", { modulusLength: 2048 })).be.fulfilled();

                const hidden = ecKeyOperationsFromPrivateKey(readPrivateKey((await store.ensureSlot("EccNistP256")).privateKey));
                await should(store.ensureSlot("EccNistP256", { keyOperations: hidden })).be.rejectedWith(
                    /has its key in a file, and 'keyOperations' asks for a key in an HSM/
                );
            });
        });

        it("SL-20 a value that is not a certificate type", () => {
            const location = locationOf("refuse_type");
            should(
                () =>
                    new CertificateManager({ location, slots: [{ certificateType: "ecc_nistp256" as ApplicationCertificateType }] })
            ).throw(/'ecc_nistp256' is not a certificate type: use one of RsaMin, RsaSha256, EccNistP256/);
        });

        it("SL-21 a certificate type given two times", () => {
            const location = locationOf("refuse_twice");
            should(
                () =>
                    new CertificateManager({
                        location,
                        slots: [{ certificateType: "EccNistP256" }, { certificateType: "EccNistP256" }]
                    })
            ).throw(/EccNistP256 is given two times: a store has one slot for each certificate type/);
        });

        it("SL-22 a key size that the certificate type does not take", () => {
            const location = locationOf("refuse_size");
            should(
                () => new CertificateManager({ location, slots: [{ certificateType: "RsaSha256", modulusLength: 1024 as 2048 }] })
            ).throw(/RsaSha256 takes an RSA key of 2048, 3072, 4096 bits, and 'modulusLength' is 1024/);
            should(
                () =>
                    new CertificateManager({ location, slots: [{ certificateType: "EccNistP256", modulusLength: 2048 as never }] })
            ).throw(/EccNistP256 has a key on the curve prime256v1: it takes no 'modulusLength'/);
        });

        it("SL-23 a slot of the certificate type of the key that the store always had", async () => {
            const location = locationOf("refuse_default");
            const store = new CertificateManager({ location, slots: [{ certificateType: "RsaSha256" }] });
            await should(store.initialize()).be.rejectedWith(
                /is already a key of the certificate type RsaSha256: remove RsaSha256 from 'slots'/
            );
            await store.dispose();
        });

        it("SL-24 a key of another type in the folder of a slot", async () => {
            const location = locationOf("refuse_key");
            // Given the folder of the slot EccNistP256 with an RSA key in it
            await withStore({ location }, async () => undefined);
            const slotPrivateFolder = path.join(location, "own/ecc-nistP256/private");
            fs.mkdirSync(slotPrivateFolder, { recursive: true });
            fs.copyFileSync(path.join(location, "own/private/private_key.pem"), path.join(slotPrivateFolder, "private_key.pem"));

            const store = new CertificateManager({ location, slots: [{ certificateType: "EccNistP256" }] });
            await should(store.initialize()).be.rejectedWith(
                /the slot EccNistP256 needs .*, and the file .*private_key\.pem is .*\. Remove that file to let the store make a new key/
            );
            // the wrong key is kept: the store removes no key by itself
            should(fs.existsSync(path.join(slotPrivateFolder, "private_key.pem"))).eql(true);
            await store.dispose();
        });
    });

    describe("the table of the certificate types", () => {
        it("SL-30 the guard and the list come from the table", () => {
            should(listApplicationCertificateTypes()).eql(Object.keys(applicationCertificateTypes));
            should(isApplicationCertificateType("EccNistP256")).eql(true);
            should(isApplicationCertificateType("EccNistP256ApplicationCertificateType")).eql(false);
            should(isApplicationCertificateType("toString")).eql(false);
            should(isApplicationCertificateType(undefined)).eql(false);
        });

        it("SL-31 each certificate type has its own folder", () => {
            const folders = Object.values(applicationCertificateTypes).map((info) => info.folder);
            should(new Set(folders).size).eql(folders.length);
            for (const folder of folders) {
                should(["certs", "private"].includes(folder)).eql(false);
                should(folder).match(/^[A-Za-z0-9-]+$/);
            }
        });
    });
});
