import fs from "node:fs";
import path from "node:path";
import {
    ecKeyOperationsFromPrivateKey,
    type IEcKeyOperations,
    keyOperationsFromPrivateKey,
    readPrivateKey
} from "node-opcua-crypto";
import { CertificateManager, type CertificateManagerOptions, type CertificateSlotOf } from "node-opcua-pki";
import should from "should";
import { beforeTest } from "./helpers";

describe("a slot reads its private key file again after forgetPrivateKey", function (this: Mocha.Suite) {
    this.timeout(120000);

    const testData = beforeTest(this);

    function locationOf(name: string): string {
        const location = path.join(testData.tmpFolder, `PKI_forget_${name}`);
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
    const hex = (data: ArrayBufferLike | Uint8Array) =>
        Buffer.from(data instanceof Uint8Array ? data : new Uint8Array(data)).toString("hex");

    /** the key file of a slot of another store, made with the same options */
    async function otherKeyFile(
        name: string,
        options: Omit<CertificateManagerOptions, "location">,
        pick: (s: CertificateManager) => string
    ) {
        return await withStore({ location: locationOf(name), ...options }, async (other) => {
            const copy = path.join(testData.tmpFolder, `PKI_forget_${name}_copy.pem`);
            fs.copyFileSync(pick(other), copy);
            return copy;
        });
    }

    /** the same checks for any slot with a key in a file */
    async function checkReplace(slot: CertificateSlotOf<"RsaSha256"> | CertificateSlotOf<"EccNistP256">, replacement: string) {
        const ops = slot.getKeyOperations() as { getPublicKey(): Promise<ArrayBufferLike | Uint8Array> };
        const oldPublic = hex(await ops.getPublicKey());
        const oldKey = await slot.getPrivateKey();

        fs.copyFileSync(replacement, slot.privateKey);

        // the slot keeps the key that it has read
        should(hex(await ops.getPublicKey())).eql(oldPublic);
        should(await slot.getPrivateKey()).equal(oldKey);

        slot.forgetPrivateKey();

        // the same object of key operations uses the new key
        const newPublic = hex(await ops.getPublicKey());
        should(newPublic === oldPublic).eql(false);
        should(slot.getKeyOperations()).equal(ops);
        const newKey = await slot.getPrivateKey();
        should(newKey === oldKey).eql(false);
        const fromFile = readPrivateKey(slot.privateKey);
        const independent = slot.keyType === "ec" ? ecKeyOperationsFromPrivateKey(fromFile) : keyOperationsFromPrivateKey(fromFile);
        should(hex(await independent.getPublicKey())).eql(newPublic);
    }

    it("FPK-1 a slot on a curve: the key operations use the new key after forgetPrivateKey", async () => {
        const replacement = await otherKeyFile("ec_src", { slots: [{ certificateType: "EccNistP256" }] }, (s) => {
            return (s.getSlot("EccNistP256") as CertificateSlotOf<"EccNistP256">).privateKey;
        });
        await withStore({ location: locationOf("ec"), slots: [{ certificateType: "EccNistP256" }] }, async (store) => {
            const slot = store.getSlot("EccNistP256") as CertificateSlotOf<"EccNistP256">;
            await checkReplace(slot, replacement);
            should(await slot.getPrivateKeyDescription()).eql({ type: "ec", namedCurve: "prime256v1" });
        });
    });

    it("FPK-2 an RSA slot: the key operations use the new key after forgetPrivateKey", async () => {
        const options = {
            keyAlgorithm: { type: "ec", namedCurve: "prime256v1" },
            slots: [{ certificateType: "RsaSha256", modulusLength: 2048 }]
        } satisfies Omit<CertificateManagerOptions, "location">;
        const replacement = await otherKeyFile(
            "rsa_src",
            options,
            (s) => (s.getSlot("RsaSha256") as CertificateSlotOf<"RsaSha256">).privateKey
        );
        await withStore({ location: locationOf("rsa"), ...options }, async (store) => {
            const slot = store.getSlot("RsaSha256") as CertificateSlotOf<"RsaSha256">;
            await checkReplace(slot, replacement);
            should(await slot.getPrivateKeyDescription()).eql({ type: "rsa", modulusLength: 2048 });
        });
    });

    it("FPK-3 the default slot has the same method, and it works the same way", async () => {
        const replacement = await otherKeyFile("default_src", {}, (s) => s.slots[0].privateKey);
        await withStore({ location: locationOf("default") }, async (store) => {
            const slot = store.slots[0];
            should(slot.isDefault).eql(true);
            should(slot.forgetPrivateKey).be.a.Function();
            await checkReplace(slot as CertificateSlotOf<"RsaSha256">, replacement);
        });
    });

    it("FPK-4 a slot whose key is outside the store: forgetPrivateKey changes nothing", async () => {
        const keySource = await withStore(
            { location: locationOf("opaque_src"), keyAlgorithm: { type: "ec", namedCurve: "prime256v1" } },
            async (source) => ecKeyOperationsFromPrivateKey(readPrivateKey(source.privateKey))
        );
        const keyOperations: IEcKeyOperations = {
            sign: (data, params) => keySource.sign(data, params),
            getKeyMetadata: () => keySource.getKeyMetadata(),
            getPublicKey: () => keySource.getPublicKey()
        };
        await withStore(
            { location: locationOf("opaque"), slots: [{ certificateType: "EccNistP256", keyOperations }] },
            async (store) => {
                const slot = await store.ensureSlot("EccNistP256");
                should(slot.isPrivateKeyOpaque()).eql(true);
                should(() => slot.forgetPrivateKey()).not.throw();
                should(slot.getKeyOperations()).equal(keyOperations);
                should(await (slot.getKeyOperations() as IEcKeyOperations).getKeyMetadata()).eql(await keySource.getKeyMetadata());
            }
        );
    });
});
