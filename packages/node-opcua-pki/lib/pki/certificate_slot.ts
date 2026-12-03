// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-pki — CertificateSlot
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2014-2026 - Etienne Rossignon - etienne.rossignon (at) gadz.org
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
// This project is licensed under the terms of the MIT license.
// ---------------------------------------------------------------------------------------------------------------------

import fs from "node:fs";
import path from "node:path";
import {
    type AnyCurvePrivateKeyAlgorithm,
    type CaSigner,
    type Certificate,
    caSignerFromAnyKeyOperations,
    caSignerFromPrivateKey,
    ecKeyOperationsFromPrivateKey,
    exploreCertificate,
    generatePrivateKeyFile,
    getPrivateKeyType,
    type IEcKeyOperations,
    type IKeyOperations,
    isEcKeyOperations,
    keyOperationsFromPrivateKey,
    type LocalEcKeyOperations,
    type LocalKeyOperations,
    type PrivateKey,
    PrivateKeyUnavailableError,
    readCertificateChainAsync,
    readPrivateKey,
    writePrivateKeyFile
} from "node-opcua-crypto";

import type {
    CreateSelfSignCertificateParam,
    CreateSelfSignCertificateWithConfigParam,
    Filename,
    KeySize,
    PrivateKeyPassphrase,
    PrivateKeyProvider
} from "../toolbox/common.js";
import { resolvePrivateKeyPassphrase } from "../toolbox/common.js";
import { isEncryptedPrivateKeyFile, restrictPrivateFilePermissions } from "../toolbox/common2.js";
import { debugLog, warningLog } from "../toolbox/debug.js";
import {
    checkedKeyAlgorithm,
    describePrivateKey,
    keyInWords,
    type PrivateKeyAlgorithm,
    type PrivateKeyDescription
} from "../toolbox/key_algorithm.js";
import { createCertificateSigningRequestAsync, createSelfSignedCertificate } from "../toolbox/without_openssl/index.js";
import type { CreateSelfSignCertificateParam1 } from "./certificate_manager.js";
import type { CertificateSlot, CertificateSlotStatus } from "./certificate_slot_types.js";
import {
    type ApplicationCertificateType,
    applicationCertificateTypes,
    certificateTypeOfKey,
    keyFitsCertificateType,
    type StoreKeyOperations
} from "./certificate_types.js";
import { isSelfSignedInfo } from "./self_signed.js";

/**
 * What a {@link CertificateSlot} needs from the store that holds it. The
 * store answers each time it is asked: a slot keeps no copy of a path.
 * @internal
 */
export interface CertificateSlotHost {
    /** the root directory of the store */
    readonly rootDir: string;
    /** the path of the OpenSSL configuration file of the store */
    readonly configFile: string;
    /** the path of the private key file of this slot */
    readonly privateKey: string;
    /** the path of the folder of the certificates and of the signing requests of this slot */
    readonly ownCertFolder: string;
    /** the path of the certificate file of this slot, until an application gives another one */
    readonly defaultCertificateFile: string;
    /**
     * The private key, as the store gives it. The slot asks the store, and
     * not itself, each time it needs the key: a subclass of the store that
     * gives its own `getPrivateKey` is then used for every operation.
     */
    getPrivateKey(): Promise<PrivateKey>;
    /** runs `action` under the lock of the store */
    withLock<T>(action: () => Promise<T>): Promise<T>;
}

/**
 * Where the private key of a slot comes from, and which key the slot
 * generates when it has none.
 * @internal
 */
export interface CertificateSlotSettings {
    keyAlgorithm: PrivateKeyAlgorithm;
    /** true when the caller gave `keyAlgorithm`: it can then be compared with the key that is there */
    keyAlgorithmWasGiven: boolean;
    privateKeyPassphrase?: PrivateKeyPassphrase;
    privateKeyProvider?: PrivateKeyProvider;
    keyOperations?: StoreKeyOperations;
    /**
     * The certificate type of the slot. The slot of the key that a store
     * always had gives none: its type is read from its key at the start.
     */
    certificateType?: ApplicationCertificateType;
}

/**
 * The private key of a certificate store and what is made with it: the
 * operations of the key, a self-signed certificate, a certificate signing
 * request. A store has one slot today.
 *
 * The public API is on `CertificateManager`: each of its key methods asks
 * its slot. The messages of the errors name `CertificateManager` for that
 * reason.
 * @internal
 */
export class CertificateSlotImpl {
    /**
     * The private key this slot generates when it has none. It is what was
     * asked for, not what the key of the slot is: see
     * {@link getPrivateKeyDescription} for that.
     */
    public readonly keyAlgorithm: PrivateKeyAlgorithm;
    /** True when `keyAlgorithm` was given, and so can be compared with the key that is there. */
    readonly #keyAlgorithmWasGiven: boolean;
    readonly #host: CertificateSlotHost;
    /** true for the slot of the key that a store always had */
    public readonly isDefault: boolean;
    #certificateFile?: string;
    #publicSlot?: CertificateSlot;
    #certificateType?: ApplicationCertificateType;
    #ready = false;
    readonly #privateKeyPassphrase?: PrivateKeyPassphrase;
    readonly #privateKeyProvider?: PrivateKeyProvider;
    readonly #keyOperations?: StoreKeyOperations;
    /** The stable lazy wrap handed out by {@link getKeyOperations} for non-opaque configurations. */
    #lazyLocalKeyOperations?: IKeyOperations;
    /** The stable lazy wrap handed out by {@link getEcKeyOperations} for non-opaque configurations. */
    #lazyLocalEcKeyOperations?: IEcKeyOperations;
    /**
     * The on-disk key, decrypted once and kept for the lifetime of the
     * store, so the passphrase (or its resolver function) is consulted at
     * most once. Cleared by {@link forgetPrivateKey}. Not used when a
     * provider is configured: the provider is the authority on the current
     * key.
     */
    #cachedPrivateKey?: PrivateKey;
    /** In-flight first read of the on-disk key, so concurrent callers share one passphrase resolution. */
    #privateKeyPromise?: Promise<PrivateKey>;

    /**
     * The key that the options of a store ask for: `keyAlgorithm`, or its
     * earlier form `keySize`. The two cannot be given together.
     */
    public static keyAlgorithmFromOptions(options: { keyAlgorithm?: PrivateKeyAlgorithm; keySize?: KeySize }): PrivateKeyAlgorithm {
        if (options.keyAlgorithm !== undefined && options.keySize !== undefined) {
            throw new Error(
                "CertificateManager: 'keySize' and 'keyAlgorithm' are mutually exclusive:" +
                    " 'keySize' is the earlier form of 'keyAlgorithm: { type: \"rsa\", modulusLength }'"
            );
        }
        // only the new option is checked: the value of the earlier keySize was
        // never checked here, and a store opened with a size outside the four
        // must open as it did before
        return options.keyAlgorithm !== undefined
            ? checkedKeyAlgorithm(options.keyAlgorithm, "CertificateManager")
            : { type: "rsa", modulusLength: options.keySize || 2048 };
    }

    constructor(host: CertificateSlotHost, options: CertificateSlotSettings) {
        this.#host = host;
        this.isDefault = options.certificateType === undefined;
        this.#certificateType = options.certificateType;
        this.keyAlgorithm = options.keyAlgorithm;
        this.#keyAlgorithmWasGiven = options.keyAlgorithmWasGiven;
        this.#privateKeyPassphrase = options.privateKeyPassphrase;
        this.#privateKeyProvider = options.privateKeyProvider;
        this.#keyOperations = options.keyOperations;
        if (this.#keyOperations && this.#privateKeyProvider) {
            throw new Error(
                "CertificateManager: 'keyOperations' and 'privateKeyProvider' are mutually exclusive:" +
                    " one hides the key, the other sources its material"
            );
        }
        if (this.#keyOperations && this.#privateKeyPassphrase) {
            throw new Error(
                "CertificateManager: 'privateKeyPassphrase' is meaningless with 'keyOperations':" +
                    " there is no key material for a passphrase to protect"
            );
        }
    }

    /** The RSA key size this slot generates; it throws for a slot that generates an elliptic curve key. */
    public get keySize(): KeySize {
        if (this.keyAlgorithm.type !== "rsa") {
            throw new Error(
                "CertificateManager.keySize: this store generates " +
                    `${keyInWords(this.keyAlgorithm)}, which has no RSA key size: read 'keyAlgorithm' or 'keyGenerationAlgorithm'`
            );
        }
        return this.keyAlgorithm.modulusLength;
    }

    /** {@link keyAlgorithm} in the form `generatePrivateKeyFile` takes. */
    public get keyGenerationAlgorithm(): KeySize | AnyCurvePrivateKeyAlgorithm {
        return this.keyAlgorithm.type === "rsa" ? this.keyAlgorithm.modulusLength : this.keyAlgorithm;
    }

    /** The path of the private key file of this slot. */
    public get privateKey(): string {
        return this.#host.privateKey;
    }

    /**
     * Reads the private key of this slot: from `privateKeyProvider` if
     * configured, otherwise from disk. It is what `getPrivateKey` of the
     * store does; the slot itself asks its store (see {@link CertificateSlotHost.getPrivateKey}).
     */
    public async readPrivateKey(): Promise<PrivateKey> {
        if (this.#keyOperations) {
            throw new PrivateKeyUnavailableError(
                "CertificateManager.getPrivateKey is not available when keyOperations is configured:" +
                    " the private key is held by the key-operations provider (HSM/KMS) and cannot be read" +
                    " — use getKeyOperations() instead"
            );
        }
        if (this.#privateKeyProvider) {
            return await this.#privateKeyProvider.getPrivateKey();
        }
        if (this.#cachedPrivateKey) {
            return this.#cachedPrivateKey;
        }
        if (!this.#privateKeyPromise) {
            this.#privateKeyPromise = (async () => {
                const passphrase = await resolvePrivateKeyPassphrase(this.#privateKeyPassphrase);
                return readPrivateKey(this.privateKey, passphrase);
            })().then(
                (key) => {
                    this.#cachedPrivateKey = key;
                    return key;
                },
                (err) => {
                    this.#privateKeyPromise = undefined; // not cached: allow a retry
                    throw err;
                }
            );
        }
        return await this.#privateKeyPromise;
    }

    public isPrivateKeyOpaque(): boolean {
        return !!this.#keyOperations;
    }

    /**
     * The certificate type of this slot. For the slot of the key that a
     * store always had it is read from the key, at the start of the store.
     */
    public get certificateType(): ApplicationCertificateType {
        if (!this.#certificateType) {
            throw new Error(
                this.#ready
                    ? `CertificateManager: the private key of ${this.#host.rootDir} fits no certificate type of OPC UA: its slot has no certificate type`
                    : "CertificateManager: the certificate type of the default slot is read from its key: call initialize() first"
            );
        }
        return this.#certificateType;
    }

    /** The certificate type, or undefined when it is not known or when the key fits none. */
    public get certificateTypeOrUndefined(): ApplicationCertificateType | undefined {
        return this.#certificateType;
    }

    /** The family of the key of this slot. */
    public get keyType(): "rsa" | "ec" {
        return applicationCertificateTypes[this.certificateType].keyType;
    }

    /** True when the start of the store has prepared and checked the key of this slot. */
    public get isReady(): boolean {
        return this.#ready;
    }

    /**
     * The file of the certificate of this slot: where a self-signed
     * certificate is written when no other file is asked for, and what
     * {@link getCertificateChain} and {@link getStatus} read. An application
     * that keeps its certificate in another file writes its path here.
     */
    public get certificateFile(): string {
        return this.#certificateFile ?? this.#host.defaultCertificateFile;
    }
    public set certificateFile(filename: string) {
        this.#certificateFile = filename;
    }

    /**
     * The slot as a caller of the store gets it: the public members only.
     * The members that prepare the key stay with the store.
     */
    public toPublicSlot(): CertificateSlot {
        if (!this.#publicSlot) {
            const slot = this;
            const publicSlot = {
                get certificateType() {
                    return slot.certificateType;
                },
                get keyType() {
                    return slot.keyType;
                },
                get isDefault() {
                    return slot.isDefault;
                },
                get privateKey() {
                    return slot.privateKey;
                },
                get ownCertFolder() {
                    return slot.ownCertFolder;
                },
                get certificateFile() {
                    return slot.certificateFile;
                },
                set certificateFile(filename: string) {
                    slot.certificateFile = filename;
                },
                getPrivateKey: () => slot.getPrivateKey(),
                isPrivateKeyOpaque: () => slot.isPrivateKeyOpaque(),
                getKeyOperations: () => slot.getKeyOperations(),
                getPrivateKeyDescription: () => slot.getPrivateKeyDescription(),
                forgetPrivateKey: () => slot.forgetPrivateKey(),
                createSelfSignedCertificate: (params: CreateSelfSignCertificateParam1) => slot.createSelfSignedCertificate(params),
                createCertificateRequest: (params: CreateSelfSignCertificateParam) => slot.createCertificateRequest(params),
                getCertificateChain: () => slot.getCertificateChain(),
                getStatus: () => slot.getStatus(),
                getExpirationDate: () => slot.getExpirationDate()
            };
            // the compiler cannot follow the certificate type of an object that is made at run time
            this.#publicSlot = Object.freeze(publicSlot) as unknown as CertificateSlot;
        }
        return this.#publicSlot;
    }

    /** The folder of the certificates and of the signing requests of this slot. */
    public get ownCertFolder(): string {
        return this.#host.ownCertFolder;
    }

    /** The private key, as the store gives it. */
    public async getPrivateKey(): Promise<PrivateKey> {
        return await this.#host.getPrivateKey();
    }

    /** The operations of the key of this slot: of an RSA key or of a key on a curve, as its certificate type says. */
    public getKeyOperations(): IKeyOperations | IEcKeyOperations {
        return this.keyType === "ec" ? this.getEcKeyOperations() : this.getRsaKeyOperations();
    }

    public getRsaKeyOperations(): IKeyOperations {
        if (this.#keyOperations) {
            if (isEcKeyOperations(this.#keyOperations)) {
                throw new Error(
                    "CertificateManager.getKeyOperations: the key of this store is on an elliptic curve," +
                        " and these are the operations of an RSA key: call getEcKeyOperations()"
                );
            }
            return this.#keyOperations;
        }
        if (!this.#lazyLocalKeyOperations) {
            let cached: { key: PrivateKey; ops: LocalKeyOperations } | undefined;
            const resolve = async (): Promise<LocalKeyOperations> => {
                const key = await this.#host.getPrivateKey();
                // keyed by identity: the disk path always returns the cached envelope,
                // while a provider that rotates the key yields a fresh wrap
                if (!cached || cached.key !== key) {
                    cached = { key, ops: keyOperationsFromPrivateKey(key) };
                }
                return cached.ops;
            };
            this.#lazyLocalKeyOperations = {
                sign: async (data, params) => (await resolve()).sign(data, params),
                decryptBlock: async (block, params) => (await resolve()).decryptBlock(block, params),
                getKeyMetadata: async () => (await resolve()).getKeyMetadata(),
                getPublicKey: async () => (await resolve()).getPublicKey()
            };
        }
        return this.#lazyLocalKeyOperations;
    }

    public getEcKeyOperations(): IEcKeyOperations {
        if (this.#keyOperations) {
            if (!isEcKeyOperations(this.#keyOperations)) {
                throw new Error(
                    "CertificateManager.getEcKeyOperations: the key of this store is an RSA key," +
                        " and these are the operations of an elliptic curve key: call getKeyOperations()"
                );
            }
            return this.#keyOperations;
        }
        if (!this.#lazyLocalEcKeyOperations) {
            let cached: { key: PrivateKey; ops: LocalEcKeyOperations } | undefined;
            const resolve = async (): Promise<LocalEcKeyOperations> => {
                const key = await this.#host.getPrivateKey();
                // keyed by identity, as in getKeyOperations: a provider that
                // rotates the key yields a fresh wrap
                if (!cached || cached.key !== key) {
                    cached = { key, ops: ecKeyOperationsFromPrivateKey(key) };
                }
                return cached.ops;
            };
            this.#lazyLocalEcKeyOperations = {
                sign: async (data, params) => (await resolve()).sign(data, params),
                getKeyMetadata: async () => (await resolve()).getKeyMetadata(),
                getPublicKey: async () => (await resolve()).getPublicKey()
            };
        }
        return this.#lazyLocalEcKeyOperations;
    }

    /**
     * Fail closed at `initialize()` time, not on the first certificate
     * operation, if the key cannot actually be used: wrong/missing
     * passphrase on an encrypted key, a broken `privateKeyProvider`, or an
     * unreachable `keyOperations` provider (probed via `getKeyMetadata`).
     */
    public async probePrivateKey(): Promise<void> {
        let description: PrivateKeyDescription;
        if (this.#keyOperations) {
            const metadata = await this.#keyOperations.getKeyMetadata();
            description =
                metadata.keyType === "EC"
                    ? { type: "ec", namedCurve: metadata.namedCurve }
                    : { type: "rsa", modulusLength: metadata.modulusLength * 8 };
        } else {
            const privateKey = await this.#host.getPrivateKey();
            if (this.isDefault) {
                this.#warnWhenKeyIsNotTheOneAskedFor(privateKey);
            }
            description = describePrivateKey(privateKey);
        }
        if (this.isDefault) {
            // the key that is there is kept as it is: its certificate type follows from it
            this.#certificateType = certificateTypeOfKey(description);
        } else if (!keyFitsCertificateType(this.certificateType, description)) {
            // a slot is for one certificate type: another key in it is an error, not a warning
            const where = this.ownsDiskKey
                ? `the file ${this.privateKey}`
                : "the key that 'privateKeyProvider' or 'keyOperations' gives";
            throw new Error(
                `CertificateManager: the slot ${this.certificateType} needs ${keyInWords(this.keyAlgorithm)}, and ${where} is ${keyInWords(description)}. ` +
                    (this.ownsDiskKey
                        ? "Remove that file to let the store make a new key, or put a key of that type in it."
                        : "Give a key of that type, or use the certificate type of that key.")
            );
        }
        this.#ready = true;
    }

    /**
     * `keyAlgorithm` only says which key to generate: a private key that is
     * already there is kept. When that key is of another type, or on another
     * curve, the caller gets certificates it did not ask for - say so once,
     * at `initialize()`.
     */
    #warnWhenKeyIsNotTheOneAskedFor(privateKey: PrivateKey): void {
        // not for the default, and not for the earlier 'keySize': a store made
        // long ago with another size must not start to write a line at each start
        if (!this.#keyAlgorithmWasGiven) {
            return;
        }
        const asked = this.keyAlgorithm;
        const actual = describePrivateKey(privateKey);
        const same =
            (asked.type === "rsa" && actual.type === "rsa" && asked.modulusLength === actual.modulusLength) ||
            (asked.type === "ec" && actual.type === "ec" && asked.namedCurve === actual.namedCurve);
        if (same) {
            return;
        }
        warningLog(
            `CertificateManager: the private key of ${this.#host.rootDir} is ${keyInWords(actual)}, and 'keyAlgorithm' asks for ${keyInWords(asked)}: a private key that exists is kept as it is`
        );
    }

    public async getPrivateKeyDescription(): Promise<PrivateKeyDescription> {
        if (this.#keyOperations) {
            const metadata = await this.#keyOperations.getKeyMetadata();
            return metadata.keyType === "EC"
                ? { type: "ec", namedCurve: metadata.namedCurve }
                : { type: "rsa", modulusLength: metadata.modulusLength * 8 };
        }
        return describePrivateKey(await this.#host.getPrivateKey());
    }

    /**
     * The key to hand to a certificate-issuance primitive: the raw
     * {@link PrivateKey} for a local RSA key, or a {@link CaSigner} -
     * adapted from `keyOperations` when the key is opaque, RSA or elliptic
     * curve (which requires the provider to implement `getPublicKey`; the
     * adapter says so if not), or built over the key itself when it is an
     * elliptic curve key.
     *
     * An elliptic curve key goes through a signer because the issuance
     * primitives turn a raw key into a WebCrypto key, and WebCrypto does
     * not know the brainpool curves. The signer signs with the key where
     * it is, for every curve.
     */
    async #resolveSigningKey(): Promise<PrivateKey | CaSigner> {
        if (this.#keyOperations) {
            // asks the provider what its key is, and builds the signer of that key type
            return await caSignerFromAnyKeyOperations(this.#keyOperations);
        }
        const privateKey = await this.#host.getPrivateKey();
        if (getPrivateKeyType(privateKey) === "ec") {
            return caSignerFromPrivateKey(privateKey);
        }
        return privateKey;
    }

    public async reencryptPrivateKey(oldPassphrase?: PrivateKeyPassphrase, newPassphrase?: PrivateKeyPassphrase): Promise<void> {
        if (this.#keyOperations) {
            throw new PrivateKeyUnavailableError(
                "reencryptPrivateKey: not supported when keyOperations is configured — there is no key material to rewrite"
            );
        }
        if (this.#privateKeyProvider) {
            throw new Error("reencryptPrivateKey: not supported when a privateKeyProvider is configured");
        }
        const oldPass = await resolvePrivateKeyPassphrase(oldPassphrase);
        const newPass = await resolvePrivateKeyPassphrase(newPassphrase);
        await this.#host.withLock(async () => {
            const privateKey = readPrivateKey(this.privateKey, oldPass);
            await this.#rewritePrivateKeyFile(privateKey, newPass);
        });
        this.forgetPrivateKey();
    }

    /**
     * Atomically replace the on-disk private key with `privateKey`, written
     * as PKCS#8 (encrypted with `passphrase` if given). Temp file next to the
     * target, `0600`, renamed into place; the temp file is unlinked on any
     * failure so no partial or cleartext copy can be left behind.
     * Caller must hold the lock.
     */
    async #rewritePrivateKeyFile(privateKey: PrivateKey, passphrase: string | undefined): Promise<void> {
        const tmpFilename = `${this.privateKey}.${process.pid}-${Date.now()}.tmp`;
        try {
            await writePrivateKeyFile(tmpFilename, privateKey, { passphrase });
            await fs.promises.rename(tmpFilename, this.privateKey);
        } finally {
            await fs.promises.rm(tmpFilename, { force: true });
        }
    }

    /** Drops the key that was read from disk: the next use reads it again. */
    public forgetPrivateKey(): void {
        this.#cachedPrivateKey = undefined;
        this.#privateKeyPromise = undefined;
    }

    /**
     * True when the key is a file of this store. When a `privateKeyProvider`
     * or `keyOperations` is configured it overrides disk entirely, so there
     * is no on-disk key to generate, encrypt, or check for existence.
     */
    public get ownsDiskKey(): boolean {
        return !this.#privateKeyProvider && !this.#keyOperations;
    }

    /** True when the start of the store must generate the key, or encrypt it in place. */
    public needsKeyPreparation(): boolean {
        const needsKeyGeneration = this.ownsDiskKey && !fs.existsSync(this.privateKey);
        // Secure by default: a passphrase configured on an install whose key
        // is still plaintext means "protect this key", not "ignore me". Node's
        // createPrivateKey would silently accept the plaintext key with any
        // passphrase, so detect it here and encrypt in place.
        const needsKeyEncryption =
            this.ownsDiskKey &&
            !needsKeyGeneration &&
            this.#privateKeyPassphrase !== undefined &&
            !isEncryptedPrivateKeyFile(this.privateKey);
        return needsKeyGeneration || needsKeyEncryption;
    }

    /**
     * Generates the key when it is not there, or encrypts it in place when
     * a passphrase is configured and the key is still plaintext, then sets
     * the permissions of the key file. Caller must hold the lock.
     */
    public async prepareKeyUnderLock(): Promise<void> {
        const ownsDiskKey = this.ownsDiskKey;
        if (ownsDiskKey && !fs.existsSync(this.privateKey)) {
            debugLog("generating private key ...");
            //   setEnv("RANDFILE", this.randomFile);
            const passphrase = await resolvePrivateKeyPassphrase(this.#privateKeyPassphrase);
            await generatePrivateKeyFile(this.privateKey, this.keyGenerationAlgorithm, { passphrase });
            // seed the cache from the passphrase we already resolved,
            // so a passphrase function is not called a second time below
            this.#cachedPrivateKey = readPrivateKey(this.privateKey, passphrase);
        } else if (ownsDiskKey && this.#privateKeyPassphrase !== undefined && !isEncryptedPrivateKeyFile(this.privateKey)) {
            // (re-checked under the lock: another instance may have done it first)
            warningLog("initialize: private key is plaintext but a passphrase is configured; encrypting it in place");
            const passphrase = await resolvePrivateKeyPassphrase(this.#privateKeyPassphrase);
            const plaintextKey = readPrivateKey(this.privateKey);
            await this.#rewritePrivateKeyFile(plaintextKey, passphrase);
            this.#cachedPrivateKey = plaintextKey;
        }
        this.restrictKeyFilePermissions();
    }

    /**
     * Repairs the permissions on installs created before this hardening,
     * and confirms them on a freshly generated key.
     */
    public restrictKeyFilePermissions(): void {
        if (this.ownsDiskKey) {
            restrictPrivateFilePermissions(this.privateKey, 0o600);
        }
    }

    public async createSelfSignedCertificate(params: CreateSelfSignCertificateParam1): Promise<void> {
        if (typeof params.applicationUri !== "string") {
            throw new Error("createSelfSignedCertificate: expecting applicationUri to be a string");
        }
        if (!this.#privateKeyProvider && !this.#keyOperations && !fs.existsSync(this.privateKey)) {
            throw new Error(`Cannot find private key ${this.privateKey}`);
        }
        const certificateFilename = params.outputFile || this.certificateFile;

        // a copy, not an in-place mutation: the caller's object must never
        // end up holding the resolved private key material
        const _params: CreateSelfSignCertificateWithConfigParam = {
            ...(params as unknown as CreateSelfSignCertificateWithConfigParam),
            rootDir: this.#host.rootDir,
            configFile: this.#host.configFile,
            privateKey: await this.#resolveSigningKey(),
            subject: params.subject || "CN=FIXME"
        };
        await this.#host.withLock(async () => {
            await createSelfSignedCertificate(certificateFilename, _params);
        });
    }

    public async createCertificateRequest(params: CreateSelfSignCertificateParam): Promise<Filename> {
        if (!params) {
            throw new Error("params is required");
        }
        if (Object.prototype.hasOwnProperty.call(params, "rootDir")) {
            throw new Error("rootDir should not be specified ");
        }
        // a copy, not an in-place mutation: the caller's object must never
        // end up holding the resolved private key material
        const _params: CreateSelfSignCertificateWithConfigParam = {
            ...(params as CreateSelfSignCertificateWithConfigParam),
            rootDir: path.resolve(this.#host.rootDir),
            configFile: path.resolve(this.#host.configFile),
            privateKey: await this.#resolveSigningKey()
        };

        return await this.#host.withLock<string>(async () => {
            // compose a file name for the request
            const now = new Date();
            const today = `${now.toISOString().slice(0, 10)}_${now.getTime()}`;
            const certificateSigningRequestFilename = path.join(this.#host.ownCertFolder, `certificate_${today}.csr`);
            await createCertificateSigningRequestAsync(certificateSigningRequestFilename, _params);
            return certificateSigningRequestFilename;
        });
    }

    /** The certificate of this slot and its issuers, as its file holds them; empty when the slot has no certificate. */
    public async getCertificateChain(): Promise<Certificate[]> {
        if (!fs.existsSync(this.certificateFile)) {
            return [];
        }
        return await readCertificateChainAsync(this.certificateFile);
    }

    /** The certificate of this slot, read and explored one time; undefined when the slot is empty. */
    async #exploreCertificate() {
        const [certificate] = await this.getCertificateChain();
        return certificate ? exploreCertificate(certificate) : undefined;
    }

    /** The end date of the certificate of this slot, or undefined when the slot is empty. */
    public async getExpirationDate(): Promise<Date | undefined> {
        return (await this.#exploreCertificate())?.tbsCertificate.validity.notAfter;
    }

    /** What the slot holds now. */
    public async getStatus(): Promise<CertificateSlotStatus> {
        const info = await this.#exploreCertificate();
        if (!info) {
            return "empty";
        }
        const now = Date.now();
        const { notBefore, notAfter } = info.tbsCertificate.validity;
        if (notAfter.getTime() <= now) {
            return "expired";
        }
        if (notBefore.getTime() > now) {
            return "notYetValid";
        }
        return isSelfSignedInfo(info) ? "selfSigned" : "issued";
    }
}
