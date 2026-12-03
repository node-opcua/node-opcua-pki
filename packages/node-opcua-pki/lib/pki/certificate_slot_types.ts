// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-pki — the public types of a certificate slot
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2014-2026 - Etienne Rossignon - etienne.rossignon (at) gadz.org
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
// This project is licensed under the terms of the MIT license.
// ---------------------------------------------------------------------------------------------------------------------

import type { Certificate, PrivateKey } from "node-opcua-crypto";
import type { CreateSelfSignCertificateParam, Filename, PrivateKeyPassphrase, PrivateKeyProvider } from "../toolbox/common.js";
import type { PrivateKeyDescription } from "../toolbox/key_algorithm.js";
import type { CreateSelfSignCertificateParam1 } from "./certificate_manager.js";
import type {
    ApplicationCertificateType,
    KeyOperationsOf,
    KeyTypeOf,
    ModulusLengthOf,
    RsaApplicationCertificateType
} from "./certificate_types.js";

/**
 * What a slot holds now:
 * - `"empty"`: it has a key and no certificate yet;
 * - `"selfSigned"`: a certificate that the store made itself;
 * - `"issued"`: a certificate that a certificate authority signed;
 * - `"expired"`: a certificate whose end date is in the past;
 * - `"notYetValid"`: a certificate whose start date is in the future.
 *
 * An end date in the past is looked at first, then a start date in the
 * future, then who signed the certificate.
 * @experimental
 */
export type CertificateSlotStatus = "empty" | "selfSigned" | "issued" | "expired" | "notYetValid";

/**
 * The slot of a certificate store for one certificate type: one private
 * key, and the certificate that goes with it. The word is the one of
 * OPC 10000-12, "CertificateType slot": a slot can be empty, or hold a
 * certificate.
 *
 * `T` is the certificate type. When the compiler knows it, it also knows
 * the family of the key and the kind of its key operations.
 * @experimental
 */
export interface CertificateSlotOf<T extends ApplicationCertificateType> {
    /** the certificate type of this slot */
    readonly certificateType: T;
    /** the family of its key: `"rsa"` or `"ec"` */
    readonly keyType: KeyTypeOf<T>;
    /** true for the slot of the key that a store always had, in `own/private` */
    readonly isDefault: boolean;
    /** the path of its private key file */
    readonly privateKey: string;
    /** the folder of its certificates and of its signing requests */
    readonly ownCertFolder: string;
    /**
     * The file of the certificate of this slot: where
     * {@link createSelfSignedCertificate} writes when no `outputFile` is
     * given, and what {@link getCertificateChain}, {@link getStatus} and
     * {@link getExpirationDate} read. The store gives a default value in
     * {@link ownCertFolder}: `certificate.pem`, and
     * `self_signed_certificate.pem` for the slot of the key that a store
     * always had, as before. An application that keeps its certificate in
     * another file writes its path here.
     */
    certificateFile: string;
    /** The private key. It throws `PrivateKeyUnavailableError` for a key in an HSM: use {@link getKeyOperations}. */
    getPrivateKey(): Promise<PrivateKey>;
    /** True when the key cannot be read, because it is in an HSM or a KMS. */
    isPrivateKeyOpaque(): boolean;
    /**
     * The key of this slot as an object that can use it and cannot give it:
     * the operations of an RSA key, or of a key on an elliptic curve, as the
     * certificate type says.
     */
    getKeyOperations(): KeyOperationsOf<T>;
    /** What the key is, read from the key itself. */
    getPrivateKeyDescription(): Promise<PrivateKeyDescription>;
    /**
     * Makes the slot read its private key file again. The slot keeps the key
     * that it read from {@link privateKey}. After a program replaces that
     * file, for example when a certificate is renewed with a new key, call
     * this method: the next use reads the file again. The objects that
     * {@link getKeyOperations} gave stay valid, and use the new key at their
     * next call. It has no effect on a slot whose key is outside the store
     * (the `keyOperations` option).
     */
    forgetPrivateKey(): void;
    /** Makes a self-signed certificate with the key of this slot, in {@link certificateFile} when no `outputFile` is given. */
    createSelfSignedCertificate(params: CreateSelfSignCertificateParam1): Promise<void>;
    /** Makes a certificate signing request with the key of this slot, and gives the path of its file. */
    createCertificateRequest(params: CreateSelfSignCertificateParam): Promise<Filename>;
    /** The certificate of this slot and its issuers, as {@link certificateFile} holds them; empty when the slot is empty. */
    getCertificateChain(): Promise<Certificate[]>;
    /** What the slot holds now. */
    getStatus(): Promise<CertificateSlotStatus>;
    /** The end date of the certificate of this slot, or undefined when the slot is empty. */
    getExpirationDate(): Promise<Date | undefined>;
}

/**
 * A slot of any certificate type. A test on `keyType` or on
 * `certificateType` tells the compiler which one it is.
 * @experimental
 */
export type CertificateSlot = { [T in ApplicationCertificateType]: CertificateSlotOf<T> }[ApplicationCertificateType];

/**
 * The options of the slot of `T`, without the certificate type itself.
 * A key size is for an RSA type only, and is one of the sizes of that type.
 * @experimental
 */
export type CertificateSlotOptionsOf<T extends ApplicationCertificateType> = {
    /** encrypts the private key file of the slot with this passphrase */
    privateKeyPassphrase?: PrivateKeyPassphrase;
    /** gives the private key of the slot from another place than its file */
    privateKeyProvider?: PrivateKeyProvider;
    /** the operations of a key that cannot be read, in an HSM or a KMS */
    keyOperations?: KeyOperationsOf<T>;
} & (T extends RsaApplicationCertificateType
    ? {
          /** the size in bits of the RSA key that the slot generates */
          modulusLength?: ModulusLengthOf<T>;
      }
    : { modulusLength?: never });

/**
 * The options of one more slot of a certificate store: its certificate type,
 * and where its key comes from. The certificate type says which key the
 * slot generates.
 * @experimental
 */
export type CertificateSlotOptions = {
    [T in ApplicationCertificateType]: { certificateType: T } & CertificateSlotOptionsOf<T>;
}[ApplicationCertificateType];
