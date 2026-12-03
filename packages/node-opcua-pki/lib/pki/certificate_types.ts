// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-pki — the certificate types of an OPC UA application
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2014-2026 - Etienne Rossignon - etienne.rossignon (at) gadz.org
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
// This project is licensed under the terms of the MIT license.
// ---------------------------------------------------------------------------------------------------------------------

import type { IEcKeyOperations, IKeyOperations } from "node-opcua-crypto";
import type { PrivateKeyAlgorithm, PrivateKeyDescription } from "../toolbox/key_algorithm.js";

/**
 * The certificate types that an OPC UA application can have, by the name
 * that OPC 10000-12 gives them, less the ending `ApplicationCertificateType`.
 *
 * This table is the one place that says what a certificate type is: the
 * family of its key, its curve or its key sizes, and the folder of its slot
 * in a certificate store. The types and the checks below are derived from
 * it, so a new certificate type is one new line here.
 *
 * - `RsaMin`: an RSA key of 1024 or 2048 bits (OPC 10000-12, 7.8.4.8)
 * - `RsaSha256`: an RSA key of 2048, 3072 or 4096 bits (7.8.4.9)
 * - the `Ecc` types: a key on the curve of their name (7.8.4.11 and after)
 *
 * @experimental
 */
export const applicationCertificateTypes = {
    RsaMin: { keyType: "rsa", folder: "rsa-min", modulusLengths: [1024, 2048], defaultModulusLength: 2048 },
    RsaSha256: { keyType: "rsa", folder: "rsa-sha256", modulusLengths: [2048, 3072, 4096], defaultModulusLength: 2048 },
    EccNistP256: { keyType: "ec", folder: "ecc-nistP256", namedCurve: "prime256v1" },
    EccNistP384: { keyType: "ec", folder: "ecc-nistP384", namedCurve: "secp384r1" },
    EccBrainpoolP256r1: { keyType: "ec", folder: "ecc-brainpoolP256r1", namedCurve: "brainpoolP256r1" },
    EccBrainpoolP384r1: { keyType: "ec", folder: "ecc-brainpoolP384r1", namedCurve: "brainpoolP384r1" }
} as const satisfies Record<
    string,
    | {
          keyType: "rsa";
          folder: string;
          modulusLengths: readonly (1024 | 2048 | 3072 | 4096)[];
          defaultModulusLength: 1024 | 2048 | 3072 | 4096;
      }
    | { keyType: "ec"; folder: string; namedCurve: "prime256v1" | "secp384r1" | "brainpoolP256r1" | "brainpoolP384r1" }
>;

/** One of the certificate types of {@link applicationCertificateTypes}. @experimental */
export type ApplicationCertificateType = keyof typeof applicationCertificateTypes;

/** The family of the key of a certificate type: `"rsa"` or `"ec"`. @experimental */
export type KeyTypeOf<T extends ApplicationCertificateType> = (typeof applicationCertificateTypes)[T]["keyType"];

/** The certificate types whose key is an RSA key. @experimental */
export type RsaApplicationCertificateType = {
    [T in ApplicationCertificateType]: KeyTypeOf<T> extends "rsa" ? T : never;
}[ApplicationCertificateType];

/** The certificate types whose key is on an elliptic curve. @experimental */
export type EccApplicationCertificateType = Exclude<ApplicationCertificateType, RsaApplicationCertificateType>;

/**
 * The key operations of a certificate type: the operations of an RSA key,
 * which can decrypt, or the operations of a key on a curve, which cannot.
 * @experimental
 */
export type KeyOperationsOf<T extends ApplicationCertificateType> = KeyTypeOf<T> extends "ec" ? IEcKeyOperations : IKeyOperations;

/**
 * The opaque key operations a certificate store takes: those of an RSA key
 * or of a key on an elliptic curve. node-opcua-crypto's `AnyKeyOperations`
 * also has EdDSA keys, which a store does not have yet.
 */
export type StoreKeyOperations = IKeyOperations | IEcKeyOperations;

/** The key sizes, in bits, that an RSA certificate type takes. @experimental */
export type ModulusLengthOf<T extends RsaApplicationCertificateType> =
    (typeof applicationCertificateTypes)[T]["modulusLengths"][number];

/**
 * True when `value` is a certificate type. A caller in TypeScript does not
 * need it: the compiler refuses another value. It is for a value that comes
 * from JavaScript, or from a configuration file.
 * @experimental
 */
export function isApplicationCertificateType(value: unknown): value is ApplicationCertificateType {
    return typeof value === "string" && Object.prototype.hasOwnProperty.call(applicationCertificateTypes, value);
}

/** The certificate types, in the order of {@link applicationCertificateTypes}. @experimental */
export function listApplicationCertificateTypes(): ApplicationCertificateType[] {
    return Object.keys(applicationCertificateTypes) as ApplicationCertificateType[];
}

/** The family of the key of a certificate type. @experimental */
export function keyTypeOfCertificateType<T extends ApplicationCertificateType>(certificateType: T): KeyTypeOf<T> {
    return applicationCertificateTypes[certificateType].keyType;
}

/**
 * The key that a slot of `certificateType` generates. `modulusLength` is for
 * an RSA type only, and is one of the sizes of that type.
 * @internal
 */
export function keyAlgorithmOfCertificateType(
    certificateType: ApplicationCertificateType,
    modulusLength?: number
): PrivateKeyAlgorithm {
    const info = applicationCertificateTypes[certificateType];
    if (info.keyType === "ec") {
        if (modulusLength !== undefined) {
            throw new Error(
                `the certificate type ${certificateType} has a key on the curve ${info.namedCurve}: it takes no 'modulusLength'. Remove 'modulusLength', or use an RSA certificate type`
            );
        }
        return { type: "ec", namedCurve: info.namedCurve };
    }
    const wanted = modulusLength ?? info.defaultModulusLength;
    const allowed: readonly number[] = info.modulusLengths;
    if (!allowed.includes(wanted)) {
        throw new Error(
            `the certificate type ${certificateType} takes an RSA key of ${allowed.join(", ")} bits, and 'modulusLength' is ${wanted}: use one of these sizes, or another certificate type`
        );
    }
    return { type: "rsa", modulusLength: wanted as 1024 | 2048 | 3072 | 4096 };
}

/** True when a key, as read from the key itself, is a key of `certificateType`. @internal */
export function keyFitsCertificateType(certificateType: ApplicationCertificateType, key: PrivateKeyDescription): boolean {
    const info = applicationCertificateTypes[certificateType];
    if (info.keyType === "ec") {
        return key.type === "ec" && key.namedCurve === info.namedCurve;
    }
    const allowed: readonly number[] = info.modulusLengths;
    return key.type === "rsa" && allowed.includes(key.modulusLength);
}

/**
 * The certificate type of a key that exists, or undefined when no
 * certificate type of OPC UA takes that key (a curve of 521 bits, for
 * example). An RSA key of 2048 bits fits two types: it is taken as
 * `RsaSha256`, the type of the policies of today.
 * @internal
 */
export function certificateTypeOfKey(key: PrivateKeyDescription): ApplicationCertificateType | undefined {
    if (key.type === "rsa") {
        return keyFitsCertificateType("RsaSha256", key)
            ? "RsaSha256"
            : keyFitsCertificateType("RsaMin", key)
              ? "RsaMin"
              : undefined;
    }
    return listApplicationCertificateTypes().find(
        (certificateType) => keyTypeOfCertificateType(certificateType) === "ec" && keyFitsCertificateType(certificateType, key)
    );
}
