// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-pki
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2014-2026 - Etienne Rossignon - etienne.rossignon (at) gadz.org
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
//
// This  project is licensed under the terms of the MIT license.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
// documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
// rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
// permit persons to whom the Software is furnished to do so,  subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
// Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
// WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
// COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
// ---------------------------------------------------------------------------------------------------------------------

import {
    type AnyCurvePrivateKeyAlgorithm,
    type CaSigner,
    caSignerFromPrivateKey,
    getPrivateKeyType,
    type PrivateKey,
    privateKeyToCryptoKey,
    x509
} from "node-opcua-crypto";
import type { KeySize } from "./common.js";

/** The curves an elliptic curve private key can be generated on. */
const SUPPORTED_CURVES: ReadonlySet<string> = new Set([
    "prime256v1",
    "secp384r1",
    "secp521r1",
    "brainpoolP256r1",
    "brainpoolP384r1",
    "brainpoolP512r1"
]);

const RSA_KEY_SIZES: ReadonlySet<number> = new Set([1024, 2048, 3072, 4096]);

/** Asks for an RSA private key of `modulusLength` bits. */
export interface RsaPrivateKeyAlgorithm {
    type: "rsa";
    modulusLength: KeySize;
}

/**
 * Which private key a certificate store or a certificate authority
 * generates when it has none: an RSA key of a given size, or an elliptic
 * curve key on one of `prime256v1`, `secp384r1`, `secp521r1`,
 * `brainpoolP256r1`, `brainpoolP384r1` and `brainpoolP512r1`.
 */
export type PrivateKeyAlgorithm = RsaPrivateKeyAlgorithm | AnyCurvePrivateKeyAlgorithm;

/** What a private key is, read from the key itself. */
export type PrivateKeyDescription =
    | { type: "rsa"; modulusLength: number }
    | { type: "ec"; namedCurve: string }
    | { type: "other"; name: string };

/**
 * Checks a `keyAlgorithm` option and returns a copy that the caller cannot
 * change afterwards. `who` names the class in the error messages.
 */
export function checkedKeyAlgorithm(keyAlgorithm: PrivateKeyAlgorithm, who: string): PrivateKeyAlgorithm {
    if (keyAlgorithm?.type === "rsa") {
        if (!RSA_KEY_SIZES.has(keyAlgorithm.modulusLength)) {
            throw new Error(`${who}: Unsupported RSA key size: ${keyAlgorithm.modulusLength}`);
        }
        return { type: "rsa", modulusLength: keyAlgorithm.modulusLength };
    }
    if (keyAlgorithm?.type === "ec" && typeof keyAlgorithm.namedCurve === "string") {
        // refused here and not when a key is generated: a store that already
        // has a key never generates one, and would hide the mistake
        if (!SUPPORTED_CURVES.has(keyAlgorithm.namedCurve)) {
            throw new Error(`${who}: Unsupported elliptic curve: ${keyAlgorithm.namedCurve}`);
        }
        return { type: "ec", namedCurve: keyAlgorithm.namedCurve };
    }
    throw new Error(`${who}: 'keyAlgorithm' must be of the form { type: "rsa", modulusLength } or { type: "ec", namedCurve }`);
}

/**
 * The `keyAlgorithm` of two options that say the same thing in two forms:
 * the checked `keyAlgorithm` when it is given, otherwise the earlier
 * `keySize`, taken as it is - its value was never checked.
 */
export function keyAlgorithmOfOptions(
    options: { keyAlgorithm?: PrivateKeyAlgorithm; keySize?: KeySize },
    who: string
): PrivateKeyAlgorithm {
    if (options.keyAlgorithm !== undefined && options.keySize !== undefined) {
        throw new Error(
            `${who}: 'keySize' and 'keyAlgorithm' are mutually exclusive:` +
                " 'keySize' is the earlier form of 'keyAlgorithm: { type: \"rsa\", modulusLength }'"
        );
    }
    return options.keyAlgorithm !== undefined
        ? checkedKeyAlgorithm(options.keyAlgorithm, who)
        : { type: "rsa", modulusLength: options.keySize || 2048 };
}

/** A `keyAlgorithm` in the form `generatePrivateKeyFile` takes: a number of bits for RSA, the object for a curve. */
export function toKeyGenerationAlgorithm(keyAlgorithm: PrivateKeyAlgorithm): KeySize | AnyCurvePrivateKeyAlgorithm {
    return keyAlgorithm.type === "rsa" ? keyAlgorithm.modulusLength : keyAlgorithm;
}

export function describePrivateKey(privateKey: PrivateKey): PrivateKeyDescription {
    const type = getPrivateKeyType(privateKey);
    const details = (privateKey.hidden as unknown as { asymmetricKeyDetails?: { namedCurve?: string; modulusLength?: number } })
        .asymmetricKeyDetails;
    if (type === "rsa" && details?.modulusLength) {
        return { type: "rsa", modulusLength: details.modulusLength };
    }
    if (type === "ec" && details?.namedCurve) {
        return { type: "ec", namedCurve: details.namedCurve };
    }
    return { type: "other", name: String(type) };
}

// a public key read by the x509 library names the NIST curves as WebCrypto does
const OPENSSL_CURVE_NAMES: Record<string, string> = { "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1" };

/**
 * What a key is, read from its public half (SPKI DER): the way to describe
 * a key that cannot be read, such as the key of an external signer.
 */
export function describePublicKey(spki: ArrayBuffer | Uint8Array): PrivateKeyDescription {
    const algorithm = new x509.PublicKey(spki as Uint8Array<ArrayBuffer>).algorithm as {
        name: string;
        modulusLength?: number;
        namedCurve?: string;
    };
    if (algorithm.name === "ECDSA" && algorithm.namedCurve) {
        return { type: "ec", namedCurve: OPENSSL_CURVE_NAMES[algorithm.namedCurve] ?? algorithm.namedCurve };
    }
    if (algorithm.modulusLength) {
        return { type: "rsa", modulusLength: algorithm.modulusLength };
    }
    return { type: "other", name: algorithm.name };
}

/** True when the key that is there is the one a `keyAlgorithm` asks for. */
export function isTheKeyAskedFor(asked: PrivateKeyAlgorithm, actual: PrivateKeyDescription): boolean {
    return (
        (asked.type === "rsa" && actual.type === "rsa" && asked.modulusLength === actual.modulusLength) ||
        (asked.type === "ec" && actual.type === "ec" && asked.namedCurve === actual.namedCurve)
    );
}

export function keyInWords(key: PrivateKeyAlgorithm | PrivateKeyDescription): string {
    switch (key.type) {
        case "rsa":
            return `an RSA key of ${key.modulusLength} bits`;
        case "ec":
            return `an elliptic curve key on ${key.namedCurve}`;
        default:
            return `a key of type "${key.name}"`;
    }
}

/**
 * The key to hand to a primitive that makes a request, a certificate or a
 * CRL, for a private key that `node:crypto` holds.
 *
 * An RSA key becomes a WebCrypto key, as it always did. An elliptic curve
 * key goes through a signer over the key: WebCrypto does not know the
 * brainpool curves, and the signer signs with the key where it is, with
 * the hash of its curve.
 */
export async function signingKeyOf(privateKey: PrivateKey): Promise<CryptoKey | CaSigner> {
    if (getPrivateKeyType(privateKey) === "ec") {
        return caSignerFromPrivateKey(privateKey);
    }
    return await privateKeyToCryptoKey(privateKey);
}
