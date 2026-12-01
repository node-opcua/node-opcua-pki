// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-pki — is this certificate self-signed
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2014-2026 - Etienne Rossignon - etienne.rossignon (at) gadz.org
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
// This project is licensed under the terms of the MIT license.
// ---------------------------------------------------------------------------------------------------------------------

import type { CertificateInternals } from "node-opcua-crypto";

/**
 * True when a certificate names itself as its issuer. The store and its
 * slots use this one rule. Callers that trust the answer still verify the
 * signature.
 * @internal
 */
export function isSelfSignedInfo(info: CertificateInternals): boolean {
    const extensions = info.tbsCertificate.extensions;
    const authorityKey = extensions?.authorityKeyIdentifier?.keyIdentifier;
    if (authorityKey) {
        return extensions?.subjectKeyIdentifier === authorityKey;
    }
    // No authority keyIdentifier to match on: the extension is absent, or
    // present but empty (some SDKs emit `SEQUENCE {}` on their self-signed
    // certificates). Fall back to RFC 5280 self-issued: subject and issuer are
    // the same name. Callers still verify the signature.
    const { subject, issuer } = info.tbsCertificate;
    return JSON.stringify(subject) === JSON.stringify(issuer);
}
