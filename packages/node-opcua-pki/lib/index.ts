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

// re-exported so consumers can `instanceof`-check the fail-closed errors thrown
// by CertificateManager.initialize()/getPrivateKey(), and implement an opaque
// key-operations provider (CertificateManagerOptions.keyOperations), without
// depending on node-opcua-crypto directly
export {
    type AnyKeyOperations,
    type AsymmetricDecryptParams,
    type AsymmetricSignParams,
    type EcdsaSignParams,
    type EcKeyMetadata,
    type IEcKeyOperations,
    type IKeyOperations,
    type KeyMetadata,
    PrivateKeyPassphraseRequiredError,
    PrivateKeyUnavailableError
} from "node-opcua-crypto";
export { NativeCaBackend } from "./ca/backends/native_ca_backend.js";
export { OpenSslCaBackend } from "./ca/backends/openssl_ca_backend.js";
export {
    CertificateAuthority,
    type CertificateAuthorityOptions,
    type GenerateKeyPairAndSignOptions,
    type GenerateKeyPairAndSignPFXOptions,
    type InitializeCSRResult,
    type InstallCACertificateResult,
    type PkiBackendCapabilities,
    type SignCertificateOptions
} from "./ca/certificate_authority.js";
export type { CaBackend } from "./ca/core/ca_backend.js";
export {
    CertificateAuthorityCore,
    type CertificateAuthorityCoreOptions
} from "./ca/core/certificate_authority_core.js";
export * from "./misc/subject.js";
export * from "./pki/certificate_manager.js";
export type {
    CertificateSlot,
    CertificateSlotOf,
    CertificateSlotOptions,
    CertificateSlotOptionsOf,
    CertificateSlotStatus
} from "./pki/certificate_slot_types.js";
export {
    type ApplicationCertificateType,
    applicationCertificateTypes,
    type EccApplicationCertificateType,
    isApplicationCertificateType,
    type KeyOperationsOf,
    type KeyTypeOf,
    keyTypeOfCertificateType,
    listApplicationCertificateTypes,
    type ModulusLengthOf,
    type RsaApplicationCertificateType,
    type StoreKeyOperations
} from "./pki/certificate_types.js";
export * from "./pki/toolbox_pfx.js";
export * from "./toolbox/common.js";
export { install_prerequisite } from "./toolbox/with_openssl/install_prerequisite.js";
