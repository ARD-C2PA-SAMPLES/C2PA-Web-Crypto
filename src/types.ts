/**
 * @copyright
 * (c) 2026 netTrek GmbH & Co. KG
 *
 * Local, runtime-dependency-free re-declaration of the subset of the
 * `@contentauth/c2pa-types` shapes that the c2pa-hls-bridge / C2paManifestHelper
 * consume. Structurally compatible with c2pa-types so the bridge sees an
 * identical surface whether it uses this engine or the WASM one. (Type parity is
 * checked in tests against the real c2pa-types dev dependency.)
 */

/** Three-state validation result of a manifest store. */
export type ValidationState = 'Invalid' | 'Valid' | 'Trusted'

/** Digital signature algorithm names as reported by c2pa-rs. */
export type SigningAlg = 'Es256' | 'Es384' | 'Es512' | 'Ps256' | 'Ps384' | 'Ps512' | 'Ed25519'

export interface ValidationStatus {
    code: string
    url?: string | null
    explanation?: string | null
    success?: boolean | null
    [k: string]: unknown
}

export interface StatusCodes {
    success: ValidationStatus[]
    informational: ValidationStatus[]
    failure: ValidationStatus[]
}

export interface ValidationResults {
    activeManifest?: StatusCodes | null
    ingredientDeltas?: unknown[] | null
    /** C2PA specification version the validator implements (c2pa-types 0.8.0). */
    specVersion?: string | null
    trustListUri?: string | null
    timestampTrustListUri?: string | null
    [k: string]: unknown
}

export interface ResourceRef {
    format: string
    identifier: string
    alg?: string | null
    hash?: string | null
    [k: string]: unknown
}

export interface ClaimGeneratorInfo {
    name: string
    version?: string | null
    icon?: unknown
    operating_system?: string | null
    specVersion?: string | null
    [k: string]: unknown
}

export interface SignatureInfo {
    alg?: SigningAlg | null
    issuer?: string | null
    common_name?: string | null
    cert_serial_number?: string | null
    time?: string | null
    revocation_status?: boolean | null
    [k: string]: unknown
}

export interface ManifestAssertion {
    label: string
    data: unknown
    instance?: number | null
    kind?: 'Cbor' | 'Json' | 'Binary' | 'Uri' | null
    created?: boolean
    [k: string]: unknown
}

export interface Ingredient {
    title?: string | null
    format?: string | null
    instance_id?: string | null
    document_id?: string | null
    relationship?: 'parentOf' | 'componentOf' | 'inputTo'
    active_manifest?: string | null
    validation_status?: ValidationStatus[] | null
    validation_results?: ValidationResults | null
    thumbnail?: ResourceRef | null
    manifest_data?: ResourceRef | null
    label?: string | null
    description?: string | null
    digital_source_type?: string | null
    is_created?: boolean | null
    [k: string]: unknown
}

export interface Manifest {
    vendor?: string | null
    claim_generator?: string | null
    claim_generator_info?: ClaimGeneratorInfo[] | null
    title?: string | null
    format?: string | null
    instance_id?: string
    thumbnail?: ResourceRef | null
    ingredients?: Ingredient[]
    assertions?: ManifestAssertion[]
    redactions?: string[] | null
    signature_info?: SignatureInfo | null
    label?: string | null
    claim_version?: number | null
    [k: string]: unknown
}

/** A C2PA manifest store, mirroring c2pa-types `Reader`/`ManifestStore`. */
export interface ManifestStore {
    active_manifest?: string | null
    manifests?: Record<string, Manifest>
    validation_status?: ValidationStatus[] | null
    validation_results?: ValidationResults | null
    validation_state?: ValidationState | null
    [k: string]: unknown
}
