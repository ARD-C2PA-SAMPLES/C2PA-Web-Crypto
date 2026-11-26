/**
 * @copyright
 * (c) 2026 netTrek GmbH & Co. KG
 *
 * Normalizes a decoded-CBOR value into the JSON-friendly shape c2pa-rs emits
 * (and that the C2paManifestHelper expects):
 * - byte strings (`Uint8Array`) → `number[]` for typed structures (c2pa-rs `HashedUri.hash`),
 *   or `"b64'…'"` for generic assertion data (`toAssertionJson`, c2pa-rs >= 0.92)
 * - `Map` (non-text-keyed CBOR maps) → plain object with stringified keys
 * - `CborTagged` → its inner value (tags carry no extra meaning for assertion data)
 * - arrays/objects → recursively normalized
 * - object properties whose value is `null`/`undefined` are dropped, matching
 *   c2pa-rs's serde `skip_serializing_if = Option::is_none` JSON output (CBOR
 *   carries explicit nulls for absent optionals; the JSON omits them). Nulls
 *   inside arrays are preserved.
 */

import { CborTagged } from '../cbor/decode'

type BytesForm = (bytes: Uint8Array) => unknown

const asArray: BytesForm = bytes => Array.from(bytes)

function base64 (bytes: Uint8Array): string {
    let bin = ''
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
    return btoa(bin)
}

// c2pa-rs renders untyped CBOR byte strings in assertion JSON as a tagged base64 string.
const asB64String: BytesForm = bytes => `b64'${base64(bytes)}'`

function normalize (value: unknown, bytes: BytesForm): unknown {
    if (value instanceof Uint8Array) {
        return bytes(value)
    }
    if (value instanceof CborTagged) {
        return normalize(value.value, bytes)
    }
    if (Array.isArray(value)) {
        return value.map(v => normalize(v, bytes))
    }
    if (value instanceof Map) {
        const obj: Record<string, unknown> = {}
        for (const [k, v] of value.entries()) {
            const nv = normalize(v, bytes)
            if (nv !== null && nv !== undefined) obj[String(k)] = nv
        }
        return obj
    }
    if (value && typeof value === 'object') {
        const obj: Record<string, unknown> = {}
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
            const nv = normalize(v, bytes)
            if (nv !== null && nv !== undefined) obj[k] = nv
        }
        return obj
    }
    return value
}

/** Typed structures (hashed URIs, signer payloads): byte strings become `number[]`. */
export function toJsonValue (value: unknown): unknown {
    return normalize(value, asArray)
}

/** Generic assertion data as c2pa-rs >= 0.92 reports it: byte strings become `"b64'…'"`. */
export function toAssertionJson (value: unknown): unknown {
    return normalize(value, asB64String)
}
