# business-json

An open format for publishing a business's legal identity at a domain, with a record anyone can check showing that the holder of a qualified certificate for that business controls the domain.

A business publishes its identity at `/.well-known/business.json`. A verifier signs a **binding record** that ties it to the domain. The binding needs two proofs:

- the VAT holder's signature with an EU qualified certificate (a qualified electronic seal, or a representative's personal qualified certificate on the verifier's allowlist)
- a DNS record at `_business-json.<domain>`

The file alone proves nothing. A lookalike domain can't borrow a binding, and a domain with no file is *unknown*, not suspicious.

Normative format: [SPEC.md](./SPEC.md) (CC0). JSON Schemas: [`business.schema.json`](business.schema.json), [`binding-record.schema.json`](binding-record.schema.json), [`business-verifier.schema.json`](business-verifier.schema.json).

## CLI

```sh
npx @dekimuhq/business-json validate acme.example
npx @dekimuhq/business-json validate acme.example --verifier https://verify.example
npx @dekimuhq/business-json check-file ./business.json   # shape only
```

Exit codes:

- `0` bound
- `1` not bound or invalid
- `2` usage
- `3` no business.json (unknown)
- `4` `check-file` passed the schema, which says nothing about binding

You choose which verifiers you trust. The default is `https://verify.dekimu.com` with its key (`bj-2026-11`) pinned in the CLI, not fetched.

## Library

```ts
import { validateDomain, parseBusinessJson, profileDigest, dnsRecordValue } from "@dekimuhq/business-json";

const r = await validateDomain("acme.example", { trusted: [{ origin: "https://verify.dekimu.com" }] });
if (r.status === "bound") {
  // Show attested values only: the certificate's name and the VAT — never r.doc.legalName / tradingName.
  console.log(r.record.vat, r.record.authority.organizationName, r.record.verifier);
}
```

Pass `fetchImpl`, `resolveTxt`, `resolveCname` and `now` to test without a network. Pin verifier keys with `trusted: [{ origin, keys: [...] }]`.

Node ≥ 20. Runtime dependency: `zod` 4.

## What a result means

A **bound** result means: the holder of VAT number X, whose qualified certificate names it Y, controls this domain, according to verifier V. It does not mean the business is honest, solvent or safe to pay. Don't present it as "safe", "scam-proof" or "guaranteed". It is not an EUDI wallet attestation, an electronic attestation of attributes or a qualified trust service. Any qualified status belongs to the certificate alone, not to the binding.

## License

Code Apache-2.0 ([LICENSE](LICENSE)). Specification CC0 1.0 ([LICENSE-SPEC](LICENSE-SPEC)).
