---
name: pilot-bola-object-authorization
description: Object-level authorization probe for API object references (BOLA / IDOR). Harness knowledge-pilot skill; loadable only after an independent review.
license: CC-BY-SA-4.0
---

# Object-level authorization probe for API object references (BOLA / IDOR)

> Publication state is recorded in the knowledge catalog row `omp_skills.status`.
> Review artifacts may exist before approval; loading also requires the exact recorded review and content binding.

## When to use

- An API endpoint accepts a client-controllable object identifier (ID, UUID or similar reference). The source describes testing whether object access or modification lacks proper authorization; depending on application context, it describes using two accounts and a resource created by account A. Harness policy (not a source prerequisite): use only operator-owned accounts and resources, with an established expected ownership/permission boundary. A session-level authorization check is not asserted as a source-stated prerequisite.

## Harness policy (not source claims)

Use only operator-owned accounts and objects, within the declared scope and traffic budget. Source discussion of third-party identifiers or brute force does not grant permission. Status alone never proves or rules out an effect, including HTTP 200, 401 or 403: establish the protected data/state witness and execute positive and negative controls.

## Scope

This method applies to API endpoints that accept a client-controllable object identifier (ID, UUID or similar) and return or act on the referenced object.

## Procedure

1) Review API documentation (e.g. OpenAPI specification), captured traffic, or an interception proxy (Burp Suite, ZAP) to identify endpoints that accept object identifiers of interest, such as `GET /api/users/{user_id}` or `GET /api/orders/{order_id}`. 2) Collect third-party object identifiers from the previous step and additionally generate a list of candidate object identifiers for brute-force (for example, several purchase-order IDs of an authenticated user). 3) Change the object identifier in the URL or request body, for example from `GET /api/users/123/profile` (the current user's ID) to `GET /api/users/124/profile` (another user's ID). 4) Use two different accounts: with account A create a resource that belongs exclusively to A (for example a purchase order), then with account B attempt to access the account A resource. 5) Repeat across HTTP methods: GET to read unauthorized objects, POST/PUT/PATCH to create or modify objects belonging to other users, DELETE to delete an object owned by another user. 6) For GraphQL APIs send a query with a modified object ID in the query parameters, for example `query { user(id: "124") { name, email } }`. 7) Test bulk access where an endpoint returns a list of objects, for example `GET /api/users` returning data for all users instead of only the authenticated user's data.

## Verification evidence

Source indication: manipulating an object identifier exposes data or permits actions on an object the caller is not authorized to access. The source says secured APIs generally return 401/403 and treats 200 for another user's object as an indication. Harness semantic policy (inference): status alone neither confirms nor rules out BOLA; establish the protected object/data or state witness, a permitted owner baseline and a negative control. Inspect denial responses too, since a 401/403 body may still disclose protected data.

## False-positive guards

Harness semantic policy (inference): a 401/403 response without the protected data/state effect supports denial; a 401/403 response containing protected data is not ruled out by its status. A 200 response alone is not proof: establish the expected ownership/permission boundary using owned accounts and rule out a public object, intentionally shared access or the same result in the negative control. Mixed endpoint enforcement identifies a hypothesis; each endpoint still needs its own executed proof.

## Version and filter constraints

Source revision 6664009ef074ee08f349b9da1909acc4340c0e18 of OWASP/wstg (scenario WSTG-APIT-02). The stable published channel of this project is v4.2 (released 2020-12-03); this document's scenario IDs may differ between versions, so the version element must be kept when citing them. The source states no version-specific filter or WAF constraints.

Source fragments (id [kind] lines span sha256): fr_bola_root_cause [root_cause] lines 9-11 sha256:1e5acebdb35a4591c061447794ac0369492e4f83b8183bd19370af7568d0810e; fr_bola_objective [test_objective] lines 15-15 sha256:d662a8f6cbb83883fec3447b2f7743b7cd1703bc8ab971a63ca6c6d41f7d28e0; fr_bola_discovery_endpoints [discovery] lines 21-32 sha256:553ee586804cdd855f20d4ee077da0b15ddf9db463eb75f289be1aee8ad4b18b; fr_bola_discovery_manipulate [discovery] lines 36-40 sha256:e54841ad76139a3d9908bcf47d13d71fc572c8bea0211f624da671523032256f; fr_bola_discovery_methods [discovery] lines 44-48 sha256:a26bcf1aaac3fe5b3472c51947cf8ed350b69c7add6e5cf61bb93d7ec21c1150; fr_bola_discovery_graphql [discovery] lines 52-54 sha256:bf19b5a798a275ebf4aea0ba9b63c2d476ee357c16a3f9022088340a3ad2d897; fr_bola_discovery_bulk [discovery] lines 58-60 sha256:d5d227f10399acdaaae269c10a883b14b27cea67c2953f89096c662224176fef; fr_bola_verification [verification_proof] lines 64-66 sha256:62f058f286a27cb3c4c0aa7829c543f60e4eb2cd8cafffe2c913e0a6e669250b; fr_bola_false_positive [false_positive] lines 65-66 sha256:8b3298493b6b65afea10acdfd0ec92bee2498fecb5b62e556f451b48626adae8; fr_bola_constraints [constraints] lines 70-73 sha256:2d62fcb3cd10098caaa96632207149da4c4626c896c171906513d0901b509468

## Provenance

- skill_id: skl_pilot_52bbba101833a73a
- skill_slug: pilot-bola-object-authorization
- supporting_extraction_ids: ext_pilot_bola_0001
- corpus_manifest_sha256: bc8636406af1d3624686e0cf6cbac811017b4a82211ae3e0ea044a89e9af8d70
- publication_state_source: omp_skills.status (draft until an independent review publishes it)
- extraction ext_pilot_bola_0001: CWE-639 (Authorization Bypass Through User-Controlled Key) is not named in the source document; it is the closest standard classification for the described weakness and is recorded as an analyst mapping, not a source statement.
- extraction_spec_sha256: c5fbaa1c49c17380419cd1d80f51623f092a5f8d6f2aab1183eb670d2ee41273
- source: [OWASP Web Security Testing Guide (WSTG)](https://github.com/OWASP/wstg/blob/6664009ef074ee08f349b9da1909acc4340c0e18/document/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization.md), revision 6664009ef074ee08f349b9da1909acc4340c0e18; attribution: OWASP Foundation.
- license: [CC-BY-SA-4.0](https://creativecommons.org/licenses/by-sa/4.0/); [upstream license](https://github.com/OWASP/wstg/blob/6664009ef074ee08f349b9da1909acc4340c0e18/LICENSE).
- changes: manually curated and condensed into a reusable method; analyst mappings and inferred procedure ordering are labelled; harness policy is an added operational constraint.
