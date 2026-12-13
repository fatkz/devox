---
name: pilot-bfla-function-authorization
description: Function-level authorization probe for privileged API operations (BFLA). Harness knowledge-pilot skill; loadable only after an independent review.
license: CC-BY-SA-4.0
---

# Function-level authorization probe for privileged API operations (BFLA)

> Publication state is recorded in the knowledge catalog row `omp_skills.status`.
> Review artifacts may exist before approval; loading also requires the exact recorded review and content binding.

## When to use

- The API exposes functionality-level endpoints that differ by role, at least one of which is reserved for a higher-privilege role, and the role-based restriction is missing or inconsistently applied. Testing requires access as a lower-privilege principal (for example a guest or a regular user) and knowledge of which endpoints belong to which role.

## Harness policy (not source claims)

Use only operator-owned accounts and objects, within the declared scope and traffic budget. Source discussion of third-party identifiers or brute force does not grant permission. Status alone never proves or rules out an effect, including HTTP 200, 401 or 403: establish the protected data/state witness and execute positive and negative controls.

## Scope

This method applies when an API exposes operations that belong to distinct roles and the role restriction may be missing or inconsistently applied.

## Procedure

1) Review API documentation (for example the OpenAPI specification), captured traffic, or an interception proxy (Burp Suite, ZAP) to identify function-level endpoints, for example administrative functions (`/api/admin/deleteUser`, `/api/admin/getAllUsers`), role-based operations (`/api/admin/promoteUser`, `/api/user/createOrder`) and critical user functions (`/api/user/withdrawFunds`). Focus on functionality differences between roles (regular user, admin, partner, guest) and on endpoints offering more sensitive capabilities. 2) Log in as a lower-privilege user and send requests to endpoints reserved for higher-privilege roles, for example a regular user sending `POST /api/admin/deleteUser` with `Authorization: Bearer <regular_user_token>` and body `{ "userId": "12345" }`. 3) Test each identified resource with alternative HTTP methods, issuing requests using methods other than those documented (such as `PUT`, `DELETE` or `PATCH`) against endpoints that normally accept only `GET` or `POST`, and record any difference in response behaviour or authorization outcome: GET to read high-privilege-only information, POST/PUT/PATCH to create or modify sensitive resources such as role changes, DELETE to delete sensitive resources. 4) For GraphQL APIs, modify the query to invoke functions restricted to higher-privilege roles, for example `mutation { deleteUser(id: "12345") { success } }`.

## Verification evidence

Source indication: a lower-privilege caller executes a function or action reserved for another role. The source describes 401/403 as the generally expected secured response and 200 as an indication. Harness semantic policy (inference): status alone neither confirms nor rules out BFLA; establish the actual protected operation, data or state witness, an authorized-role baseline and negative controls. Inspect a denial response body for protected data and observe state when required by the operator recipe.

## False-positive guards

Harness semantic policy (inference): 401/403 supports denial only when no protected data/state effect is observed; a denial body can still disclose protected information. A 200 response alone is not proof. Establish the role restriction from permissions and the endpoint inventory rather than URL shape, and rule out public or intentionally permitted operations using positive and negative controls. Inconsistent enforcement does not prove any single endpoint is exploitable.

## Version and filter constraints

Source revision 6664009ef074ee08f349b9da1909acc4340c0e18 of OWASP/wstg (scenario WSTG-APIT-04). The stable published channel of this project is v4.2 (released 2020-12-03); scenario identifiers may change between versions, so the version element must be kept when citing them. The source states no version-specific filter or WAF constraints.

Source fragments (id [kind] lines span sha256): fr_bfla_root_cause [root_cause] lines 9-13 sha256:a5728630b2f5292daade8a2d75dd9904cce5a5651aa0a17d1405e90e1023fae3; fr_bfla_objective [test_objective] lines 17-17 sha256:1c03012fb0666c5f690f534527c341f6f5d9293981cd46be32fafbeb24210ab3; fr_bfla_discovery_endpoints [discovery] lines 23-29 sha256:bf56b02d647e4768bea8bc2862196a839283889e581d316b1f9d8c2ec53c9bc8; fr_bfla_discovery_manipulate [discovery] lines 33-44 sha256:1e45f81b9e581d09a2378306baf59c57fcfbb5ba7d972d5d11161fa9c7d29273; fr_bfla_discovery_methods [discovery] lines 48-55 sha256:5a473c0292a28a247d3e3eedd9461d0912403a1d2c4995c49f355aebb14b36fb; fr_bfla_discovery_graphql [discovery] lines 59-61 sha256:23d58a155b2a5dee163aedc498fac117abfcd030de37caee81eb3f7ebf3ef1c0; fr_bfla_verification [verification_proof] lines 65-67 sha256:2498bc394f620f1ce4977000d8d1974b7c9b24e3156ba4e62df9f8fc1b29617f; fr_bfla_false_positive [false_positive] lines 66-67 sha256:3a7211d2192e12076feda5dba5266c631920a0ed9626d03754139b1416d24564; fr_bfla_constraints [constraints] lines 73-75 sha256:09fbe9b91736c9770246548651329d5adf89b3e94cb6394a4457e7624a931108

## Provenance

- skill_id: skl_pilot_e0a4e31652ecf262
- skill_slug: pilot-bfla-function-authorization
- supporting_extraction_ids: ext_pilot_bfla_0001
- corpus_manifest_sha256: bc8636406af1d3624686e0cf6cbac811017b4a82211ae3e0ea044a89e9af8d70
- publication_state_source: omp_skills.status (draft until an independent review publishes it)
- extraction ext_pilot_bfla_0001: CWE-862 (Missing Authorization) is not named in the source document; it is the closest standard classification for the described weakness and is recorded as an analyst mapping, not a source statement.
- extraction_spec_sha256: abbcb85d657cc6120ea44251906a69027915e10dc0eab145132886be4529a744
- source: [OWASP Web Security Testing Guide (WSTG)](https://github.com/OWASP/wstg/blob/6664009ef074ee08f349b9da1909acc4340c0e18/document/4-Web_Application_Security_Testing/12-API_Testing/04-API_Broken_Function_Level_Authorization.md), revision 6664009ef074ee08f349b9da1909acc4340c0e18; attribution: OWASP Foundation.
- license: [CC-BY-SA-4.0](https://creativecommons.org/licenses/by-sa/4.0/); [upstream license](https://github.com/OWASP/wstg/blob/6664009ef074ee08f349b9da1909acc4340c0e18/LICENSE).
- changes: manually curated and condensed into a reusable method; analyst mappings and inferred procedure ordering are labelled; harness policy is an added operational constraint.
