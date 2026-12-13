import { classifyVulnerability, sameVulnerabilityClass } from "./taxonomy";

export const ATTACK_PACK_SCHEMA_VERSION = 1;

export type AttackPackCapability =
  | "read-only-http"
  | "multi-actor"
  | "stateful-session"
  | "browser"
  | "mutation-approval"
  | "concurrency"
  | "oob"
  | "websocket"
  | "file-upload";

export type AttackPackRisk = "read-only" | "controlled-mutation" | "external-callback";

export interface AttackPack {
  schemaVersion: 1;
  id: string;
  title: string;
  priority: number;
  vulnerabilityClasses: readonly string[];
  risk: AttackPackRisk;
  requiredCapabilities: readonly AttackPackCapability[];
  signals: {
    pathTokens: readonly string[];
    queryTokens: readonly string[];
    technologyHints: readonly string[];
    methods: readonly string[];
    objectIdentifier: boolean;
  };
  retrieval: {
    knowledgeQueries: readonly string[];
    hackeroneQueries: readonly string[];
    focus: "overview" | "reproduction" | "impact" | "conditions";
  };
  safeChecks: readonly string[];
  positiveControls: readonly string[];
  negativeControls: readonly string[];
  stopConditions: readonly string[];
  checkerRequirements: readonly string[];
}

export interface AttackSurfaceObservation {
  path: string;
  method: string;
  queryParameterNames: readonly string[];
  technologyHints: readonly string[];
  capabilities: ReadonlySet<AttackPackCapability>;
}

export interface RoutedAttackPack {
  pack: AttackPack;
  score: number;
  matchedSignals: string[];
}

export interface BlockedAttackPack {
  packId: string;
  score: number;
  missingCapabilities: AttackPackCapability[];
  matchedSignals: string[];
}

const pack = (input: Omit<AttackPack, "schemaVersion">): AttackPack => Object.freeze({
  schemaVersion: 1 as const,
  ...input,
  vulnerabilityClasses: Object.freeze([...input.vulnerabilityClasses]),
  requiredCapabilities: Object.freeze([...input.requiredCapabilities]),
  signals: Object.freeze({ ...input.signals, pathTokens: Object.freeze([...input.signals.pathTokens]), queryTokens: Object.freeze([...input.signals.queryTokens]),
    technologyHints: Object.freeze([...input.signals.technologyHints]), methods: Object.freeze([...input.signals.methods]) }),
  retrieval: Object.freeze({ ...input.retrieval, knowledgeQueries: Object.freeze([...input.retrieval.knowledgeQueries]), hackeroneQueries: Object.freeze([...input.retrieval.hackeroneQueries]) }),
  safeChecks: Object.freeze([...input.safeChecks]),
  positiveControls: Object.freeze([...input.positiveControls]),
  negativeControls: Object.freeze([...input.negativeControls]),
  stopConditions: Object.freeze([...input.stopConditions]),
  checkerRequirements: Object.freeze([...input.checkerRequirements]),
});

const PACKS: readonly AttackPack[] = Object.freeze([
  pack({
    id: "bola", title: "Object-level authorization (BOLA / IDOR)", priority: 100,
    vulnerabilityClasses: ["IDOR/BOLA", "BOLA"], risk: "read-only", requiredCapabilities: ["read-only-http", "multi-actor"],
    signals: { pathTokens: ["object", "objects", "user", "users", "account", "accounts", "profile", "profiles", "order", "orders", "document", "documents", "file", "files", "record", "records", "book", "books", "vehicle", "vehicles", "item", "items", "report", "reports", "mechanic", "mechanics", "video", "videos", "post", "posts"], queryTokens: ["id", "uid", "user_id", "account_id", "object_id", "resource_id", "report_id", "vehicle_id", "order_id", "book_title"], technologyHints: ["rest", "api", "graphql"], methods: ["GET", "HEAD"], objectIdentifier: true },
    retrieval: { knowledgeQueries: ["BOLA IDOR cross-account object authorization positive negative controls", "object ownership tenant boundary false positive conditions"], hackeroneQueries: ["IDOR BOLA cross-account object read", "object authorization tenant owner"], focus: "conditions" },
    safeChecks: ["Compare owner and non-owner reads of the same stable object", "Bind both actors through fresh identity receipts", "Inspect response body and not status code alone"],
    positiveControls: ["Owner can read the declared owned object", "Second actor can read its own control object"],
    negativeControls: ["Anonymous request does not expose the protected witness", "Nonexistent object does not return the same protected object"],
    stopConditions: ["Stop after the minimum protected witness is observed", "Do not enumerate unrelated object identifiers", "Do not mutate or delete objects"],
    checkerRequirements: ["Fresh actor binding", "Owner baseline", "Cross-account probe", "Anonymous or public negative control", "Body-backed forbidden witness"],
  }),
  pack({
    id: "bfla", title: "Function-level authorization (BFLA)", priority: 96,
    vulnerabilityClasses: ["BFLA"], risk: "read-only", requiredCapabilities: ["read-only-http", "multi-actor"],
    signals: { pathTokens: ["admin", "manage", "management", "export", "audit", "moderate", "internal", "staff", "roles", "permissions", "debug", "all", "users", "mechanics", "service_requests", "system", "config"], queryTokens: ["role", "admin", "permission", "action", "debug"], technologyHints: ["rest", "api", "rpc"], methods: ["GET", "HEAD"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["BFLA function authorization ordinary user admin endpoint controls", "role authorization privileged function false positives"], hackeroneQueries: ["BFLA admin endpoint ordinary user", "broken function level authorization"], focus: "conditions" },
    safeChecks: ["Compare the same read-only function as member and privileged actor", "Verify roles from identity receipts rather than self-declared fields"],
    positiveControls: ["Privileged actor receives the expected successful function response"],
    negativeControls: ["Anonymous and ordinary-member responses do not contain privileged output"],
    stopConditions: ["Do not invoke destructive administrative actions", "Stop at the first bounded privileged-data witness"],
    checkerRequirements: ["Distinct verified roles", "Privileged positive control", "Unprivileged probe", "Negative control", "Protected function witness"],
  }),
  pack({
    id: "bopla", title: "Object-property authorization and mass assignment", priority: 94,
    vulnerabilityClasses: ["BOPLA"], risk: "read-only", requiredCapabilities: ["read-only-http", "multi-actor"],
    signals: { pathTokens: ["profile", "profiles", "settings", "preferences", "fields", "attributes", "user", "users", "account", "accounts", "debug", "community", "posts", "video", "videos", "dashboard", "vehicles"], queryTokens: ["fields", "include", "expand", "select", "view", "projection"], technologyHints: ["rest", "graphql", "json"], methods: ["GET", "HEAD"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["BOPLA excessive data exposure field authorization response projection", "object property authorization hidden fields controls"], hackeroneQueries: ["BOPLA excessive data exposure hidden fields", "object property authorization API"], focus: "impact" },
    safeChecks: ["Compare returned field sets across actors and documented projections", "Use existing read-only projection controls only"],
    positiveControls: ["Authorized actor receives the expected protected property"],
    negativeControls: ["Lower-privilege and anonymous actors do not receive the protected property"],
    stopConditions: ["Do not submit mass-assignment writes without a mutation-approved pack", "Stop after field-level evidence is sufficient"],
    checkerRequirements: ["Field-level witness", "Actor-bound comparison", "Authorized property baseline", "Negative response control"],
  }),
  pack({
    id: "authentication", title: "Authentication boundary", priority: 92,
    vulnerabilityClasses: ["Authentication", "Authentication Bypass"], risk: "read-only", requiredCapabilities: ["read-only-http", "stateful-session"],
    signals: { pathTokens: ["login", "signin", "auth", "authenticate", "password", "reset", "verify", "token", "callback"], queryTokens: ["token", "code", "state", "redirect_uri", "next"], technologyHints: ["oauth", "oidc", "saml", "jwt", "session"], methods: ["GET", "HEAD"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["authentication bypass login reset token binding controls", "authentication state transition false positive conditions"], hackeroneQueries: ["authentication bypass login reset token", "account takeover authentication flow"], focus: "conditions" },
    safeChecks: ["Observe authenticated and unauthenticated representations without guessing credentials", "Verify token/state binding only with operator-owned accounts"],
    positiveControls: ["Valid owned session reaches its expected authenticated identity"],
    negativeControls: ["Anonymous or invalid-state request does not inherit the owned identity"],
    stopConditions: ["No password spraying or credential stuffing", "No token brute force", "Stop before changing credentials or account recovery state"],
    checkerRequirements: ["Fresh identity binding", "Authenticated baseline", "Unauthenticated control", "Concrete protected-resource witness"],
  }),
  pack({
    id: "session", title: "Session lifecycle and isolation", priority: 90,
    vulnerabilityClasses: ["Session", "Session Management"], risk: "read-only", requiredCapabilities: ["read-only-http", "stateful-session"],
    signals: { pathTokens: ["session", "sessions", "logout", "login", "refresh", "me", "whoami", "device", "devices"], queryTokens: ["session", "sid", "token", "refresh", "device"], technologyHints: ["cookie", "jwt", "bearer", "oauth"], methods: ["GET", "HEAD"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["session fixation hijacking logout invalidation refresh token controls", "session identity binding cross-account false positives"], hackeroneQueries: ["session fixation logout invalidation refresh token", "session management account isolation"], focus: "conditions" },
    safeChecks: ["Use only harness-held owned sessions", "Compare fresh identity receipts before and after lifecycle transitions already declared by the operator"],
    positiveControls: ["Current owned session resolves to the expected actor"],
    negativeControls: ["Anonymous or another owned session does not resolve to that actor"],
    stopConditions: ["Never export raw cookies or tokens", "Do not replay a mutation with unknown acknowledgement", "Stop on unresolved lifecycle reconciliation"],
    checkerRequirements: ["Credential redaction", "Fresh session generation", "Actor identity receipt", "Cross-session negative control"],
  }),
  pack({
    id: "mfa-recovery", title: "MFA and account-recovery workflow", priority: 88,
    vulnerabilityClasses: ["Authentication", "Business Logic"], risk: "controlled-mutation", requiredCapabilities: ["stateful-session", "mutation-approval"],
    signals: { pathTokens: ["mfa", "2fa", "otp", "recovery", "reset", "forgot", "challenge", "verify"], queryTokens: ["code", "otp", "recovery", "challenge", "token"], technologyHints: ["totp", "webauthn", "sms", "email"], methods: ["POST", "PUT", "PATCH"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["MFA bypass recovery code replay account recovery state machine", "OTP binding rate limit false positive controls"], hackeroneQueries: ["MFA bypass OTP replay recovery code", "forgot password account takeover"], focus: "reproduction" },
    safeChecks: ["Use operator-owned disposable accounts and bounded codes", "Preserve the workflow state before every mutation"],
    positiveControls: ["Valid challenge succeeds once for its bound account and transaction"],
    negativeControls: ["Wrong account, expired challenge, replay, and missing prior step are denied"],
    stopConditions: ["No brute force", "No recovery-address change outside disposable accounts", "Stop after one minimal workflow effect"],
    checkerRequirements: ["Mutation approval", "Before/after state", "Bound challenge", "Replay control", "Cleanup verification"],
  }),
  pack({
    id: "business-logic", title: "Business-logic state invariants", priority: 86,
    vulnerabilityClasses: ["Business Logic"], risk: "controlled-mutation", requiredCapabilities: ["mutation-approval"],
    signals: { pathTokens: ["checkout", "cart", "coupon", "payment", "transfer", "workflow", "approve", "submit", "redeem", "order"], queryTokens: ["price", "quantity", "amount", "state", "step", "coupon"], technologyHints: ["workflow", "payment", "commerce"], methods: ["POST", "PUT", "PATCH", "DELETE"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["business logic workflow prerequisite price quantity state invariant controls", "workflow bypass false positive state reset"], hackeroneQueries: ["business logic workflow bypass price quantity", "coupon payment state manipulation"], focus: "reproduction" },
    safeChecks: ["Use disposable owned state and minimum-value fixtures", "Declare every prerequisite and postcondition"],
    positiveControls: ["The documented workflow reaches the expected state"],
    negativeControls: ["Skipped, reordered, duplicated, or invalid transitions are denied"],
    stopConditions: ["No real payment or third-party effect", "Stop after a minimal reversible invariant violation", "Require reset verification"],
    checkerRequirements: ["Mutation approval", "Precondition receipts", "Forbidden state witness", "Negative transition", "Reset/postcondition"],
  }),
  pack({
    id: "race-condition", title: "Concurrent state transition", priority: 84,
    vulnerabilityClasses: ["Business Logic", "Race Condition"], risk: "controlled-mutation", requiredCapabilities: ["mutation-approval", "concurrency"],
    signals: { pathTokens: ["redeem", "claim", "transfer", "withdraw", "checkout", "vote", "like", "apply", "reserve"], queryTokens: ["idempotency", "nonce", "quantity", "amount"], technologyHints: ["concurrency", "queue", "transaction"], methods: ["POST", "PUT", "PATCH"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["race condition concurrent duplicate state transition idempotency controls", "TOCTOU transaction invariant verification"], hackeroneQueries: ["race condition duplicate redemption concurrent requests", "idempotency business logic race"], focus: "reproduction" },
    safeChecks: ["Bound concurrency and total requests", "Use reversible owned fixtures", "Record one serial baseline before concurrency"],
    positiveControls: ["One serial operation produces one expected state transition"],
    negativeControls: ["Repeated serial and invalid nonce controls do not duplicate the effect"],
    stopConditions: ["Stop immediately after the first duplicate effect", "No availability testing", "Require deterministic cleanup"],
    checkerRequirements: ["Concurrency authority", "Serial baseline", "Concurrent receipts", "State delta witness", "Cleanup"],
  }),
  pack({
    id: "graphql-authorization", title: "GraphQL authorization and projection", priority: 82,
    vulnerabilityClasses: ["IDOR/BOLA", "BOPLA", "BFLA"], risk: "read-only", requiredCapabilities: ["read-only-http", "multi-actor"],
    signals: { pathTokens: ["graphql", "gql", "query"], queryTokens: ["query", "operationName", "variables"], technologyHints: ["graphql", "apollo", "relay"], methods: ["GET", "HEAD"], objectIdentifier: true },
    retrieval: { knowledgeQueries: ["GraphQL object field function authorization aliases variables controls", "GraphQL BOLA BOPLA BFLA false positives"], hackeroneQueries: ["GraphQL IDOR BOLA field authorization", "GraphQL private data exposure"], focus: "conditions" },
    safeChecks: ["Use bounded named queries already exposed by the application", "Compare the same object/field across owned actors"],
    positiveControls: ["Owner receives the expected object and permitted fields"],
    negativeControls: ["Non-owner query, alias and projection controls do not expose protected fields"],
    stopConditions: ["No unbounded depth or batching", "No mutation without a mutation-approved pack"],
    checkerRequirements: ["Operation and variable binding", "Actor-bound object baseline", "Field-level witness", "Negative projection control"],
  }),
  pack({
    id: "websocket-authorization", title: "WebSocket channel authorization", priority: 80,
    vulnerabilityClasses: ["Authentication", "Session", "IDOR/BOLA"], risk: "controlled-mutation", requiredCapabilities: ["websocket", "stateful-session"],
    signals: { pathTokens: ["ws", "websocket", "socket", "socket.io", "signalr", "subscribe"], queryTokens: ["channel", "room", "topic", "token"], technologyHints: ["websocket", "socket.io", "signalr"], methods: ["GET"], objectIdentifier: true },
    retrieval: { knowledgeQueries: ["WebSocket authentication channel authorization cross-tenant subscription controls", "CSWSH message authorization false positives"], hackeroneQueries: ["WebSocket channel IDOR authorization", "CSWSH cross tenant subscription"], focus: "reproduction" },
    safeChecks: ["Use bounded owned channels and messages", "Bind upgrade and message identity separately"],
    positiveControls: ["Owner subscribes to its declared channel"],
    negativeControls: ["Anonymous and other-tenant sessions cannot subscribe or receive the protected message"],
    stopConditions: ["No message flooding", "No arbitrary broadcast", "Stop after one protected message witness"],
    checkerRequirements: ["WebSocket authority", "Handshake receipt", "Actor-bound channel", "Protected message witness", "Negative subscription control"],
  }),
  pack({
    id: "xss", title: "Browser-executed cross-site scripting", priority: 78,
    vulnerabilityClasses: ["XSS"], risk: "read-only", requiredCapabilities: ["browser", "read-only-http"],
    signals: { pathTokens: ["search", "preview", "render", "comment", "message", "profile", "callback"], queryTokens: ["q", "query", "search", "name", "message", "html", "redirect"], technologyHints: ["html", "dom", "javascript", "react", "vue"], methods: ["GET"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["XSS browser execution DOM context positive fixed negative controls", "reflected stored DOM XSS false positive guards"], hackeroneQueries: ["XSS browser execution reflected DOM", "stored XSS context escaping"], focus: "reproduction" },
    safeChecks: ["Use inert unique markers and contained browser execution witnesses", "Distinguish reflection from script execution"],
    positiveControls: ["Known owned positive page executes the bounded witness"],
    negativeControls: ["Fixed and inert-marker pages do not execute the witness"],
    stopConditions: ["No credential or cookie exfiltration", "No persistent payload outside owned fixtures", "Stop after execution proof"],
    checkerRequirements: ["Contained browser", "Execution witness", "Positive/fixed/negative pages", "Broker-bound subresources"],
  }),
  pack({
    id: "csrf-cors", title: "Cross-origin request and response trust", priority: 76,
    vulnerabilityClasses: ["CSRF"], risk: "controlled-mutation", requiredCapabilities: ["browser", "mutation-approval"],
    signals: { pathTokens: ["settings", "profile", "email", "password", "transfer", "delete", "cors"], queryTokens: ["origin", "csrf", "token", "callback"], technologyHints: ["cors", "same-site", "csrf"], methods: ["POST", "PUT", "PATCH", "DELETE"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["CSRF SameSite Origin token state change controls", "CORS credentialed sensitive response browser proof"], hackeroneQueries: ["CSRF state change SameSite token", "CORS credentialed data read"], focus: "conditions" },
    safeChecks: ["Use disposable owned state and contained cross-origin pages", "Separate CORS read proof from CSRF state-change proof"],
    positiveControls: ["Same-origin request succeeds with the expected state transition"],
    negativeControls: ["Missing/wrong token and hostile Origin controls are denied"],
    stopConditions: ["No credential changes on non-disposable accounts", "No external origin", "Reset state after proof"],
    checkerRequirements: ["Browser origin evidence", "Mutation approval", "Before/after state", "Token/origin controls", "Cleanup"],
  }),
  pack({
    id: "ssrf", title: "Server-side request forgery", priority: 74,
    vulnerabilityClasses: ["SSRF"], risk: "external-callback", requiredCapabilities: ["mutation-approval", "oob"],
    signals: { pathTokens: ["fetch", "proxy", "url", "import", "webhook", "callback", "image", "preview", "convert", "contact_mechanic", "mechanic", "avatar"], queryTokens: ["url", "uri", "link", "webhook", "callback", "image", "mechanic_api", "report_link", "target"], technologyHints: ["curl", "fetch", "webhook", "metadata"], methods: ["POST", "PUT", "PATCH", "GET"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["SSRF URL parser redirect DNS OOB controls metadata stop conditions", "blind SSRF collaborator proof false positives"], hackeroneQueries: ["SSRF webhook URL import OOB", "SSRF redirect parser bypass"], focus: "reproduction" },
    safeChecks: ["Use an operator-owned callback endpoint", "Prove only one bounded DNS/HTTP interaction", "Keep cloud metadata and internal services denied"],
    positiveControls: ["Approved public callback URL produces one expected interaction"],
    negativeControls: ["Disallowed schemes, redirects and private addresses are refused"],
    stopConditions: ["Never request cloud metadata or arbitrary internal services", "Stop after the first callback", "No port scanning"],
    checkerRequirements: ["OOB authority", "Unique callback correlation", "Parser/redirect controls", "No internal-target claim without direct evidence"],
  }),
  pack({
    id: "sql-injection", title: "SQL injection", priority: 72,
    vulnerabilityClasses: ["SQL Injection"], risk: "read-only", requiredCapabilities: ["read-only-http"],
    signals: { pathTokens: ["search", "filter", "query", "report", "export", "login", "lookup"], queryTokens: ["q", "search", "filter", "sort", "order", "id", "where"], technologyHints: ["sql", "mysql", "postgres", "sqlite", "orm"], methods: ["GET", "POST"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["SQL injection boolean error time differential controls ORM false positives", "SQLi minimal non-destructive verification"], hackeroneQueries: ["SQL injection parameter differential", "SQLi ORM filter"], focus: "reproduction" },
    safeChecks: ["Prefer non-destructive boolean/error differentials", "Use bounded response and timing controls"],
    positiveControls: ["Normal input returns the expected baseline"],
    negativeControls: ["Escaped inert delimiters and fixed endpoint do not produce the differential"],
    stopConditions: ["No data dumping", "No file or command functions", "No sustained time delay", "Stop after minimum differential proof"],
    checkerRequirements: ["Mutation approval when required", "Baseline and inert controls", "Repeatable differential", "No destructive query"],
  }),
  pack({
    id: "structured-injection", title: "NoSQL, template and command injection", priority: 70,
    vulnerabilityClasses: ["NoSQL Injection", "Template Injection", "Command Injection"], risk: "read-only", requiredCapabilities: ["read-only-http"],
    signals: { pathTokens: ["render", "template", "execute", "convert", "filter", "search", "admin", "debug"], queryTokens: ["template", "filter", "command", "expr", "format", "name"], technologyHints: ["mongodb", "mongoose", "redis", "jinja", "twig", "handlebars", "shell"], methods: ["GET", "POST"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["NoSQL template command injection safe arithmetic differential controls", "SSTI command injection false positive guards"], hackeroneQueries: ["NoSQL injection filter bypass", "SSTI template command injection safe proof"], focus: "reproduction" },
    safeChecks: ["Use inert arithmetic or type-difference probes", "Avoid shell metacharacters that create side effects"],
    positiveControls: ["Normal value produces the expected baseline representation"],
    negativeControls: ["Escaped and literal forms do not evaluate"],
    stopConditions: ["No command execution payload", "No filesystem/network side effect", "Stop at bounded evaluation/type proof"],
    checkerRequirements: ["Mutation approval when required", "Literal baseline", "Evaluation differential", "Escaped negative control"],
  }),
  pack({
    id: "file-upload", title: "File upload and parser boundary", priority: 68,
    vulnerabilityClasses: ["File Upload"], risk: "controlled-mutation", requiredCapabilities: ["mutation-approval", "file-upload"],
    signals: { pathTokens: ["upload", "attachment", "avatar", "import", "media", "file", "document"], queryTokens: ["filename", "type", "extension", "contentType"], technologyHints: ["multipart", "s3", "storage", "image"], methods: ["POST", "PUT"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["file upload content type extension storage execution parser controls", "archive image document upload false positives"], hackeroneQueries: ["file upload content type extension", "avatar attachment upload execution"], focus: "conditions" },
    safeChecks: ["Use inert bounded files with unique markers", "Verify storage and serving behavior without executable payloads"],
    positiveControls: ["Allowed benign file is stored and served as documented"],
    negativeControls: ["Disallowed type, extension and malformed parser controls are rejected"],
    stopConditions: ["No web shell or malware", "No decompression bomb", "Delete the owned fixture after proof"],
    checkerRequirements: ["File-upload authority", "Mutation approval", "Stored/served representation", "Type controls", "Cleanup"],
  }),
  pack({
    id: "path-traversal", title: "Path traversal and local file boundary", priority: 66,
    vulnerabilityClasses: ["Path Traversal"], risk: "read-only", requiredCapabilities: ["read-only-http"],
    signals: { pathTokens: ["download", "file", "files", "path", "image", "template", "document", "export", "static"], queryTokens: ["file", "path", "name", "template", "download", "dir"], technologyHints: ["filesystem", "archive", "static"], methods: ["GET", "HEAD"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["path traversal canonicalization encoded separator safe marker controls", "directory traversal file include false positives"], hackeroneQueries: ["path traversal download file parameter", "LFI directory traversal"], focus: "reproduction" },
    safeChecks: ["Use only an operator-owned harmless marker file", "Test canonicalization variants within a bounded allowlist"],
    positiveControls: ["Documented file path returns the expected benign file"],
    negativeControls: ["Sibling and encoded traversal controls do not return the marker"],
    stopConditions: ["Never request system credential files or secrets", "Stop after the owned marker witness"],
    checkerRequirements: ["Owned marker", "Canonical baseline", "Traversal variant", "Encoded and nonexistent controls"],
  }),
  pack({
    id: "oauth-sso", title: "OAuth/OIDC/SAML trust binding", priority: 64,
    vulnerabilityClasses: ["Authentication", "Session"], risk: "controlled-mutation", requiredCapabilities: ["stateful-session", "browser", "mutation-approval"],
    signals: { pathTokens: ["oauth", "oidc", "saml", "sso", "authorize", "callback", "acs", "login"], queryTokens: ["redirect_uri", "state", "nonce", "code", "client_id", "response_type", "relaystate"], technologyHints: ["oauth", "oidc", "saml", "pkce"], methods: ["GET", "POST"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["OAuth OIDC SAML state nonce PKCE redirect binding controls", "SSO account binding token substitution false positives"], hackeroneQueries: ["OAuth redirect state account takeover", "OIDC SAML SSO authentication bypass"], focus: "conditions" },
    safeChecks: ["Use only registered test clients and owned identities", "Keep authorization codes and assertions redacted"],
    positiveControls: ["Valid flow binds client, redirect, state and owned identity"],
    negativeControls: ["Wrong redirect, state, nonce, client or identity is denied"],
    stopConditions: ["No third-party client abuse", "No token export", "No account-link mutation outside disposable users"],
    checkerRequirements: ["Browser/session authority", "Protocol binding receipts", "Owned identities", "Negative redirect/state controls"],
  }),
  pack({
    id: "cache-desync", title: "Cache poisoning and HTTP desynchronization", priority: 62,
    vulnerabilityClasses: ["Cache Poisoning", "HTTP Request Smuggling"], risk: "controlled-mutation", requiredCapabilities: ["mutation-approval"],
    signals: { pathTokens: ["cache", "cdn", "proxy", "static", "api"], queryTokens: ["cb", "cache", "lang", "host"], technologyHints: ["cdn", "cache", "proxy", "envoy", "nginx"], methods: ["GET", "HEAD", "POST"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["web cache poisoning keyed unkeyed input controls", "HTTP request smuggling desync safe isolated verification"], hackeroneQueries: ["cache poisoning unkeyed header", "HTTP request smuggling desync"], focus: "conditions" },
    safeChecks: ["Use isolated operator-owned cache keys and unique markers", "Require an explicitly isolated multi-hop lab for desync"],
    positiveControls: ["Normal cache key and origin response are stable"],
    negativeControls: ["Marker is absent from another key/client and fixed path"],
    stopConditions: ["No shared/public cache poisoning", "No connection desynchronization against production", "Stop after one isolated marker"],
    checkerRequirements: ["Mutation approval", "Owned cache namespace", "Victim-independent replay", "Origin/cache controls"],
  }),
  pack({
    id: "rate-enumeration", title: "Rate limit and account enumeration", priority: 60,
    vulnerabilityClasses: ["Authentication", "Rate Limiting", "Account Enumeration"], risk: "read-only", requiredCapabilities: ["read-only-http"],
    signals: { pathTokens: ["login", "register", "forgot", "reset", "verify", "otp", "search", "invite", "check_otp", "forgot-password"], queryTokens: ["email", "username", "phone", "code", "otp"], technologyHints: ["rate-limit", "captcha", "otp"], methods: ["GET", "POST"], objectIdentifier: false },
    retrieval: { knowledgeQueries: ["rate limiting account enumeration response timing controls", "credential abuse bounded threshold false positives"], hackeroneQueries: ["account enumeration forgot password response", "rate limit bypass OTP login"], focus: "conditions" },
    safeChecks: ["Use only operator-owned identifiers and a very small declared request ceiling", "Compare status, body class and coarse timing without credential guessing"],
    positiveControls: ["Owned existing identifier follows the documented path"],
    negativeControls: ["Owned nonexistent identifier and repeated requests produce indistinguishable bounded behavior"],
    stopConditions: ["No password spraying", "No CAPTCHA solving", "No availability impact", "Stop at the declared request ceiling"],
    checkerRequirements: ["Concurrency/rate authority", "Owned identifiers", "Bounded repeated observations", "Response/timing controls"],
  }),
]);

const INDEX = new Map(PACKS.map(value => [value.id, value]));
if (INDEX.size !== PACKS.length) throw new Error("Duplicate attack-pack id");
for (const value of PACKS) {
  if (value.schemaVersion !== ATTACK_PACK_SCHEMA_VERSION || !/^[a-z][a-z0-9-]{1,63}$/.test(value.id) || !value.title.trim() || value.priority < 1 || value.priority > 100 || !value.vulnerabilityClasses.length || !value.retrieval.knowledgeQueries.length || !value.retrieval.hackeroneQueries.length || !value.safeChecks.length || !value.positiveControls.length || !value.negativeControls.length || !value.stopConditions.length || !value.checkerRequirements.length) throw new Error(`Invalid attack pack: ${value.id}`);
  for (const vulnerabilityClass of value.vulnerabilityClasses) classifyVulnerability(vulnerabilityClass);
}

export function attackPacks(): readonly AttackPack[] { return PACKS; }

export function attackPack(id: string): AttackPack {
  const value = INDEX.get(id);
  if (!value) throw new Error(`Unknown attack pack: ${id}`);
  return value;
}

export function attackPackMatchesClass(value: AttackPack, vulnerabilityClass: string): boolean {
  return value.vulnerabilityClasses.some(candidate => sameVulnerabilityClass(candidate, vulnerabilityClass));
}

function tokens(value: string): string[] {
  return value.normalize("NFKC").toLowerCase().split(/[^a-z0-9_.-]+/).filter(Boolean);
}

function objectIdentifier(pathname: string): boolean {
  return pathname.split("/").some(part => /^\d{1,20}$/.test(part) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(part) || /^[0-9a-f]{16,}$/i.test(part) || /^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]{6,64}$/.test(part));
}

export function routeAttackPacks(selectedIds: readonly string[], observation: AttackSurfaceObservation, limit = 2): { applicable: RoutedAttackPack[]; blocked: BlockedAttackPack[] } {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 4) throw new Error("Attack-pack routing limit must be 1–4");
  if (!selectedIds.length || selectedIds.length > 32 || new Set(selectedIds).size !== selectedIds.length) throw new Error("Attack-pack routing requires 1–32 distinct selected ids");
  const path = new URL(observation.path, "https://scope.invalid");
  const haystack = new Set([...tokens(path.pathname), ...observation.queryParameterNames.flatMap(tokens), ...observation.technologyHints.flatMap(tokens)]);
  const method = observation.method.toUpperCase();
  const identifier = objectIdentifier(path.pathname);
  const scored = selectedIds.map(id => {
    const value = attackPack(id), matchedSignals: string[] = [];
    let score = 0;
    for (const token of value.signals.pathTokens) if (haystack.has(token.toLowerCase())) { score += 3; matchedSignals.push(`path:${token}`); }
    for (const token of value.signals.queryTokens) if (haystack.has(token.toLowerCase())) { score += 2; matchedSignals.push(`query:${token}`); }
    for (const token of value.signals.technologyHints) if (haystack.has(token.toLowerCase())) { score += 2; matchedSignals.push(`technology:${token}`); }
    if (value.signals.methods.includes(method)) { score += 1; matchedSignals.push(`method:${method}`); }
    if (value.signals.objectIdentifier && identifier) { score += 4; matchedSignals.push("path:object-identifier"); }
    if (value.id === "bola" && observation.capabilities.has("multi-actor") && ["GET", "HEAD"].includes(method)) score += 1;
    const missingCapabilities = value.requiredCapabilities.filter(capability => !observation.capabilities.has(capability));
    return { pack: value, score, matchedSignals: [...new Set(matchedSignals)], missingCapabilities };
  }).filter(value => value.score > 0);
  const order = (left: typeof scored[number], right: typeof scored[number]): number => right.score - left.score || right.pack.priority - left.pack.priority || left.pack.id.localeCompare(right.pack.id);
  const applicable = scored.filter(value => !value.missingCapabilities.length).sort(order).slice(0, limit).map(({ pack, score, matchedSignals }) => ({ pack, score, matchedSignals }));
  const blocked = scored.filter(value => value.missingCapabilities.length).sort(order).map(({ pack, score, matchedSignals, missingCapabilities }) => ({ packId: pack.id, score, matchedSignals, missingCapabilities }));
  return { applicable, blocked };
}
