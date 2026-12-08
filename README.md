# gatehouse-effect

A flexible authorization library for [Effect-TS](https://effect.website) that combines role-based (RBAC), attribute-based (ABAC), and relationship-based (ReBAC) access control policies.

Based on the [Gatehouse authorization library for Rust](https://github.com/thepartly/gatehouse/) — credits for the original API design, Rust implementation, and usage instructions go to [Hardbyte](https://hardbyte.nz/) and [Partly](https://partly.com/). The TypeScript implementation was originally created by [gr4vityWall](https://github.com/9Morello) as [gatehouse-ts](https://github.com/9Morello/gatehouse-ts). This project is an Effect-TS port of that work.

## Features

- **Multi-paradigm Authorization**: Support for RBAC, ABAC, and ReBAC patterns
- **Policy Composition**: Combine policies with logical operators (`AND`, `OR`, `NOT`)
- **Effect-native**: All evaluations return `Effect.Effect`, integrating naturally with Effect pipelines
- **Detailed Evaluation Tracing**: Complete decision trace for debugging and auditing
- **Type Safety**: Schema-driven types for subjects, resources, actions, and contexts

## Quick Start

### Install

```bash
bun add gatehouse-effect effect
```

### Define your domain

```typescript
import { Effect, Schema } from "effect";
import { policyFactory, checkPermissions, isGranted, getDisplayTrace } from "gatehouse-effect";

const User = Schema.Struct({
  id: Schema.String,
  roles: Schema.Array(Schema.String),
  department: Schema.String,
});

const Document = Schema.Struct({
  id: Schema.String,
  ownerId: Schema.String,
  isPublic: Schema.Boolean,
});

const Action = Schema.Literal("read", "write", "delete");

const RequestContext = Schema.Struct({
  ipAddress: Schema.String,
  timestamp: Schema.DateFromSelf,
});

// Create a typed policy factory — all types are inferred from schemas
const define = policyFactory({
  subject: User,
  resource: Document,
  action: Action,
  context: RequestContext,
});
```

### Build an RBAC policy

```typescript
const rbacPolicy = define.rbac("Standard RBAC", {
  roles: {
    read: ["viewer", "editor", "admin"],
    write: ["editor", "admin"],
    delete: ["admin"],
  },
  userRoles: (subject) => subject.roles,
});
```

### Evaluate access

```typescript
const editorUser = { id: "user-1", roles: ["editor"], department: "Marketing" };
const doc = { id: "doc-1", ownerId: "user-1", isPublic: false };
const ctx = { ipAddress: "192.168.1.100", timestamp: new Date() };

const evaluate = checkPermissions([rbacPolicy]);

const result = await Effect.runPromise(
  evaluate({
    subject: editorUser,
    resource: doc,
    action: "write",
    context: ctx,
  }),
);

// If we get here, access was granted (AccessDenied would be in the error channel)
console.log(getDisplayTrace(result)); // detailed evaluation trace
```

### Compose policies

```typescript
import { anyPolicy, everyPolicy, invertPolicy, combinePolicy } from "gatehouse-effect";

// Any sub-policy grants access (OR)
const canAccess = anyPolicy([rbacPolicy, abacPolicy]);
// canAccess.name → "RbacPolicy | AbacPolicy"

// All sub-policies must grant access (AND)
const strictAccess = everyPolicy([rbacPolicy, abacPolicy]);
// strictAccess.name → "RbacPolicy & AbacPolicy"

// Invert a single policy
const notGuest = invertPolicy(guestPolicy);
// notGuest.name → "!GuestPolicy"

// Compose with and/or/not in a single expression
const policy = combinePolicy(({ and, or, not }) =>
  and(rbacPolicy, or(abacPolicy, not(guestPolicy))),
);
// policy.name → "RbacPolicy & (AbacPolicy | !GuestPolicy)"
```

## Policies that use services / sharing policies between client and server

A condition can `yield*` an Effect service instead of taking every fact as an argument. The services a policy needs show up in its type, `Policy<Subject, Resource, Action, Context, R>`, and in the Effect that `checkPermissions` returns. Combinators carry the union of their children's services, so you provide them once, where you run the check.

That lets one policy module run in two places. The server provides a Layer backed by the database; the browser provides one backed by data the page already loaded. Both get the same decision from the same code.

```typescript
// policies.ts — shared by server and client
import { Context, Effect } from "effect";
import { checkPermissions } from "gatehouse-effect";

export class Relationships extends Context.Service<
  Relationships,
  {
    readonly has: (args: {
      subjectId: string;
      resourceId: string;
      relationship: string;
    }) => Effect.Effect<boolean>;
  }
>()("app/Relationships") {}

export const ownerPolicy = define.rebac("Owner", {
  relationship: "owner",
  resolver: ({ subject, resource }) =>
    Effect.gen(function* () {
      const relationships = yield* Relationships;
      return yield* relationships.has({
        subjectId: subject.id,
        resourceId: resource.id,
        relationship: "owner",
      });
    }),
});
// ownerPolicy: Policy<User, Document, Action, RequestContext, Relationships>

export const canEdit = checkPermissions([ownerPolicy, rbacPolicy]);
// canEdit(args): Effect<AccessGranted, AccessDenied | NoPoliciesError, Relationships>
```

```typescript
// server.ts
const RelationshipsLive = Layer.effect(
  Relationships,
  Effect.gen(function* () {
    const db = yield* Database;
    return Relationships.of({
      has: ({ subjectId, resourceId, relationship }) =>
        db.relationshipExists(subjectId, resourceId, relationship),
    });
  }),
);

canEdit(args).pipe(Effect.provide(RelationshipsLive));
```

```typescript
// client.ts
const RelationshipsPreloaded = (rows: ReadonlyArray<string>) =>
  Layer.succeed(Relationships)({
    has: ({ subjectId, resourceId, relationship }) =>
      Effect.succeed(rows.includes(`${subjectId}:${relationship}:${resourceId}`)),
  });

canEdit(args).pipe(Effect.provide(RelationshipsPreloaded(window.__RELATIONSHIPS__)));
```

Forgetting to provide a service is a type error, the same as for any other Effect. Policies that use no services have `R = never`, exactly as before, and `Effectful<T, R = never>` still accepts plain values.

`PolicyServices<P>` gives the services a policy (or a union of policies) needs. `define.combine` infers the services of the policy it builds; `combinePolicy` cannot infer its type arguments from the callback, so pass the services as the fifth argument: `combinePolicy<User, Document, Action, RequestContext, Relationships>(...)`.

Conditions cannot fail: a service method used in a condition returns `Effect<boolean>` with no error type. Handle lookup failures inside the service (for example, deny when the lookup fails) so the only failure `checkPermissions` reports is `AccessDenied` or `NoPoliciesError`.

For more examples covering ABAC, ReBAC, and advanced composition, see [usage_examples.md](usage_examples.md).
