import { describe, expect, expectTypeOf, it } from "@effect/vitest";
import { Context, Effect, Layer, Schema } from "effect";
import {
  type AccessDenied,
  type AccessGranted,
  anyPolicy,
  checkPermissions,
  combinePolicy,
  everyPolicy,
  invertPolicy,
  isGranted,
  type NoPoliciesError,
  type Policy,
  policyFactory,
  type PolicyServices,
} from "../src/gatehouse.js";

// ---- Shared domain (would live in a module imported by server and client) ----

const SubjectSchema = Schema.Struct({ id: Schema.String });
const ResourceSchema = Schema.Struct({ id: Schema.String, isPublic: Schema.Boolean });
const ActionSchema = Schema.Literals(["read", "write"]);
const ContextSchema = Schema.Struct({});

type Subject = Schema.Schema.Type<typeof SubjectSchema>;
type Resource = Schema.Schema.Type<typeof ResourceSchema>;
type Action = Schema.Schema.Type<typeof ActionSchema>;
type Ctx = Schema.Schema.Type<typeof ContextSchema>;

/** Answers relationship questions; the server asks a database, the client preloaded data. */
class Relationships extends Context.Service<
  Relationships,
  {
    readonly has: (args: {
      subjectId: string;
      resourceId: string;
      relationship: string;
    }) => Effect.Effect<boolean>;
  }
>()("test/Relationships") {}

/** Roles of the signed-in user. */
class CurrentUser extends Context.Service<CurrentUser, { readonly roles: ReadonlyArray<string> }>()(
  "test/CurrentUser",
) {}

const define = policyFactory({
  subject: SubjectSchema,
  resource: ResourceSchema,
  action: ActionSchema,
  context: ContextSchema,
});

const ownerPolicy = define.rebac("Owner", {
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

const adminPolicy = define.rbac("Admin", {
  roles: { read: ["admin"], write: ["admin"] },
  userRoles: () =>
    Effect.gen(function* () {
      const user = yield* CurrentUser;
      return user.roles;
    }),
});

const publicReadPolicy = define("PublicRead", {
  action: "read",
  resource: (res) => res.isPublic,
});

const sharedCheck = checkPermissions([ownerPolicy, adminPolicy, publicReadPolicy]);

// ---- Two implementations of the same services ----

const ownerships = [{ subjectId: "alice", resourceId: "doc1", relationship: "owner" }];

/** "Server": looks relationships up through an async store (a stand-in for a database). */
const serverLayer = Layer.mergeAll(
  Layer.succeed(Relationships)({
    has: ({ subjectId, resourceId, relationship }) =>
      Effect.promise(() =>
        Promise.resolve(
          ownerships.some(
            (row) =>
              row.subjectId === subjectId &&
              row.resourceId === resourceId &&
              row.relationship === relationship,
          ),
        ),
      ),
  }),
  Layer.succeed(CurrentUser)({ roles: [] }),
);

/** "Client": answers from data preloaded into the page. */
const preloaded = new Set(
  ownerships.map((r) => `${r.subjectId}:${r.relationship}:${r.resourceId}`),
);
const clientLayer = Layer.mergeAll(
  Layer.succeed(Relationships)({
    has: ({ subjectId, resourceId, relationship }) =>
      Effect.succeed(preloaded.has(`${subjectId}:${relationship}:${resourceId}`)),
  }),
  Layer.succeed(CurrentUser)({ roles: [] }),
);

const context: Ctx = {};
const doc1: Resource = { id: "doc1", isPublic: false };
const alice: Subject = { id: "alice" };
const bob: Subject = { id: "bob" };

const decide = (subject: Subject, resource: Resource, action: Action) =>
  sharedCheck({ subject, resource, action, context }).pipe(
    Effect.as(true),
    Effect.catchTag("AccessDenied", () => Effect.succeed(false)),
  );

describe("Policies that use services", () => {
  const cases: ReadonlyArray<[string, Subject, Resource, Action, boolean]> = [
    ["owner can write", alice, doc1, "write", true],
    ["non-owner cannot write", bob, doc1, "write", false],
    ["non-owner can read a public doc", bob, { id: "doc2", isPublic: true }, "read", true],
    ["non-owner cannot read a private doc", bob, doc1, "read", false],
  ];

  for (const [label, subject, resource, action, expected] of cases) {
    it.effect(`server and client layers agree: ${label}`, () =>
      Effect.gen(function* () {
        const onServer = yield* decide(subject, resource, action).pipe(Effect.provide(serverLayer));
        const onClient = yield* decide(subject, resource, action).pipe(Effect.provide(clientLayer));
        expect(onServer).toBe(expected);
        expect(onClient).toBe(expected);
      }),
    );
  }

  it.effect("a service-backed role resolver grants access", () =>
    Effect.gen(function* () {
      const granted = yield* sharedCheck({
        subject: bob,
        resource: doc1,
        action: "write",
        context,
      }).pipe(
        Effect.provide(
          Layer.mergeAll(clientLayer, Layer.succeed(CurrentUser)({ roles: ["admin"] })),
        ),
      );
      expect(granted.policyType).toBe("Admin");
    }),
  );

  it.effect("define() predicates and when() can use services", () =>
    Effect.gen(function* () {
      const policy = define("OwnerWrites", {
        action: (act) =>
          Effect.gen(function* () {
            const user = yield* CurrentUser;
            return act === "read" || user.roles.includes("writer");
          }),
        when: ({ subject, resource }) =>
          Effect.gen(function* () {
            const relationships = yield* Relationships;
            return yield* relationships.has({
              subjectId: subject.id,
              resourceId: resource.id,
              relationship: "owner",
            });
          }),
      });
      expectTypeOf<PolicyServices<typeof policy>>().toEqualTypeOf<Relationships | CurrentUser>();

      const writer = Layer.mergeAll(clientLayer, Layer.succeed(CurrentUser)({ roles: ["writer"] }));
      const args = { subject: alice, resource: doc1, action: "write", context } as const;
      expect(isGranted(yield* policy.evaluateAccess(args).pipe(Effect.provide(writer)))).toBe(true);
      expect(isGranted(yield* policy.evaluateAccess(args).pipe(Effect.provide(clientLayer)))).toBe(
        false,
      );
    }),
  );

  it.effect("combinators merge the services of their children", () =>
    Effect.gen(function* () {
      const both = everyPolicy([ownerPolicy, adminPolicy]);
      const either = anyPolicy("OwnerOrAdmin", [ownerPolicy, adminPolicy]);
      const notOwner = invertPolicy(ownerPolicy);
      const combined = define.combine(({ and, or, not }) =>
        or(and(ownerPolicy, publicReadPolicy), not(adminPolicy)),
      );
      // combinePolicy needs explicit type arguments (it cannot infer them from the
      // callback), so name the services too.
      const explicit = combinePolicy<Subject, Resource, Action, Ctx, Relationships>(({ not }) =>
        not(ownerPolicy),
      );
      const viaFactory = define.combine("ViaFactory", ({ or }) =>
        or(publicReadPolicy, ownerPolicy),
      );

      expectTypeOf<PolicyServices<typeof both>>().toEqualTypeOf<Relationships | CurrentUser>();
      expectTypeOf<PolicyServices<typeof either>>().toEqualTypeOf<Relationships | CurrentUser>();
      expectTypeOf<PolicyServices<typeof notOwner>>().toEqualTypeOf<Relationships>();
      expectTypeOf<PolicyServices<typeof combined>>().toEqualTypeOf<Relationships | CurrentUser>();
      expectTypeOf<PolicyServices<typeof viaFactory>>().toEqualTypeOf<Relationships>();
      expectTypeOf<PolicyServices<typeof explicit>>().toEqualTypeOf<Relationships>();

      const args = { subject: alice, resource: doc1, action: "write", context } as const;
      const results = yield* Effect.all([
        both.evaluateAccess(args),
        either.evaluateAccess(args),
        notOwner.evaluateAccess(args),
        combined.evaluateAccess(args),
        viaFactory.evaluateAccess(args),
        explicit.evaluateAccess(args),
      ]).pipe(Effect.provide(serverLayer));
      expect(results.map(isGranted)).toEqual([false, true, false, true, true, false]);
    }),
  );

  it("checkPermissions requires the union of the policies' services", () => {
    const check = checkPermissions([ownerPolicy, publicReadPolicy]);
    const effect = check({ subject: alice, resource: doc1, action: "read", context });
    expectTypeOf(effect).toEqualTypeOf<
      Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError, Relationships>
    >();
    expectTypeOf(sharedCheck).returns.toEqualTypeOf<
      Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError, Relationships | CurrentUser>
    >();
  });

  it("a missing service is a type error", () => {
    const effect = sharedCheck({ subject: alice, resource: doc1, action: "read", context });
    const partlyProvided = effect.pipe(Effect.provide(Layer.succeed(CurrentUser)({ roles: [] })));
    expectTypeOf(partlyProvided).toEqualTypeOf<
      Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError, Relationships>
    >();

    // @ts-expect-error Relationships is still required
    // @effect-diagnostics-next-line missingEffectContext:off
    const _runnable: Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError> = partlyProvided;
    // @ts-expect-error a policy that needs Relationships is not a service-free Policy
    const _plain: Policy<Subject, Resource, Action, Ctx> = ownerPolicy;
  });

  it("policies without services still infer R = never", () => {
    const check = checkPermissions([publicReadPolicy]);
    expectTypeOf<PolicyServices<typeof publicReadPolicy>>().toEqualTypeOf<never>();
    expectTypeOf(publicReadPolicy).toEqualTypeOf<Policy<Subject, Resource, Action, Ctx>>();
    expectTypeOf(check).returns.toEqualTypeOf<
      Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError>
    >();
    expectTypeOf(everyPolicy([publicReadPolicy, publicReadPolicy])).toEqualTypeOf<
      Policy<Subject, Resource, Action, Ctx>
    >();
  });
});
