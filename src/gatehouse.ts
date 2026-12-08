import { Data, Effect, Match, Predicate, Schema } from "effect";

type CombineOp = "and" | "or" | "not";

/**
 * Whether a policy grants or denies access when its predicates match.
 */
export type PolicyIntent = "allow" | "deny";

// ---- Result Types ----

/**
 * Discriminated union of all policy evaluation results.
 * Use `isGranted` or `Match.valueTags` to inspect.
 */
type PolicyEvalResult = GrantedAccessResult | DeniedAccessResult | CombinedResult;

/**
 * Represents a successful policy evaluation that grants access.
 */
class GrantedAccessResult extends Schema.TaggedClass<GrantedAccessResult>()("GrantedAccessResult", {
  policyType: Schema.String,
  reason: Schema.NullOr(Schema.String),
}) {}

/**
 * Represents a failed policy evaluation that denies access.
 */
class DeniedAccessResult extends Schema.TaggedClass<DeniedAccessResult>()("DeniedAccessResult", {
  policyType: Schema.String,
  reason: Schema.NullOr(Schema.String),
}) {}

/**
 * Represents a combined result from multiple policies.
 * Kept as Data.TaggedClass due to recursive PolicyEvalResult references.
 */
class CombinedResult extends Data.TaggedClass("CombinedResult")<{
  readonly policyType: string;
  readonly outcome: boolean;
  readonly operation: CombineOp;
  readonly children: ReadonlyArray<PolicyEvalResult>;
}> {}

/**
 * Check if a policy evaluation result grants access.
 */
function isGranted(result: PolicyEvalResult): boolean {
  return Match.valueTags(result, {
    GrantedAccessResult: () => true,
    DeniedAccessResult: () => false,
    CombinedResult: (r) => r.outcome,
  });
}

/**
 * Format a policy evaluation result as a human-readable string.
 */
function formatResult(result: PolicyEvalResult): string {
  return Match.valueTags(result, {
    GrantedAccessResult: (r) => `\u2714 ${r.policyType} GRANTED${r.reason ? " " + r.reason : ""}`,
    DeniedAccessResult: (r) => `\u2718 ${r.policyType} DENIED: ${r.reason ? " " + r.reason : ""}`,
    CombinedResult: (r) => {
      const outcomeChar = r.outcome ? "\u2714" : "\u2718";
      const toplevelMessage = `${outcomeChar} ${r.policyType} (${r.operation})`;
      return [toplevelMessage, ...r.children.map((child) => "  " + formatResult(child))].join("\n");
    },
  });
}

// ---- Access Evaluation Results ----

/**
 * Represents a granted access evaluation result.
 */
class AccessGranted extends Schema.TaggedClass<AccessGranted>()("AccessGranted", {
  policyType: Schema.String,
  reason: Schema.NullOr(Schema.String),
  trace: Schema.NullOr(Schema.Any),
}) {}

/**
 * Represents a denied access evaluation (typed error in the Effect error channel).
 */
class AccessDenied extends Schema.TaggedError<AccessDenied>()("AccessDenied", {
  reason: Schema.String,
  trace: Schema.NullOr(Schema.Any),
}) {}

/**
 * Error for when no policies are configured.
 */
class NoPoliciesError extends Schema.TaggedError<NoPoliciesError>()("NoPoliciesError", {
  message: Schema.String,
  trace: Schema.NullOr(Schema.Any),
}) {}

const policyEvalResultTags: ReadonlySet<unknown> = new Set<PolicyEvalResult["_tag"]>([
  "GrantedAccessResult",
  "DeniedAccessResult",
  "CombinedResult",
]);

const isPolicyEvalResult = (u: unknown): u is PolicyEvalResult =>
  Predicate.hasProperty(u, "_tag") && policyEvalResultTags.has(u._tag);

/**
 * Get a formatted display trace from an access result or error.
 */
function getDisplayTrace(result: AccessGranted | AccessDenied | NoPoliciesError): string {
  const trace: unknown = result.trace;
  if (isPolicyEvalResult(trace)) {
    return `\nEvaluation Trace:\n${formatResult(trace)}`;
  }
  return "\n(No evaluation trace available)";
}

// ---- Policy Types ----

/**
 * A policy evaluates access for a given subject, resource, action, and context.
 *
 * `R` is the set of Effect services the policy needs (for example a
 * `Relationships` service backed by a database on the server and by preloaded
 * data in the browser). It defaults to `never`: a policy that needs no services.
 */
interface Policy<Subject, Resource, Action, Context, R = never> {
  readonly name: string;
  readonly evaluateAccess: (args: {
    subject: Subject;
    resource: Resource;
    action: Action;
    context: Context;
  }) => Effect.Effect<PolicyEvalResult, never, R>;
}

/**
 * The services required by a policy, or by a union of policies.
 *
 * @example
 * ```ts
 * type Needs = PolicyServices<typeof ownerPolicy | typeof adminPolicy>; // Relationships | CurrentUser
 * ```
 */
type PolicyServices<P> = P extends Policy<never, never, never, never, infer R> ? R : never;

/**
 * A list of policies whose services are collected into `P`. The second member
 * of the intersection lets TypeScript infer the subject, resource, action, and
 * context types; the first lets it infer `P` as the union of the element types.
 */
type PolicyList<Sub, Res, Act, Ctx, P> = ReadonlyArray<P> &
  ReadonlyArray<Policy<Sub, Res, Act, Ctx, unknown>>;

/**
 * A value that is either a plain value or an Effect that produces it.
 * `R` is the set of services the Effect requires (default `never`).
 */
export type Effectful<T, R = never> = T | Effect.Effect<T, never, R>;

/**
 * A condition checks if access should be granted.
 */
type Condition<Subject, Resource, Action, Context, R = never> = (args: {
  subject: Subject;
  resource: Resource;
  action: Action;
  context: Context;
}) => Effectful<boolean, R>;

/**
 * Resolves whether a relationship exists between a subject and resource.
 */
type RelationshipResolver<Subject, Resource, R = never> = (args: {
  subject: Subject;
  resource: Resource;
  relationship: string;
}) => Effectful<boolean, R>;

const isEffectValue = <T, R>(value: Effectful<T, R>): value is Effect.Effect<T, never, R> =>
  Effect.isEffect(value);

const resolve = <T, R>(value: Effectful<T, R>): Effect.Effect<T, never, R> =>
  isEffectValue(value) ? value : Effect.succeed(value);

// ---- makePolicy ----

/**
 * Creates a custom policy from individual predicate functions.
 * All predicates are AND'd together. Omitted predicates default to true.
 */
function makePolicy<
  Sub,
  Res,
  Act,
  Ctx,
  RSub = never,
  RRes = never,
  RAct = never,
  RCtx = never,
  RWhen = never,
>(
  name: string,
  options: {
    intent?: PolicyIntent;
    subject?: (sub: Sub) => Effectful<boolean, RSub>;
    resource?: (res: Res) => Effectful<boolean, RRes>;
    action?: (act: Act) => Effectful<boolean, RAct>;
    context?: (ctx: Ctx) => Effectful<boolean, RCtx>;
    when?: Condition<Sub, Res, Act, Ctx, RWhen>;
  } = {},
): Policy<Sub, Res, Act, Ctx, RSub | RRes | RAct | RCtx | RWhen> {
  const intent = options.intent ?? "allow";
  const {
    subject: subjectPred,
    resource: resPred,
    action: actionPred,
    context: ctxPred,
    when: extraPred,
  } = options;

  const evaluateAccess = Effect.fn(`${name}.evaluateAccess`)(function* (args: {
    subject: Sub;
    resource: Res;
    action: Act;
    context: Ctx;
  }) {
    const predicateResult =
      (subjectPred === undefined || (yield* resolve(subjectPred(args.subject)))) &&
      (resPred === undefined || (yield* resolve(resPred(args.resource)))) &&
      (actionPred === undefined || (yield* resolve(actionPred(args.action)))) &&
      (ctxPred === undefined || (yield* resolve(ctxPred(args.context)))) &&
      (extraPred === undefined || (yield* resolve(extraPred(args))));

    if (predicateResult) {
      if (intent === "allow") {
        return new GrantedAccessResult({ policyType: name, reason: "Policy allowed access" });
      }
      return new DeniedAccessResult({ policyType: name, reason: "Policy denied access" });
    }
    return new DeniedAccessResult({ policyType: name, reason: "Policy predicate did not match" });
  });

  return { name, evaluateAccess };
}

// ---- checkPermissions ----

/**
 * Evaluates policies sequentially until one grants access (first-grant-wins).
 * Returns a curried function: provide policies, then call with access args.
 *
 * Succeeds with `AccessGranted` or fails with `AccessDenied | NoPoliciesError`.
 *
 * Use `Effect.catch` to unify both channels for inspection:
 * ```ts
 * const check = checkPermissions([rbacPolicy, abacPolicy])
 * const result = yield* check({ subject, resource, action, context }).pipe(
 *   Effect.catch((e) => Effect.succeed(e))
 * )
 * ```
 *
 * The returned Effect requires the union of the services the policies need.
 */
function checkPermissions<
  Sub,
  Res,
  Act,
  Ctx,
  P extends Policy<Sub, Res, Act, Ctx, unknown> = Policy<Sub, Res, Act, Ctx>,
>(
  policies: PolicyList<Sub, Res, Act, Ctx, P>,
): (args: {
  subject: Sub;
  resource: Res;
  action: Act;
  context: Ctx;
}) => Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError, PolicyServices<P>>;
function checkPermissions<Sub, Res, Act, Ctx, R>(
  policies: ReadonlyArray<Policy<Sub, Res, Act, Ctx, R>>,
): (args: {
  subject: Sub;
  resource: Res;
  action: Act;
  context: Ctx;
}) => Effect.Effect<AccessGranted, AccessDenied | NoPoliciesError, R> {
  return ({ subject, resource, action, context }) => {
    if (!policies.length) {
      const reason = "No policies configured";
      return Effect.fail(
        new NoPoliciesError({
          message: reason,
          trace: new DeniedAccessResult({ policyType: "checkPermissions", reason }),
        }),
      );
    }

    return Effect.gen(function* () {
      const policyResults: PolicyEvalResult[] = [];

      for (const policy of policies) {
        const result: PolicyEvalResult = yield* policy.evaluateAccess({
          subject,
          resource,
          action,
          context,
        });
        policyResults.push(result);

        if (isGranted(result)) {
          const combined = new CombinedResult({
            policyType: "checkPermissions",
            outcome: true,
            operation: "or",
            children: policyResults,
          });
          return new AccessGranted({
            policyType: result.policyType,
            reason: null,
            trace: combined,
          });
        }
      }

      const combined = new CombinedResult({
        policyType: "checkPermissions",
        outcome: false,
        operation: "or",
        children: policyResults,
      });
      return yield* new AccessDenied({
        reason: "All policies denied access",
        trace: combined,
      });
    }).pipe(Effect.withSpan("checkPermissions"));
  };
}

// ---- RBAC ----

/**
 * Creates a Role-Based Access Control policy.
 */
function buildRbacPolicy<Sub, Res, Act, Ctx, Role, RRequired = never, RUser = never>({
  requiredRolesResolver,
  userRolesResolver,
  name = "RbacPolicy",
}: {
  requiredRolesResolver: (res: Res, act: Act) => Effectful<readonly Role[], RRequired>;
  userRolesResolver: (sub: Sub) => Effectful<readonly Role[], RUser>;
  name?: string;
}): Policy<Sub, Res, Act, Ctx, RRequired | RUser> {
  const evaluateAccess = Effect.fn(`${name}.evaluateAccess`)(function* ({
    subject,
    resource,
    action,
  }: {
    subject: Sub;
    resource: Res;
    action: Act;
    context: Ctx;
  }) {
    const requiredRoles: readonly Role[] = yield* resolve(requiredRolesResolver(resource, action));
    const userRoles: readonly Role[] = yield* resolve(userRolesResolver(subject));
    const hasRole: boolean = requiredRoles.some((role) => userRoles.includes(role));
    if (hasRole) {
      return new GrantedAccessResult({ policyType: name, reason: "User has required role" });
    }
    return new DeniedAccessResult({ policyType: name, reason: "User doesn't have required role" });
  });

  return { name, evaluateAccess };
}

// ---- ReBAC ----

/**
 * Creates a Relationship-Based Access Control policy.
 */
function buildRebacPolicy<Sub, Res, Act, Ctx, R = never>({
  relationship,
  resolver,
  name = "RebacPolicy",
}: {
  relationship: string;
  resolver: RelationshipResolver<Sub, Res, R>;
  name?: string;
}): Policy<Sub, Res, Act, Ctx, R> {
  const evaluateAccess = Effect.fn(`${name}.evaluateAccess`)(function* ({
    subject,
    resource,
  }: {
    subject: Sub;
    resource: Res;
    action: Act;
    context: Ctx;
  }) {
    const hasRelationship: boolean = yield* resolve(resolver({ subject, resource, relationship }));
    if (hasRelationship) {
      return new GrantedAccessResult({
        policyType: name,
        reason: `Subject has ${relationship} relationship with resource`,
      });
    }
    return new DeniedAccessResult({
      policyType: name,
      reason: `Subject does not have ${relationship} relationship with resource`,
    });
  });

  return { name, evaluateAccess };
}

const wrap = (name: string): string =>
  name.includes(" & ") || name.includes(" | ") ? `(${name})` : name;

// ---- AND Policy ----

/**
 * Creates a policy that requires all sub-policies to grant access.
 *
 * @example
 * ```ts
 * everyPolicy([ownerPolicy, privatePolicy])
 * everyPolicy("OwnerAndPrivate", [ownerPolicy, privatePolicy])
 * ```
 */
function everyPolicy<
  Sub,
  Res,
  Act,
  Ctx,
  P extends Policy<Sub, Res, Act, Ctx, unknown> = Policy<Sub, Res, Act, Ctx>,
>(
  nameOrPolicies: string | PolicyList<Sub, Res, Act, Ctx, P>,
  maybePolicies?: PolicyList<Sub, Res, Act, Ctx, P>,
): Policy<Sub, Res, Act, Ctx, PolicyServices<P>>;
function everyPolicy<Sub, Res, Act, Ctx, R>(
  nameOrPolicies: string | ReadonlyArray<Policy<Sub, Res, Act, Ctx, R>>,
  maybePolicies?: ReadonlyArray<Policy<Sub, Res, Act, Ctx, R>>,
): Policy<Sub, Res, Act, Ctx, R> {
  const policies = typeof nameOrPolicies === "string" ? (maybePolicies ?? []) : nameOrPolicies;

  if (!policies.length) {
    throw new Error("AndPolicy must have at least one policy");
  }

  const name =
    typeof nameOrPolicies === "string"
      ? nameOrPolicies
      : policies.map((p) => wrap(p.name)).join(" & ");

  const evaluateAccess = Effect.fn(`${name}.evaluateAccess`)(function* (args: {
    subject: Sub;
    resource: Res;
    action: Act;
    context: Ctx;
  }) {
    const results: PolicyEvalResult[] = [];
    for (const policy of policies) {
      const result = yield* policy.evaluateAccess(args);
      results.push(result);

      if (!isGranted(result)) {
        return new CombinedResult({
          policyType: name,
          outcome: false,
          operation: "and",
          children: results,
        });
      }
    }
    return new CombinedResult({
      policyType: name,
      outcome: true,
      operation: "and",
      children: results,
    });
  });

  return { name, evaluateAccess };
}

// ---- OR Policy ----

/**
 * Creates a policy that grants access if any sub-policy grants access.
 *
 * @example
 * ```ts
 * anyPolicy([ownerPolicy, adminPolicy])
 * anyPolicy("OwnerOrAdmin", [ownerPolicy, adminPolicy])
 * ```
 */
function anyPolicy<
  Sub,
  Res,
  Act,
  Ctx,
  P extends Policy<Sub, Res, Act, Ctx, unknown> = Policy<Sub, Res, Act, Ctx>,
>(
  nameOrPolicies: string | PolicyList<Sub, Res, Act, Ctx, P>,
  maybePolicies?: PolicyList<Sub, Res, Act, Ctx, P>,
): Policy<Sub, Res, Act, Ctx, PolicyServices<P>>;
function anyPolicy<Sub, Res, Act, Ctx, R>(
  nameOrPolicies: string | ReadonlyArray<Policy<Sub, Res, Act, Ctx, R>>,
  maybePolicies?: ReadonlyArray<Policy<Sub, Res, Act, Ctx, R>>,
): Policy<Sub, Res, Act, Ctx, R> {
  const policies = typeof nameOrPolicies === "string" ? (maybePolicies ?? []) : nameOrPolicies;

  if (!policies.length) {
    throw new Error("OrPolicy must have at least one policy");
  }

  const name =
    typeof nameOrPolicies === "string"
      ? nameOrPolicies
      : policies.map((p) => wrap(p.name)).join(" | ");

  const evaluateAccess = Effect.fn(`${name}.evaluateAccess`)(function* (args: {
    subject: Sub;
    resource: Res;
    action: Act;
    context: Ctx;
  }) {
    const results: PolicyEvalResult[] = [];
    for (const policy of policies) {
      const result = yield* policy.evaluateAccess(args);
      results.push(result);

      if (isGranted(result)) {
        return new CombinedResult({
          policyType: name,
          outcome: true,
          operation: "or",
          children: results,
        });
      }
    }
    return new CombinedResult({
      policyType: name,
      outcome: false,
      operation: "or",
      children: results,
    });
  });

  return { name, evaluateAccess };
}

// ---- NOT Policy ----

/**
 * Creates a policy that inverts the result of another policy.
 *
 * @example
 * ```ts
 * invertPolicy(publicPolicy)
 * invertPolicy("NotPublic", publicPolicy)
 * ```
 */
function invertPolicy<Sub, Res, Act, Ctx, R = never>(
  nameOrPolicy: string | Policy<Sub, Res, Act, Ctx, R>,
  maybePolicy?: Policy<Sub, Res, Act, Ctx, R>,
): Policy<Sub, Res, Act, Ctx, R> {
  const name = typeof nameOrPolicy === "string" ? nameOrPolicy : `!${wrap(nameOrPolicy.name)}`;
  const policy = typeof nameOrPolicy === "string" ? maybePolicy : nameOrPolicy;
  if (policy === undefined) {
    throw new Error("NotPolicy must have a policy");
  }

  const evaluateAccess = Effect.fn(`${name}.evaluateAccess`)(function* (args: {
    subject: Sub;
    resource: Res;
    action: Act;
    context: Ctx;
  }) {
    const result = yield* policy.evaluateAccess(args);
    return new CombinedResult({
      policyType: name,
      outcome: !isGranted(result),
      operation: "not",
      children: [result],
    });
  });

  return { name, evaluateAccess };
}

// ---- combinePolicy ----

interface Combinators<Sub, Res, Act, Ctx> {
  and: <P extends Policy<Sub, Res, Act, Ctx, unknown>>(
    ...policies: PolicyList<Sub, Res, Act, Ctx, P>
  ) => Policy<Sub, Res, Act, Ctx, PolicyServices<P>>;
  or: <P extends Policy<Sub, Res, Act, Ctx, unknown>>(
    ...policies: PolicyList<Sub, Res, Act, Ctx, P>
  ) => Policy<Sub, Res, Act, Ctx, PolicyServices<P>>;
  not: <R>(policy: Policy<Sub, Res, Act, Ctx, R>) => Policy<Sub, Res, Act, Ctx, R>;
}

export type CombineFn<Sub, Res, Act, Ctx, R = never> = (
  combinators: Combinators<Sub, Res, Act, Ctx>,
) => Policy<Sub, Res, Act, Ctx, R>;

/**
 * Compose policies using `and`, `or`, and `not` combinators in a single expression.
 *
 * @example
 * ```ts
 * combinePolicy((and, or, not) => and(rbacPolicy, or(abacPolicy, not(publicPolicy))))
 * combinePolicy("CustomName", (and, or, not) => and(policy1, not(policy2)))
 * ```
 */
function combinePolicy<Sub, Res, Act, Ctx, R = never>(
  nameOrFn: string | CombineFn<Sub, Res, Act, Ctx, R>,
  maybeFn?: CombineFn<Sub, Res, Act, Ctx, R>,
): Policy<Sub, Res, Act, Ctx, R> {
  const name = typeof nameOrFn === "string" ? nameOrFn : undefined;
  const fn = typeof nameOrFn === "string" ? maybeFn : nameOrFn;
  if (fn === undefined) {
    throw new Error("combinePolicy must have a combine function");
  }

  const combinators: Combinators<Sub, Res, Act, Ctx> = {
    and: (...policies) => everyPolicy(policies),
    or: (...policies) => anyPolicy(policies),
    not: (policy) => invertPolicy(policy),
  };

  const result = fn(combinators);

  if (name) {
    return { name, evaluateAccess: result.evaluateAccess };
  }
  return result;
}

// ---- Policy Factory ----

type ActionOption<Act, R = never> =
  | Act
  | ReadonlyArray<Act>
  | ((act: Act) => Effectful<boolean, R>);

const isActionPredicate = <Act, R>(
  action: ActionOption<Act, R>,
): action is (act: Act) => Effectful<boolean, R> => typeof action === "function";

const isActionList = <Act, R>(action: ActionOption<Act, R>): action is ReadonlyArray<Act> =>
  Array.isArray(action);

/**
 * Creates a typed policy factory from schemas. Types are inferred from the
 * schemas so no generic parameters are needed on individual policy definitions.
 *
 * Actions can be specified as literals (`"read"`), arrays (`["read", "write"]`),
 * or predicate functions.
 *
 * @example
 * ```ts
 * const define = policyFactory({
 *   subject: UserSchema,
 *   resource: DocumentSchema,
 *   action: Schema.Literal("read", "write", "delete"),
 *   context: ContextSchema,
 * });
 *
 * const readOnly = define("ReadOnly", { action: "read" });
 * const rbac = define.rbac("RBAC", { roles: { read: ["viewer"], write: ["editor"] }, userRoles: (s) => s.roles });
 * ```
 */
function policyFactory<
  SubjectSchema extends Schema.Top,
  ResourceSchema extends Schema.Top,
  ActionSchema extends Schema.Top,
  ContextSchema extends Schema.Top,
>(_schemas: {
  subject: SubjectSchema;
  resource: ResourceSchema;
  action: ActionSchema;
  context: ContextSchema;
}) {
  type Sub = Schema.Schema.Type<SubjectSchema>;
  type Res = Schema.Schema.Type<ResourceSchema>;
  type Act = Schema.Schema.Type<ActionSchema>;
  type Ctx = Schema.Schema.Type<ContextSchema>;

  function define<RSub = never, RRes = never, RAct = never, RCtx = never, RWhen = never>(
    name: string,
    options: {
      intent?: PolicyIntent;
      subject?: (sub: Sub) => Effectful<boolean, RSub>;
      resource?: (res: Res) => Effectful<boolean, RRes>;
      action?: ActionOption<Act, RAct>;
      context?: (ctx: Ctx) => Effectful<boolean, RCtx>;
      when?: (args: {
        subject: Sub;
        resource: Res;
        action: Act;
        context: Ctx;
      }) => Effectful<boolean, RWhen>;
    } = {},
  ): Policy<Sub, Res, Act, Ctx, RSub | RRes | RAct | RCtx | RWhen> {
    let actionPred: ((act: Act) => Effectful<boolean, RAct>) | undefined;

    if (options.action !== undefined) {
      const action = options.action;
      if (isActionPredicate(action)) {
        actionPred = action;
      } else if (isActionList(action)) {
        actionPred = (a: Act) => action.includes(a);
      } else {
        actionPred = (a: Act) => a === action;
      }
    }

    const policyOptions: Parameters<
      typeof makePolicy<Sub, Res, Act, Ctx, RSub, RRes, RAct, RCtx, RWhen>
    >[1] = {};
    if (options.intent !== undefined) policyOptions.intent = options.intent;
    if (options.subject !== undefined) policyOptions.subject = options.subject;
    if (options.resource !== undefined) policyOptions.resource = options.resource;
    if (actionPred !== undefined) policyOptions.action = actionPred;
    if (options.context !== undefined) policyOptions.context = options.context;
    if (options.when !== undefined) policyOptions.when = options.when;

    return makePolicy<Sub, Res, Act, Ctx, RSub, RRes, RAct, RCtx, RWhen>(name, policyOptions);
  }

  function rbac<Role, R = never>(
    name: string,
    options: {
      roles: { [K in Act & string]: ReadonlyArray<Role> };
      userRoles: (sub: Sub) => Effectful<readonly Role[], R>;
    },
  ): Policy<Sub, Res, Act, Ctx, R> {
    const roleMap: Readonly<Record<string, ReadonlyArray<Role>>> = options.roles;
    return buildRbacPolicy<Sub, Res, Act, Ctx, Role, never, R>({
      name,
      requiredRolesResolver: (_res: Res, act: Act) => roleMap[String(act)] ?? [],
      userRolesResolver: options.userRoles,
    });
  }

  function rebac<R = never>(
    name: string,
    options: {
      relationship: string;
      resolver: (args: { subject: Sub; resource: Res }) => Effectful<boolean, R>;
    },
  ): Policy<Sub, Res, Act, Ctx, R> {
    return buildRebacPolicy<Sub, Res, Act, Ctx, R>({
      name,
      relationship: options.relationship,
      resolver: ({ subject, resource }) => options.resolver({ subject, resource }),
    });
  }

  function combine<R = never>(
    nameOrFn: string | CombineFn<Sub, Res, Act, Ctx, R>,
    maybeFn?: CombineFn<Sub, Res, Act, Ctx, R>,
  ): Policy<Sub, Res, Act, Ctx, R> {
    return combinePolicy<Sub, Res, Act, Ctx, R>(nameOrFn, maybeFn);
  }

  return Object.assign(define, { rbac, rebac, combine });
}

export {
  AccessDenied,
  AccessGranted,
  checkPermissions,
  type CombineOp,
  combinePolicy,
  CombinedResult,
  DeniedAccessResult,
  formatResult,
  getDisplayTrace,
  GrantedAccessResult,
  anyPolicy,
  everyPolicy,
  invertPolicy,
  isGranted,
  NoPoliciesError,
  type Policy,
  policyFactory,
  type PolicyList,
  type PolicyServices,
  type PolicyEvalResult,
};
