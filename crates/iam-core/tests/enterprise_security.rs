//! Acceptance checks across the enterprise access models (#240). Two realms
//! and two organizations deliberately reuse the same local identifiers.
use iam_core::{
    approvals::{Change, ControlledRole, Duty},
    authorization::{
        Action, Boundary, Decision, Effect, HeldRole, Kind, Permission, Policy, Principal,
        Resource, Rule, Subject,
    },
    delegation::Delegations,
    impersonation::{self, Impersonations, Reason, Request, Target, Use},
    mfa_recovery::Session,
    organization::{Organization, RealmUser},
    password_policy::history::Account,
    privileged::{self, Privileges, Window},
    realm::RealmState,
    roles::{RoleKey, Scope},
};
use std::time::{Duration, Instant};
use uuid::Uuid;

const EAST: Uuid = id(1);
const WEST: Uuid = id(2);
const ADMIN: RealmUser = user(EAST, 10);
const LEAD: RealmUser = user(EAST, 11);
const HELPER: RealmUser = user(EAST, 12);
const REVIEWER: RealmUser = user(EAST, 13);
const CUSTOMER: RealmUser = user(EAST, 14);
const BLUE: Uuid = id(20);
const RED: Uuid = id(21);
const SUPPORT: Uuid = id(30);
const HOUR: Duration = Duration::from_secs(3600);

const fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}
const fn user(realm: Uuid, value: u128) -> RealmUser {
    RealmUser {
        realm,
        user: id(value),
    }
}
fn profile(realm: Uuid, boundary: Boundary) -> Resource {
    Resource {
        realm,
        boundary,
        kind: Kind::User,
        id: CUSTOMER.user,
    }
}
fn permission(action: Action, boundary: Boundary) -> Permission {
    Permission {
        action,
        boundary,
        kind: Kind::User,
        target: Some(CUSTOMER.user),
    }
}
fn allow(number: u128, subject: Subject, permission: Permission) -> Rule {
    Rule {
        id: id(number),
        effect: Effect::Allow,
        subject,
        permission,
    }
}
fn session(user: RealmUser, now: Instant) -> Session {
    Session {
        account: Account {
            realm: user.realm,
            user: user.user,
        },
        realm_state: RealmState::Active,
        id: id(0x5e55),
        revision: 0,
        reauthenticated: Some(now),
        proven_factor: Some(id(0xfac7)),
    }
}
fn plain(user: RealmUser) -> Principal<'static> {
    Principal { user, roles: &[] }
}

/// A support role reaches a member only while the organization link, the
/// two-person grant and the policy rule are all in place.
#[test]
fn approved_organization_role_stays_in_its_organization() {
    let blue = Boundary::Organization(BLUE);
    let held = HeldRole {
        boundary: blue,
        role: SUPPORT,
    };
    let mut policy = Policy::new(EAST).unwrap();
    policy
        .publish(
            0,
            vec![allow(
                1,
                Subject::Role(held),
                permission(Action::Read, blue),
            )],
        )
        .unwrap();
    let mut organization = Organization::new(BLUE, ADMIN).unwrap();
    let invite = organization
        .invite(ADMIN, LEAD, Instant::now() + HOUR)
        .unwrap();
    organization.accept(LEAD, invite).unwrap();

    // The approval model scopes this role by the organization identifier.
    let key = RoleKey {
        realm: EAST,
        scope: Scope::Client(BLUE),
        role: SUPPORT,
    };
    let mut role = ControlledRole::provision(key, ADMIN).unwrap();
    role.set_duty(ADMIN, key, 0, HELPER, Some(Duty::Propose))
        .unwrap();
    role.set_duty(ADMIN, key, 1, REVIEWER, Some(Duty::Review))
        .unwrap();
    let evaluate = |role: &ControlledRole, org: &Organization, resource| {
        let member = org.is_member(ADMIN, LEAD).unwrap();
        let roles: &[HeldRole] = if member && role.contains(key, LEAD).unwrap() {
            &[held]
        } else {
            &[]
        };
        policy.evaluate(Principal { user: LEAD, roles }, Action::Read, resource)
    };
    let target = profile(EAST, blue);
    assert_eq!(evaluate(&role, &organization, target), Decision::NotGranted);
    let proposal = role
        .propose(
            HELPER,
            2,
            Change {
                key,
                target: LEAD,
                grant: true,
                policy_revision: policy.revision(),
            },
        )
        .unwrap();
    assert!(role
        .approve(HELPER, proposal, |_, _| Ok(policy.revision()))
        .is_err());
    role.approve(REVIEWER, proposal, |_, _| Ok(policy.revision()))
        .unwrap();
    assert_eq!(
        evaluate(&role, &organization, target),
        Decision::Allowed(id(1))
    );
    for elsewhere in [
        profile(EAST, Boundary::Organization(RED)),
        profile(EAST, Boundary::Realm),
        profile(WEST, blue),
    ] {
        assert_eq!(
            evaluate(&role, &organization, elsewhere),
            Decision::NotGranted
        );
    }
    organization.revoke(ADMIN, LEAD).unwrap();
    assert_eq!(evaluate(&role, &organization, target), Decision::NotGranted);
}

/// Authority handed over by delegation cannot be turned into impersonation,
/// further delegation or access for the same person in another realm.
#[test]
fn delegated_authority_cannot_be_widened() {
    let now = Instant::now();
    let update = permission(Action::Update, Boundary::Realm);
    let mut policy = Policy::new(EAST).unwrap();
    policy
        .publish(
            0,
            vec![
                allow(1, Subject::User(LEAD.user), update),
                allow(
                    2,
                    Subject::User(LEAD.user),
                    permission(Action::Impersonate, Boundary::Realm),
                ),
            ],
        )
        .unwrap();
    let mut delegations = Delegations::new(ADMIN).unwrap();
    delegations
        .delegate(&policy, plain(LEAD), HELPER, update, HOUR, now)
        .unwrap();
    let target = profile(EAST, Boundary::Realm);
    let attempt = |policy: &Policy, who, action, resource| {
        delegations
            .authorize(policy, plain(who), action, resource, now, |_| Ok(vec![]))
            .is_ok()
    };
    assert!(attempt(&policy, HELPER, Action::Update, target));
    assert!(!attempt(&policy, HELPER, Action::Impersonate, target));
    assert!(!attempt(&policy, user(WEST, 12), Action::Update, target));
    assert!(!attempt(
        &policy,
        HELPER,
        Action::Update,
        profile(WEST, Boundary::Realm)
    ));
    let mut other = Policy::new(WEST).unwrap();
    other
        .publish(0, vec![allow(1, Subject::User(LEAD.user), update)])
        .unwrap();
    assert!(!attempt(&other, HELPER, Action::Update, target));

    let mut impersonations = Impersonations::new(EAST).unwrap();
    let request = Request {
        target: Target {
            user: CUSTOMER,
            active: true,
            privileged: false,
        },
        reason: Reason::SupportCase,
        case: id(60),
        lifetime: Duration::from_secs(60),
    };
    assert!(impersonations
        .start(
            &policy,
            plain(HELPER),
            session(HELPER, now),
            request,
            now,
            |_| true
        )
        .is_err());
}

/// Exhaustive destructuring fails to compile when an event gains a field, so a
/// new field needs a redaction decision here.
fn privileged_ids(event: &privileged::Event) -> Vec<Uuid> {
    let privileged::Event {
        grant,
        operation: _,
        actor,
        subject,
        permission:
            Permission {
                action: _,
                boundary: _,
                kind: _,
                target,
            },
    } = *event;
    let mut ids = vec![grant, actor.realm, actor.user, subject.realm, subject.user];
    ids.extend(target);
    ids
}
fn impersonation_ids(event: &impersonation::Event) -> Vec<Uuid> {
    let impersonation::Event {
        impersonation,
        operation,
        actor,
        subject,
        reason: _,
        case,
    } = *event;
    let mut ids = vec![impersonation, case];
    ids.extend([actor.realm, actor.user, subject.realm, subject.user]);
    if let impersonation::Operation::Used(_, resource) = operation {
        ids.extend([resource.realm, resource.id]);
    }
    ids
}

#[test]
fn elevated_and_impersonated_use_is_attributed_without_session_material() {
    let now = Instant::now();
    let target = profile(EAST, Boundary::Realm);
    let live = session(LEAD, now);
    let mut ids = Vec::new();

    let mut privileges = Privileges::new(ADMIN, now).unwrap();
    let mut events = Vec::new();
    let mut accept = |event: &privileged::Event| {
        events.push(*event);
        true
    };
    let window = Window {
        starts: now,
        ends: now + HOUR,
    };
    let disable = permission(Action::Disable, Boundary::Realm);
    let grant = privileges
        .grant(ADMIN, LEAD, disable, window, now, &mut accept)
        .unwrap();
    let challenge = privileges.request(live, id(40), grant, now).unwrap();
    privileges
        .activate(live, id(40), grant, challenge, now, &mut accept)
        .unwrap();
    privileges
        .authorize(live, Action::Disable, target, now, &mut accept)
        .unwrap();
    privileges.revoke(ADMIN, grant, now, &mut accept).unwrap();
    assert!(privileges
        .authorize(live, Action::Disable, target, now, |_| true)
        .is_err());
    assert_eq!(events.len(), 4);
    assert!(events.iter().all(|e| e.subject == LEAD));
    ids.extend(events.iter().flat_map(privileged_ids));

    let mut policy = Policy::new(EAST).unwrap();
    policy
        .publish(
            0,
            vec![
                allow(
                    1,
                    Subject::User(LEAD.user),
                    permission(Action::Impersonate, Boundary::Realm),
                ),
                allow(
                    2,
                    Subject::User(CUSTOMER.user),
                    permission(Action::Read, Boundary::Realm),
                ),
            ],
        )
        .unwrap();
    let person = Target {
        user: CUSTOMER,
        active: true,
        privileged: false,
    };
    let mut impersonations = Impersonations::new(EAST).unwrap();
    let mut events = Vec::new();
    let mut accept = |event: &impersonation::Event| {
        events.push(*event);
        true
    };
    let request = Request {
        target: person,
        reason: Reason::SecurityIncident,
        case: id(60),
        lifetime: Duration::from_secs(60),
    };
    let started = impersonations
        .start(&policy, plain(LEAD), live, request, now, &mut accept)
        .unwrap();
    let read = Use {
        actor: plain(LEAD),
        session: live,
        target: person,
        target_roles: &[],
        action: Action::Read,
        resource: target,
    };
    impersonations
        .authorize(&policy, started, read, now, &mut accept)
        .unwrap();
    // Another realm's policy cannot stand in for this one.
    let foreign = Policy::new(WEST).unwrap();
    assert!(impersonations
        .authorize(&foreign, started, read, now, |_| true)
        .is_err());
    impersonations.end(LEAD, started, &mut accept).unwrap();
    assert_eq!(events.len(), 3);
    assert!(events
        .iter()
        .all(|e| e.actor == LEAD && e.subject == CUSTOMER));
    ids.extend(events.iter().flat_map(impersonation_ids));

    for secret in [live.id, live.proven_factor.unwrap(), challenge] {
        assert!(!ids.contains(&secret));
    }
}
