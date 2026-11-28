# Task 206 W05 (B4): transition decision by an independently managed OPA
# server. The operator loads the declared base and child policy files as data
# (data.pbea.deployment = {policy_id, base, child}); inheritance is resolved
# here in Rego (child operations override base operations by name). Runtime
# confinement stays with the worker's own runtime policy files.
# v2 (amendment 2026-11-28): adds the endpoint allowlist that the PBEA
# transition plane checks for send_report (child network_policy, TCP).
package pbea.authz

import rego.v1

dep := data.pbea.deployment

child_ops[o.name] := o if some o in dep.child.operations

base_ops[o.name] := o if {
	some o in dep.base.operations
	not child_ops[o.name]
}

ops := object.union(base_ops, child_ops)

digest_ok if input.context.policy_digest == dep.policy_id

op_known if ops[input.operation]

actor_ok if input.actor in ops[input.operation].allowed_actors

present("request_id") if input.context.request_id != ""

present("expiry") if input.context.expiry > 0

present("policy_digest") if input.context.policy_digest != ""

context_ok if {
	every r in ops[input.operation].required_context {
		present(r)
	}
}

endpoint_ok if input.operation != "send_report"

endpoint_ok if {
	input.operation == "send_report"
	some rule in dep.child.network_policy.outbound
	rule.protocol == "tcp"
	rule.port == input.args.port
}

default allow := false

allow if {
	digest_ok
	actor_ok
	context_ok
	endpoint_ok
}

default reason := "allow"

reason := "policy_digest_mismatch" if not digest_ok

else := "disallowed_operation" if not op_known

else := "disallowed_actor" if not actor_ok

else := "missing_context" if not context_ok

else := "endpoint_not_allowed" if not endpoint_ok

decision := {"allow": allow, "reason": reason, "policy_id": dep.policy_id}
